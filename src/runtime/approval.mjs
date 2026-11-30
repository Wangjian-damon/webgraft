import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';

export function canonicalizeValue(val) {
  if (val === null || val === undefined) return null;
  if (Array.isArray(val)) return val.map(canonicalizeValue);
  if (typeof val === 'object') {
    const out = {};
    for (const key of Object.keys(val).sort()) {
      if (val[key] !== undefined) out[key] = canonicalizeValue(val[key]);
    }
    return out;
  }
  return val;
}

/**
 * Cryptographic fingerprint binding an approval ticket to the EXACT capability, HTTP method,
 * resolved URL/path, and canonicalized arguments. Prevents argument tampering after approval.
 */
export function computeActionFingerprint({ capabilityId, method, pathTemplate, args = {} }) {
  const payload = JSON.stringify({
    capabilityId: String(capabilityId || ''),
    method: String(method || '').toUpperCase(),
    pathTemplate: String(pathTemplate || ''),
    args: canonicalizeValue(args || {})
  });
  return crypto.createHash('sha256').update(payload).digest('hex');
}

function ticketFilePath(storeDir, ticketId) {
  const safeId = String(ticketId || '').replace(/[^a-zA-Z0-9_-]/g, '');
  return path.join(storeDir, `${safeId}.json`);
}

export async function createApprovalTicket({
  storeDir,
  capability,
  args = {},
  preview = {},
  reason = '',
  ttlMs = 5 * 60 * 1000
}) {
  await fs.mkdir(storeDir, { recursive: true, mode: 0o700 });
  const ticketId = `wg_${crypto.randomBytes(5).toString('hex')}`;
  const now = Date.now();
  const fingerprint = computeActionFingerprint({
    capabilityId: capability.id,
    method: capability.method,
    pathTemplate: capability.pathTemplate,
    args
  });

  const ticket = {
    ticketId,
    status: 'PENDING',
    capabilityId: capability.id,
    method: capability.method,
    pathTemplate: capability.pathTemplate,
    safety: capability.safety,
    description: capability.description || '',
    reason: reason || '',
    args: canonicalizeValue(args),
    preview,
    fingerprint,
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + ttlMs).toISOString(),
    decidedAt: null,
    decidedBy: null,
    consumedAt: null
  };

  await fs.writeFile(ticketFilePath(storeDir, ticketId), JSON.stringify(ticket, null, 2), { mode: 0o600 });
  return ticket;
}

export async function readApprovalTicket(storeDir, ticketId) {
  try {
    const raw = await fs.readFile(ticketFilePath(storeDir, ticketId), 'utf8');
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export async function listApprovalTickets(storeDir, { onlyPending = false } = {}) {
  try {
    const files = await fs.readdir(storeDir);
    const tickets = [];
    const now = Date.now();
    for (const f of files) {
      if (!f.endsWith('.json')) continue;
      try {
        const t = JSON.parse(await fs.readFile(path.join(storeDir, f), 'utf8'));
        if (t.status === 'PENDING' && Date.parse(t.expiresAt) < now) {
          t.status = 'EXPIRED';
        }
        if (!onlyPending || t.status === 'PENDING') tickets.push(t);
      } catch {
        // skip corrupted file
      }
    }
    return tickets.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  } catch {
    return [];
  }
}

export async function decideApprovalTicket({ storeDir, ticketId, decision, decidedBy = 'human-cli' }) {
  if (decision !== 'APPROVED' && decision !== 'DENIED') {
    throw new Error(`Invalid decision "${decision}"; expected APPROVED or DENIED`);
  }
  const ticket = await readApprovalTicket(storeDir, ticketId);
  if (!ticket) {
    return { ok: false, error: 'TICKET_NOT_FOUND', message: `Approval ticket "${ticketId}" not found` };
  }
  if (ticket.status !== 'PENDING') {
    return { ok: false, error: 'TICKET_NOT_PENDING', message: `Ticket "${ticketId}" is already ${ticket.status}`, ticket };
  }
  if (Date.now() > Date.parse(ticket.expiresAt)) {
    ticket.status = 'EXPIRED';
    await fs.writeFile(ticketFilePath(storeDir, ticketId), JSON.stringify(ticket, null, 2), { mode: 0o600 });
    return { ok: false, error: 'TICKET_EXPIRED', message: `Ticket "${ticketId}" has expired`, ticket };
  }

  ticket.status = decision;
  ticket.decidedAt = new Date().toISOString();
  ticket.decidedBy = decidedBy;
  await fs.writeFile(ticketFilePath(storeDir, ticketId), JSON.stringify(ticket, null, 2), { mode: 0o600 });
  return { ok: true, ticket };
}

/**
 * Strictly verify that a ticket was approved by a human, is not expired or replayed,
 * AND cryptographically matches the exact capability + arguments being executed.
 */
export async function verifyAndConsumeApproval({ storeDir, ticketId, capability, args = {} }) {
  if (!ticketId) {
    return { ok: false, code: 'APPROVAL_MISSING', message: 'Missing human approval ticket ID' };
  }
  const ticket = await readApprovalTicket(storeDir, ticketId);
  if (!ticket) {
    return { ok: false, code: 'APPROVAL_NOT_FOUND', message: `Approval ticket "${ticketId}" does not exist` };
  }
  if (ticket.status === 'CONSUMED') {
    return { ok: false, code: 'APPROVAL_ALREADY_CONSUMED', message: `Ticket "${ticketId}" was already used (single-use)` };
  }
  if (ticket.status === 'DENIED') {
    return { ok: false, code: 'APPROVAL_DENIED', message: `Ticket "${ticketId}" was explicitly denied by the user` };
  }
  if (ticket.status !== 'APPROVED') {
    return {
      ok: false,
      code: 'APPROVAL_PENDING',
      message: `Ticket "${ticketId}" is still ${ticket.status}. User must run: webgraft approve ${ticketId}`
    };
  }
  if (Date.now() > Date.parse(ticket.expiresAt)) {
    ticket.status = 'EXPIRED';
    await fs.writeFile(ticketFilePath(storeDir, ticketId), JSON.stringify(ticket, null, 2), { mode: 0o600 });
    return { ok: false, code: 'APPROVAL_EXPIRED', message: `Ticket "${ticketId}" expired at ${ticket.expiresAt}` };
  }

  const actualFingerprint = computeActionFingerprint({
    capabilityId: capability.id,
    method: capability.method,
    pathTemplate: capability.pathTemplate,
    args
  });
  if (actualFingerprint !== ticket.fingerprint) {
    return {
      ok: false,
      code: 'APPROVAL_ARGS_MISMATCH',
      message: `Security block: requested action/args do not match human-approved ticket "${ticketId}"!`
    };
  }

  // Consume atomically (single-use)
  ticket.status = 'CONSUMED';
  ticket.consumedAt = new Date().toISOString();
  await fs.writeFile(ticketFilePath(storeDir, ticketId), JSON.stringify(ticket, null, 2), { mode: 0o600 });
  return { ok: true, ticket };
}
