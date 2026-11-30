import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export function canUseNativeOsDialog() {
  if (process.env.WEBGRAFT_HEADLESS === '1' || process.env.CI === 'true') return false;
  if (process.platform === 'darwin') return true;
  if (process.platform === 'win32') return true;
  return false;
}

function escapeAppleScriptString(str) {
  return String(str ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r?\n/g, '\\n');
}

/**
 * Unforgeable local desktop Human Approval Dialog (macOS osascript / Windows MessageBox).
 * Fail-closed: default button is ALWAYS "Deny", timeout or dismissal ALWAYS denies.
 * Zero extra web dashboard or terminal commands required — pops directly over DSH / Claude / Cursor!
 */
export async function requestNativeOsApproval({
  appName = 'portal',
  capability,
  impactSummary = '',
  preview = {},
  args = {},
  beforeSnapshot = null,
  timeoutSec = 55
}) {
  const isDanger = capability.safety === 'DANGEROUS_WRITE';
  const riskHeader = isDanger ? '高危写操作授权 (DANGEROUS_WRITE)' : '敏感写操作授权 (WRITE)';
  const lines = [
    `应用系统：${appName}`,
    `目标操作：${capability.id} [${capability.safety}]`,
    `执行说明：${impactSummary || capability.description || `${capability.method} ${capability.pathTemplate}`}`,
    `请求目标：${preview.method || capability.method} ${preview.url || capability.pathTemplate}`,
    `变更参数：${JSON.stringify(args)}`
  ];
  if (beforeSnapshot && typeof beforeSnapshot === 'object') {
    const brief = Object.entries(beforeSnapshot)
      .slice(0, 5)
      .map(([k, v]) => `${k}=${JSON.stringify(v)}`)
      .join(', ');
    if (brief) lines.push(`当前状态：${brief}`);
  }
  lines.push('', 'AI 无法自行绕过此确认。是否批准本次单次执行？');
  const messageBody = lines.join('\n');
  const clampedTimeout = Math.max(15, Number(timeoutSec) || 55);

  if (process.platform === 'darwin') {
    const script =
      `tell me to activate\n` +
      `set dlgText to "${escapeAppleScriptString(messageBody)}"\n` +
      `set dlgTitle to "WebGraft · ${escapeAppleScriptString(riskHeader)}"\n` +
      `set res to display dialog dlgText with title dlgTitle buttons {"拒绝", "批准本次执行"} default button "拒绝" cancel button "拒绝" with icon ${isDanger ? 'stop' : 'caution'} giving up after ${clampedTimeout}\n` +
      `if gave up of res then\n` +
      `  return "TIMEOUT"\n` +
      `else\n` +
      `  return button returned of res\n` +
      `end if`;
    try {
      const { stdout } = await execFileAsync('osascript', ['-e', script], {
        timeout: (clampedTimeout + 10) * 1000
      });
      const choice = String(stdout || '').trim();
      if (choice === '批准本次执行') {
        return { approved: true, decidedBy: 'human-os-dialog', platform: 'darwin' };
      }
      if (choice === 'TIMEOUT') {
        return { approved: false, code: 'APPROVAL_TIMEOUT', message: 'Human approval dialog timed out (fail-closed).' };
      }
      return { approved: false, code: 'APPROVAL_DENIED_BY_HUMAN', message: 'User explicitly denied this write action in the approval dialog.' };
    } catch (err) {
      // Clicking cancel button ("拒绝") or pressing Esc causes osascript exit code 1 ("User canceled. (-128)")
      const msg = String(err?.stderr || err?.message || '');
      if (/User canceled|-128/i.test(msg)) {
        return { approved: false, code: 'APPROVAL_DENIED_BY_HUMAN', message: 'User explicitly denied this write action in the approval dialog.' };
      }
      return { approved: false, unavailable: true, code: 'OS_DIALOG_UNAVAILABLE', message: `Native OS dialog unavailable: ${msg.slice(0, 160)}` };
    }
  }

  if (process.platform === 'win32') {
    const psMsg = messageBody.replace(/'/g, "''");
    const psTitle = `WebGraft - ${riskHeader}`.replace(/'/g, "''");
    const psCmd =
      `Add-Type -AssemblyName PresentationFramework; ` +
      `$r = [System.Windows.MessageBox]::Show('${psMsg}', '${psTitle}', 'YesNo', '${isDanger ? 'Error' : 'Warning'}', 'No'); ` +
      `Write-Output $r`;
    try {
      const { stdout } = await execFileAsync('powershell', ['-NoProfile', '-Command', psCmd], {
        timeout: (clampedTimeout + 10) * 1000
      });
      if (String(stdout || '').trim() === 'Yes') {
        return { approved: true, decidedBy: 'human-os-dialog', platform: 'win32' };
      }
      return { approved: false, code: 'APPROVAL_DENIED_BY_HUMAN', message: 'User explicitly denied this write action in the approval dialog.' };
    } catch (err) {
      return { approved: false, unavailable: true, code: 'OS_DIALOG_UNAVAILABLE', message: err.message };
    }
  }

  return { approved: false, unavailable: true, code: 'OS_DIALOG_UNAVAILABLE', message: 'No desktop GUI dialog available on this platform' };
}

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
