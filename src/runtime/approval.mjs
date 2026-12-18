import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { humanizeCapability } from './capability-graph.mjs';
import { resolveLocale } from './locale.mjs';

const execFileAsync = promisify(execFile);

const FIELD_LABELS_ZH = {
  id: '单号',
  orderId: '订单号',
  customer: '客户',
  name: '名称',
  amount: '金额',
  total: '总额',
  status: '当前状态',
  tier: '客户等级',
  warehouse: '仓库',
  note: '备注',
  reason: '原因'
};

const FIELD_LABELS_EN = {
  id: 'ID',
  orderId: 'Order ID',
  customer: 'Customer',
  name: 'Name',
  amount: 'Amount',
  total: 'Total',
  status: 'Status',
  tier: 'Tier',
  warehouse: 'Warehouse',
  note: 'Note',
  reason: 'Reason'
};

const VALUE_LABELS_ZH = {
  pending: '待审批',
  approved: '已通过',
  refunded: '已退款',
  rejected: '已驳回',
  cancelled: '已取消',
  enterprise: '企业版',
  growth: '成长版'
};

function formatHumanValue(key, val, lang = 'en') {
  if (val === null || val === undefined || val === '') return '';
  if (typeof val === 'number' && /amount|total|price|arr/i.test(key)) {
    return val.toLocaleString('en-US');
  }
  const str = String(val);
  if (lang === 'zh') {
    const mapped = VALUE_LABELS_ZH[str.toLowerCase()];
    return mapped || str;
  }
  return str;
}

function summarizeBusinessContext(beforeSnapshot, args = {}, lang = 'en') {
  const labels = lang === 'zh' ? FIELD_LABELS_ZH : FIELD_LABELS_EN;
  const sep = lang === 'zh' ? ' ｜ ' : ' | ';
  const kvSep = lang === 'zh' ? '：' : ': ';
  const parts = [];
  const usedKeys = new Set();

  if (beforeSnapshot && typeof beforeSnapshot === 'object') {
    const priority = ['id', 'customer', 'name', 'amount', 'status', 'tier'];
    const orderedKeys = [
      ...priority.filter((k) => beforeSnapshot[k] !== undefined && beforeSnapshot[k] !== ''),
      ...Object.keys(beforeSnapshot).filter((k) => !priority.includes(k) && beforeSnapshot[k] !== undefined && beforeSnapshot[k] !== '')
    ].slice(0, 4);

    for (const k of orderedKeys) {
      const label = labels[k] || k;
      const v = formatHumanValue(k, beforeSnapshot[k], lang);
      if (v) {
        parts.push(`${label} ${v}`);
        usedKeys.add(k);
      }
    }
  }

  const extraParams = [];
  for (const [k, raw] of Object.entries(args || {})) {
    if (raw === undefined || raw === null || raw === '') continue;
    const label = labels[k] || k;
    const v = formatHumanValue(k, raw, lang);
    if (!usedKeys.has(k) && parts.length < 4 && /^(id|orderId|customer|name|warehouse)$/i.test(k)) {
      parts.push(`${label} ${v}`);
      usedKeys.add(k);
    } else if (!usedKeys.has(k) && extraParams.length < 3) {
      extraParams.push(`${label}${kvSep}${v}`);
    }
  }

  return {
    subjectLine: parts.join(sep),
    extraLine: extraParams.join(sep)
  };
}

export function canUseNativeOsDialog() {
  if (process.env.WEBGRAFT_HEADLESS === '1' || process.env.CI === 'true') return false;
  if (process.platform === 'darwin') return true;
  if (process.platform === 'win32') return true;
  if (process.platform === 'linux' && (process.env.DISPLAY || process.env.WAYLAND_DISPLAY)) return true;
  return false;
}

function escapeAppleScriptString(str) {
  return String(str ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r?\n/g, '\\n');
}

export function formatApprovalDialogText({
  appName = 'portal',
  capability,
  impactSummary = '',
  args = {},
  beforeSnapshot = null,
  preFlightWarnings = [],
  schemaCompleteness = '',
  locale = ''
}) {
  const lang = resolveLocale({ locale, text: impactSummary });
  const isDanger = capability.safety === 'DANGEROUS_WRITE';
  const { subjectLine, extraLine } = summarizeBusinessContext(beforeSnapshot, args, lang);
  const hasMissingSchema = preFlightWarnings.some((w) => w.code === 'MISSING_BODY_SCHEMA') || schemaCompleteness === 'none';
  const hasConflict = Boolean(capability.safetyConflict) || preFlightWarnings.some((w) => w.code === 'SAFETY_METHOD_CONFLICT');

  if (lang === 'zh') {
    const riskHeader = isDanger ? '高危操作确认' : '请确认办理';
    const businessTitle = capability.businessTitle || humanizeCapability(capability).title;
    const headline = impactSummary ? String(impactSummary).trim() : businessTitle;
    const lines = [`准备办理：${headline}`];
    if (subjectLine) lines.push(`涉及对象：${subjectLine}`);
    if (extraLine) lines.push(`办理内容：${extraLine}`);
    lines.push(`所属系统：${appName}`);
    if (isDanger) {
      lines.push('风险提示：此操作涉及资金或不可逆变更，请核对后再确认。');
    }
    if (hasMissingSchema) {
      lines.push('参数预检提示：该写接口未提取到 body schema，Gate 1 无法校验请求体字段，请仔细核对内容。');
    }
    if (hasConflict) {
      lines.push(`安全冲突提示：接口使用 ${capability.method} 但包含写动词，已按写操作拦截，请核对后确认。`);
    }
    lines.push('', '点「取消」不会修改任何数据。是否确认办理？');
    return {
      locale: 'zh',
      title: `WebGraft · ${riskHeader}`,
      body: lines.join('\n'),
      cancelLabel: '取消',
      approveLabel: '确认办理'
    };
  }

  const riskHeader = isDanger ? 'High-Risk Action Confirmation' : 'Confirm Action';
  const headline = impactSummary ? String(impactSummary).trim() : capability.description || capability.id;
  const lines = [`Action: ${headline}`];
  if (subjectLine) lines.push(`Target: ${subjectLine}`);
  if (extraLine) lines.push(`Details: ${extraLine}`);
  lines.push(`System: ${appName}`);
  if (isDanger) {
    lines.push('Warning: This action involves financial or irreversible changes. Please verify before approving.');
  }
  if (hasMissingSchema) {
    lines.push('Schema Notice: No body schema was extracted for this write endpoint; Gate 1 could not pre-validate body fields.');
  }
  if (hasConflict) {
    lines.push(`Safety Conflict Notice: Endpoint uses ${capability.method} with a mutating verb and was escalated to ${capability.safety} (fail-closed).`);
  }
  lines.push('', 'Click "Cancel" to make zero changes. Proceed?');
  return {
    locale: 'en',
    title: `WebGraft - ${riskHeader}`,
    body: lines.join('\n'),
    cancelLabel: 'Cancel',
    approveLabel: 'Approve'
  };
}

/**
 * Unforgeable local desktop Human Approval Dialog (macOS osascript / Windows MessageBox / Linux zenity|kdialog).
 * Fail-closed: default button is ALWAYS "Cancel", timeout or dismissal ALWAYS denies.
 * Zero extra web dashboard or terminal commands required — pops directly over DSH / Claude / Cursor!
 */
export async function requestNativeOsApproval({
  appName = 'portal',
  capability,
  impactSummary = '',
  preview = {},
  args = {},
  beforeSnapshot = null,
  preFlightWarnings = [],
  schemaCompleteness = '',
  locale = '',
  timeoutSec = 55
}) {
  const isDanger = capability.safety === 'DANGEROUS_WRITE';
  const dialog = formatApprovalDialogText({
    appName,
    capability,
    impactSummary,
    args,
    beforeSnapshot,
    preFlightWarnings,
    schemaCompleteness,
    locale
  });
  const clampedTimeout = Math.max(15, Number(timeoutSec) || 55);

  if (process.platform === 'darwin') {
    const script =
      `tell me to activate\n` +
      `set dlgText to "${escapeAppleScriptString(dialog.body)}"\n` +
      `set dlgTitle to "${escapeAppleScriptString(dialog.title)}"\n` +
      `set res to display dialog dlgText with title dlgTitle buttons {"${escapeAppleScriptString(dialog.cancelLabel)}", "${escapeAppleScriptString(dialog.approveLabel)}"} default button "${escapeAppleScriptString(dialog.cancelLabel)}" cancel button "${escapeAppleScriptString(dialog.cancelLabel)}" with icon ${isDanger ? 'stop' : 'caution'} giving up after ${clampedTimeout}\n` +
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
      if (choice === dialog.approveLabel) {
        return { approved: true, decidedBy: 'human-os-dialog', platform: 'darwin', locale: dialog.locale };
      }
      if (choice === 'TIMEOUT') {
        return { approved: false, code: 'APPROVAL_TIMEOUT', message: 'Human approval dialog timed out (fail-closed).' };
      }
      return { approved: false, code: 'APPROVAL_DENIED_BY_HUMAN', message: 'User explicitly denied this write action in the approval dialog.' };
    } catch (err) {
      // Clicking cancel button or pressing Esc causes osascript exit code 1 ("User canceled. (-128)")
      const msg = String(err?.stderr || err?.message || '');
      if (/User canceled|-128/i.test(msg)) {
        return { approved: false, code: 'APPROVAL_DENIED_BY_HUMAN', message: 'User explicitly denied this write action in the approval dialog.' };
      }
      return { approved: false, unavailable: true, code: 'OS_DIALOG_UNAVAILABLE', message: `Native OS dialog unavailable: ${msg.slice(0, 160)}` };
    }
  }

  if (process.platform === 'win32') {
    const psMsg = dialog.body.replace(/'/g, "''");
    const psTitle = dialog.title.replace(/'/g, "''");
    const psCmd =
      `Add-Type -AssemblyName PresentationFramework; ` +
      `$r = [System.Windows.MessageBox]::Show('${psMsg}', '${psTitle}', 'YesNo', '${isDanger ? 'Error' : 'Warning'}', 'No'); ` +
      `Write-Output $r`;
    try {
      const { stdout } = await execFileAsync('powershell', ['-NoProfile', '-Command', psCmd], {
        timeout: (clampedTimeout + 10) * 1000
      });
      if (String(stdout || '').trim() === 'Yes') {
        return { approved: true, decidedBy: 'human-os-dialog', platform: 'win32', locale: dialog.locale };
      }
      return { approved: false, code: 'APPROVAL_DENIED_BY_HUMAN', message: 'User explicitly denied this write action in the approval dialog.' };
    } catch (err) {
      if (err?.killed || err?.signal === 'SIGTERM') {
        return { approved: false, code: 'APPROVAL_TIMEOUT', message: 'Human approval dialog timed out (fail-closed).' };
      }
      return { approved: false, unavailable: true, code: 'OS_DIALOG_UNAVAILABLE', message: err.message };
    }
  }

  if (process.platform === 'linux' && (process.env.DISPLAY || process.env.WAYLAND_DISPLAY)) {
    try {
      await execFileAsync(
        'zenity',
        [
          '--question',
          `--title=${dialog.title}`,
          `--text=${dialog.body}`,
          `--ok-label=${dialog.approveLabel}`,
          `--cancel-label=${dialog.cancelLabel}`,
          '--default-cancel',
          `--timeout=${clampedTimeout}`
        ],
        { timeout: (clampedTimeout + 10) * 1000 }
      );
      return { approved: true, decidedBy: 'human-os-dialog', platform: 'linux-zenity', locale: dialog.locale };
    } catch (err) {
      if (err?.code === 'ENOENT') {
        return { approved: false, unavailable: true, code: 'OS_DIALOG_UNAVAILABLE', message: 'zenity not installed on Linux desktop; falling back to ticket.' };
      }
      if (err?.code === 5) {
        return { approved: false, code: 'APPROVAL_TIMEOUT', message: 'Human approval dialog timed out (fail-closed).' };
      }
      if (err?.code === 1) {
        return { approved: false, code: 'APPROVAL_DENIED_BY_HUMAN', message: 'User explicitly denied this write action in the approval dialog.' };
      }
      return { approved: false, unavailable: true, code: 'OS_DIALOG_UNAVAILABLE', message: err?.message || 'Linux dialog unavailable' };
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
export function computeActionFingerprint({ capabilityId, method, pathTemplate, origin = '', args = {} }) {
  const payload = JSON.stringify({
    capabilityId: String(capabilityId || ''),
    method: String(method || '').toUpperCase(),
    pathTemplate: String(pathTemplate || ''),
    origin: String(origin || '').trim().toLowerCase(),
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
  origin = '',
  args = {},
  preview = {},
  reason = '',
  warnings = [],
  schemaCompleteness = '',
  ttlMs = 5 * 60 * 1000
}) {
  await fs.mkdir(storeDir, { recursive: true, mode: 0o700 });
  const ticketId = `wg_${crypto.randomBytes(5).toString('hex')}`;
  const now = Date.now();
  const effectiveOrigin = String(capability.origin || origin || '').trim().toLowerCase();
  const fingerprint = computeActionFingerprint({
    capabilityId: capability.id,
    method: capability.method,
    pathTemplate: capability.pathTemplate,
    origin: effectiveOrigin,
    args
  });

  const ticket = {
    ticketId,
    status: 'PENDING',
    capabilityId: capability.id,
    method: capability.method,
    pathTemplate: capability.pathTemplate,
    origin: effectiveOrigin || undefined,
    safety: capability.safety,
    safetyConflict: Boolean(capability.safetyConflict),
    schemaCompleteness: schemaCompleteness || capability.schemaCompleteness || undefined,
    warnings: warnings.length > 0 ? warnings : undefined,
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
export async function verifyAndConsumeApproval({ storeDir, ticketId, capability, origin = '', args = {} }) {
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

  const effectiveOrigin = String(capability.origin || origin || '').trim().toLowerCase();
  const actualFingerprint = computeActionFingerprint({
    capabilityId: capability.id,
    method: capability.method,
    pathTemplate: capability.pathTemplate,
    origin: effectiveOrigin,
    args
  });
  if (actualFingerprint !== ticket.fingerprint) {
    return {
      ok: false,
      code: 'APPROVAL_ARGS_MISMATCH',
      message: `Security block: requested action/args/origin do not match human-approved ticket "${ticketId}"!`
    };
  }

  // Consume atomically (single-use) via OS-kernel O_CREAT | O_EXCL claim file to prevent TOCTOU races
  const safeId = String(ticketId || '').replace(/[^a-zA-Z0-9_-]/g, '');
  const claimPath = path.join(storeDir, `${safeId}.consumed.lock`);
  let claimHandle = null;
  try {
    claimHandle = await fs.open(claimPath, 'wx', 0o600);
  } catch (err) {
    if (err?.code === 'EEXIST') {
      return { ok: false, code: 'APPROVAL_ALREADY_CONSUMED', message: `Ticket "${ticketId}" was already used (single-use)` };
    }
    throw err;
  }
  try {
    ticket.status = 'CONSUMED';
    ticket.consumedAt = new Date().toISOString();
    await fs.writeFile(ticketFilePath(storeDir, ticketId), JSON.stringify(ticket, null, 2), { mode: 0o600 });
    await claimHandle.writeFile(ticket.consumedAt, 'utf8');
  } finally {
    await claimHandle.close().catch(() => {});
  }
  return { ok: true, ticket };
}
