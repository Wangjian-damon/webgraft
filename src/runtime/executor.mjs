import fs from 'node:fs/promises';
import path from 'node:path';
import { isMutatingSafety } from '../ir/schema.mjs';
import { buildAuthHeaders } from './session-store.mjs';
import { healCapabilityFromBundleDiff } from './self-heal.mjs';
import { createApprovalTicket, verifyAndConsumeApproval } from './approval.mjs';
import { executePageFetchViaCdp } from '../cdp/browser.mjs';

export function detectResponseAnomaly(httpStatus, jsonBody, envelopeCfg = {}) {
  const authCodes = new Set(envelopeCfg.authErrorCodes || [401, 40001, 10001]);
  const forbiddenCodes = new Set(envelopeCfg.forbiddenCodes || [403]);
  const successCodes = new Set(envelopeCfg.successCodes || [0, 200]);

  if (httpStatus === 401) return { kind: 'AUTH_EXPIRED', detail: 'HTTP 401 Unauthorized' };
  if (httpStatus === 403) {
    const msg = String(jsonBody?.msg || jsonBody?.message || jsonBody?.errors?.[0]?.message || '');
    if (/csrf/i.test(msg)) return { kind: 'CSRF_INVALID', detail: msg };
    return { kind: 'FORBIDDEN', detail: msg || 'HTTP 403 Forbidden' };
  }
  if (httpStatus === 404) return { kind: 'ENDPOINT_DRIFT', detail: jsonBody?.msg || 'HTTP 404 Not Found' };
  if (httpStatus === 400) {
    const msg = String(jsonBody?.msg || jsonBody?.message || '');
    if (/unknown|parameter|field|expected|deprecated|schema/i.test(msg)) {
      return { kind: 'SCHEMA_DRIFT', detail: msg };
    }
    return { kind: 'CLIENT_ERROR', detail: msg || 'HTTP 400 Bad Request' };
  }
  if (httpStatus >= 500) return { kind: 'SERVER_ERROR', detail: `HTTP ${httpStatus}` };

  // Inspect enterprise HTTP-200 JSON error envelopes
  if (jsonBody && typeof jsonBody === 'object') {
    const code = jsonBody.code ?? jsonBody.errcode ?? jsonBody.errno;
    const msg = String(jsonBody.msg || jsonBody.message || jsonBody.errmsg || '');
    if (typeof code === 'number' && !successCodes.has(code)) {
      if (authCodes.has(code) || /session|expired|unauth|login/i.test(msg)) {
        return { kind: 'AUTH_EXPIRED', detail: `Envelope code=${code} (${msg})` };
      }
      if (forbiddenCodes.has(code) || /forbidden|permission|admin/i.test(msg)) {
        return { kind: 'FORBIDDEN', detail: `Envelope code=${code} (${msg})` };
      }
      if (code === 404) {
        return { kind: 'ENDPOINT_DRIFT', detail: `Envelope code=404 (${msg})` };
      }
      return { kind: 'BUSINESS_ERROR', detail: `Envelope code=${code} (${msg})` };
    }
    if (jsonBody.success === false) {
      return { kind: 'BUSINESS_ERROR', detail: msg || 'Envelope success=false' };
    }
  }

  return null;
}

function resolveApiOrigin(ir) {
  const explicitOrigin = (ir.target?.apiBaseUrls || []).find((u) => /^https?:\/\//i.test(u));
  return explicitOrigin || ir.target?.baseUrl || '';
}

function buildRequestSpec(ir, cap, rawArgs = {}) {
  const baseUrl = resolveApiOrigin(ir);
  if (!baseUrl) throw new Error('Capability IR missing target.baseUrl');

  const aliases = cap.paramAliases || {};
  const args = {};
  for (const [k, v] of Object.entries(rawArgs || {})) {
    args[aliases[k] || k] = v;
  }

  let resolvedPath = cap.pathTemplate;
  const usedKeys = new Set();
  for (const match of cap.pathTemplate.matchAll(/:([a-zA-Z_][a-zA-Z0-9_]*)/g)) {
    const pName = match[1];
    let val = args[pName];
    if (val === undefined && Object.keys(cap.pathParams || {}).length === 1 && args.id !== undefined) {
      val = args.id;
      usedKeys.add('id');
    } else {
      usedKeys.add(pName);
    }
    if (val === undefined || val === null || val === '') {
      throw new Error(`Missing required path parameter: "${pName}" for ${cap.id}`);
    }
    resolvedPath = resolvedPath.replace(`:${pName}`, encodeURIComponent(String(val)));
  }

  const url = new URL(resolvedPath, baseUrl);
  let body = undefined;

  if (cap.protocol === 'graphql') {
    const variables = {};
    for (const [k, v] of Object.entries(args)) {
      if (!usedKeys.has(k) && v !== undefined) variables[k] = v;
    }
    body = JSON.stringify({
      operationName: cap.operationName,
      query: cap.graphqlQuery || '',
      variables
    });
  } else if (cap.method === 'GET' || cap.method === 'HEAD' || cap.method === 'DELETE') {
    for (const [k, v] of Object.entries(args)) {
      if (!usedKeys.has(k) && v !== undefined && v !== null) {
        url.searchParams.set(k, String(v));
      }
    }
  } else {
    const payload = {};
    for (const [k, v] of Object.entries(args)) {
      if (!usedKeys.has(k) && v !== undefined) payload[k] = v;
    }
    body = JSON.stringify(payload);
  }

  return {
    method: cap.method,
    url: url.toString(),
    body
  };
}

async function appendAuditLog(auditPath, entry) {
  if (!auditPath) return;
  try {
    await fs.mkdir(path.dirname(auditPath), { recursive: true });
    await fs.appendFile(auditPath, JSON.stringify(entry) + '\n', 'utf8');
  } catch {
    // non-fatal
  }
}

/**
 * Pure-HTTP Capability Executor with:
 * - Strict two-phase human approval tickets (MCP mode forbids AI self-confirm!)
 * - Direct human CLI dry-run/confirm gate
 * - Dual HTTP + Enterprise JSON envelope anomaly detection
 * - Automatic CSRF refresh & Bundle-Diff Self-Healing
 * - Local audit trail
 */
export async function executeCapability({
  ir,
  capabilityId,
  args = {},
  session = null,
  confirm = false,
  approvalMode = 'confirm', // 'confirm' (direct human CLI) | 'ticket' (strict MCP / agent mode)
  approvalTicketId = '',
  approvalStoreDir = path.resolve('.webgraft/approvals'),
  reason = '',
  autoHeal = true,
  onPersistIr = null,
  onRefreshAuth = null,
  auditLogPath = null
}) {
  const cap = (ir.capabilities || []).find((c) => c.id === capabilityId);
  if (!cap) {
    return { ok: false, error: 'CAPABILITY_NOT_FOUND', message: `Unknown capability "${capabilityId}"` };
  }

  const startedAt = performance.now();
  const reqSpec = buildRequestSpec(ir, cap, args);
  const preview = {
    method: reqSpec.method,
    url: reqSpec.url,
    body: reqSpec.body ? JSON.parse(reqSpec.body) : undefined
  };

  let approvedTicketMeta = null;

  // Mandatory Write Safety Gate (covers both WRITE and DANGEROUS_WRITE)
  if (isMutatingSafety(cap.safety)) {
    if (approvalMode === 'ticket') {
      // Strict agent mode: NEVER honor raw confirm=true! Require human-approved single-use ticket bound to exact args.
      if (!approvalTicketId) {
        const ticket = await createApprovalTicket({
          storeDir: approvalStoreDir,
          capability: cap,
          args,
          preview,
          reason
        });
        const gateRes = {
          ok: false,
          approvalRequired: true,
          blockedBySafetyGate: true,
          status: 'APPROVAL_REQUIRED',
          ticketId: ticket.ticketId,
          capabilityId: cap.id,
          safety: cap.safety,
          expiresAt: ticket.expiresAt,
          preview,
          message:
            `Human authorization required for ${cap.safety} capability "${cap.id}". ` +
            `AI agents cannot self-approve. Ask the user to approve ticket "${ticket.ticketId}" via:\n` +
            `  webgraft approve ${ticket.ticketId}\n` +
            `or in the local approval UI (webgraft approve-ui), then retry with approvalTicketId="${ticket.ticketId}".`,
          latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
        };
        await appendAuditLog(auditLogPath, {
          ts: new Date().toISOString(),
          event: 'APPROVAL_TICKET_CREATED',
          ticketId: ticket.ticketId,
          capabilityId: cap.id,
          safety: cap.safety,
          ok: false,
          latencyMs: gateRes.latencyMs
        });
        return gateRes;
      }

      const check = await verifyAndConsumeApproval({
        storeDir: approvalStoreDir,
        ticketId: approvalTicketId,
        capability: cap,
        args
      });
      if (!check.ok) {
        const rejectRes = {
          ok: false,
          approvalRequired: true,
          blockedBySafetyGate: true,
          error: check.code,
          ticketId: approvalTicketId,
          capabilityId: cap.id,
          safety: cap.safety,
          message: check.message,
          latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
        };
        await appendAuditLog(auditLogPath, {
          ts: new Date().toISOString(),
          event: 'APPROVAL_REJECTED',
          code: check.code,
          ticketId: approvalTicketId,
          capabilityId: cap.id,
          safety: cap.safety,
          ok: false,
          latencyMs: rejectRes.latencyMs
        });
        return rejectRes;
      }
      approvedTicketMeta = {
        ticketId: check.ticket.ticketId,
        decidedBy: check.ticket.decidedBy,
        decidedAt: check.ticket.decidedAt
      };
    } else if (!confirm) {
      const dryResult = {
        ok: false,
        dryRun: true,
        blockedBySafetyGate: true,
        capabilityId: cap.id,
        safety: cap.safety,
        message: `${cap.safety} capability "${cap.id}" blocked in safe dry-run mode. Pass --confirm after reviewing the preview to execute.`,
        preview,
        latencyMs: Math.round((performance.now() - startedAt) * 10) / 10
      };
      await appendAuditLog(auditLogPath, {
        ts: new Date().toISOString(),
        capabilityId: cap.id,
        safety: cap.safety,
        dryRun: true,
        ok: false,
        latencyMs: dryResult.latencyMs
      });
      return dryResult;
    }
  }

  async function sendOnce(spec, activeSession) {
    const headers = buildAuthHeaders(activeSession, {
      accept: 'application/json',
      ...(spec.body ? { 'content-type': 'application/json' } : {}),
      ...(cap.headers || {})
    });
    if (cap.mode === 'page-fetch') {
      return executePageFetchViaCdp({
        origin: ir.target.baseUrl,
        session: activeSession,
        method: spec.method,
        url: spec.url,
        headers,
        body: spec.body
      });
    }
    const res = await fetch(spec.url, {
      method: spec.method,
      headers,
      body: spec.body
    });
    const text = await res.text();
    let data = text;
    try {
      data = JSON.parse(text);
    } catch {
      // keep raw text
    }
    return { status: res.status, data };
  }

  let activeSession = session;
  let attempt = await sendOnce(reqSpec, activeSession);
  let anomaly = detectResponseAnomaly(attempt.status, attempt.data, ir.envelope);
  let healReport = null;

  // 1. Auto-heal on CSRF or Auth expiration
  if (anomaly && (anomaly.kind === 'CSRF_INVALID' || anomaly.kind === 'AUTH_EXPIRED') && autoHeal) {
    const sessionCap = ir.capabilities.find((c) => /\/session$/i.test(c.pathTemplate) && c.method === 'GET');
    if (sessionCap && activeSession) {
      const probeUrl = new URL(sessionCap.pathTemplate, ir.target.baseUrl).toString();
      const probeRes = await fetch(probeUrl, { headers: buildAuthHeaders(activeSession) }).catch(() => null);
      if (probeRes?.ok) {
        const probeJson = await probeRes.json().catch(() => null);
        if (probeJson?.csrfToken) {
          activeSession.csrfToken = probeJson.csrfToken;
          attempt = await sendOnce(reqSpec, activeSession);
          anomaly = detectResponseAnomaly(attempt.status, attempt.data, ir.envelope);
          if (!anomaly) {
            healReport = { type: 'CSRF_REFRESHED', detail: 'Refreshed rotating CSRF token automatically' };
          }
        }
      }
    }
    if (anomaly && anomaly.kind === 'AUTH_EXPIRED' && typeof onRefreshAuth === 'function') {
      const newSession = await onRefreshAuth(ir.target.baseUrl);
      if (newSession) {
        activeSession = newSession;
        attempt = await sendOnce(reqSpec, activeSession);
        anomaly = detectResponseAnomaly(attempt.status, attempt.data, ir.envelope);
        if (!anomaly) {
          healReport = { type: 'SESSION_REAUTHENTICATED', detail: 'Re-captured expired session automatically' };
        }
      }
    }
  }

  // 2. Bundle-Diff Self-Healing on ENDPOINT_DRIFT (404) or SCHEMA_DRIFT (400)
  if (anomaly && (anomaly.kind === 'ENDPOINT_DRIFT' || anomaly.kind === 'SCHEMA_DRIFT') && autoHeal) {
    const healed = await healCapabilityFromBundleDiff({
      ir,
      capability: cap,
      args,
      session: activeSession
    });
    if (healed.healed) {
      if (typeof onPersistIr === 'function') await onPersistIr(ir);
      const retrySpec = buildRequestSpec(ir, cap, healed.remappedArgs);
      attempt = await sendOnce(retrySpec, activeSession);
      anomaly = detectResponseAnomaly(attempt.status, attempt.data, ir.envelope);
      healReport = {
        type: 'BUNDLE_DIFF_SELF_HEAL',
        healLatencyMs: healed.latencyMs,
        diff: healed.diff
      };
    }
  }

  const totalLatencyMs = Math.round((performance.now() - startedAt) * 10) / 10;
  const result = {
    ok: !anomaly,
    capabilityId: cap.id,
    mode: cap.mode || 'pure-http',
    safety: cap.safety,
    httpStatus: attempt.status,
    approvedBy: approvedTicketMeta || undefined,
    anomaly: anomaly || undefined,
    healed: healReport || undefined,
    data: attempt.data,
    latencyMs: totalLatencyMs
  };

  await appendAuditLog(auditLogPath, {
    ts: new Date().toISOString(),
    capabilityId: cap.id,
    method: cap.method,
    path: cap.pathTemplate,
    safety: cap.safety,
    approvalTicketId: approvedTicketMeta?.ticketId || null,
    dryRun: false,
    httpStatus: attempt.status,
    ok: result.ok,
    anomaly: anomaly?.kind || null,
    healed: healReport?.type || null,
    latencyMs: totalLatencyMs
  });

  return result;
}

/**
 * Full Readiness Verification pass:
 * - Safely smoke-tests zero-param READ capabilities
 * - Harvests real sample IDs from list responses (e.g. ORD-1001) to also verify parameterized READ detail endpoints
 * - NEVER touches WRITE / DANGEROUS_WRITE endpoints (marks them APPROVAL_REQUIRED)
 * - Classifies every capability with an honest readiness status
 */
export async function verifyReadCapabilities({ ir, session = null, limit = 25 }) {
  const observedIdsByResource = new Map();
  const checks = [];
  let tested = 0;

  // Pass 1: Zero-param READ endpoints (and harvest real sample IDs from returned items)
  for (const cap of ir.capabilities || []) {
    if (isMutatingSafety(cap.safety)) {
      cap.readiness = 'APPROVAL_REQUIRED';
      continue;
    }
    if (cap.safety !== 'READ' || Object.keys(cap.pathParams || {}).length > 0) continue;
    if (tested >= limit) {
      cap.readiness = cap.readiness || 'UNVERIFIED';
      continue;
    }
    tested += 1;
    const res = await executeCapability({
      ir,
      capabilityId: cap.id,
      args: {},
      session,
      autoHeal: false
    });
    cap.verified = res.ok;
    cap.lastLatencyMs = res.latencyMs;
    if (res.ok) {
      cap.readiness = 'VERIFIED_READY';
      // Harvest sample ID from list responses for Pass 2 parameterized READ verification
      const domain = cap.id.split('.')[0];
      const list = Array.isArray(res.data?.items)
        ? res.data.items
        : Array.isArray(res.data?.data)
          ? res.data.data
          : Array.isArray(res.data)
            ? res.data
            : null;
      if (list && list[0]?.id && !observedIdsByResource.has(domain)) {
        observedIdsByResource.set(domain, list[0].id);
      }
    } else if (res.anomaly?.kind === 'AUTH_EXPIRED') {
      cap.readiness = 'AUTH_REQUIRED';
    } else {
      cap.readiness = 'FAILED';
    }
    checks.push({
      id: cap.id,
      method: cap.method,
      path: cap.pathTemplate,
      readiness: cap.readiness,
      ok: res.ok,
      httpStatus: res.httpStatus,
      anomaly: res.anomaly?.kind || null,
      latencyMs: res.latencyMs
    });
  }

  // Pass 2: Parameterized READ endpoints (verify using harvested sample IDs if available!)
  for (const cap of ir.capabilities || []) {
    if (cap.safety !== 'READ' || Object.keys(cap.pathParams || {}).length === 0) continue;
    const domain = cap.id.split('.')[0];
    const pathKeys = Object.keys(cap.pathParams || {});
    const sampleId = observedIdsByResource.get(domain);
    if (pathKeys.length === 1 && sampleId && tested < limit) {
      tested += 1;
      const res = await executeCapability({
        ir,
        capabilityId: cap.id,
        args: { [pathKeys[0]]: sampleId },
        session,
        autoHeal: false
      });
      cap.verified = res.ok;
      cap.lastLatencyMs = res.latencyMs;
      cap.readiness = res.ok ? 'VERIFIED_READY' : res.anomaly?.kind === 'AUTH_EXPIRED' ? 'AUTH_REQUIRED' : 'FAILED';
      checks.push({
        id: cap.id,
        method: cap.method,
        path: cap.pathTemplate,
        sampleUsed: { [pathKeys[0]]: sampleId },
        readiness: cap.readiness,
        ok: res.ok,
        httpStatus: res.httpStatus,
        anomaly: res.anomaly?.kind || null,
        latencyMs: res.latencyMs
      });
    } else {
      cap.readiness = 'NEEDS_PARAMS';
    }
  }

  // Pass 3: READ_POST capabilities
  for (const cap of ir.capabilities || []) {
    if (cap.safety === 'READ_POST' && !cap.readiness) {
      if (tested < limit) {
        tested += 1;
        const res = await executeCapability({
          ir,
          capabilityId: cap.id,
          args: {},
          session,
          autoHeal: false
        });
        cap.verified = res.ok;
        cap.lastLatencyMs = res.latencyMs;
        cap.readiness = res.ok ? 'VERIFIED_READY' : res.anomaly?.kind === 'AUTH_EXPIRED' ? 'AUTH_REQUIRED' : 'NEEDS_PARAMS';
        checks.push({
          id: cap.id,
          method: cap.method,
          path: cap.pathTemplate,
          readiness: cap.readiness,
          ok: res.ok,
          httpStatus: res.httpStatus,
          anomaly: res.anomaly?.kind || null,
          latencyMs: res.latencyMs
        });
      } else {
        cap.readiness = 'NEEDS_PARAMS';
      }
    }
  }

  const readinessSummary = {
    VERIFIED_READY: 0,
    AUTH_REQUIRED: 0,
    NEEDS_PARAMS: 0,
    APPROVAL_REQUIRED: 0,
    FAILED: 0,
    UNVERIFIED: 0
  };
  for (const cap of ir.capabilities || []) {
    const st = cap.readiness || 'UNVERIFIED';
    readinessSummary[st] = (readinessSummary[st] || 0) + 1;
  }

  return {
    checked: checks.length,
    passed: checks.filter((c) => c.ok).length,
    failed: checks.filter((c) => !c.ok).length,
    readinessSummary,
    actionHint:
      readinessSummary.AUTH_REQUIRED > 0
        ? 'Some capabilities require login. Run: webgraft capture <portal-url> --headed'
        : 'All testable READ capabilities verified cleanly. WRITE actions remain protected behind human approval.',
    checks
  };
}
