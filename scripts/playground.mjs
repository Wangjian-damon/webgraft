import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { URL } from 'node:url';
import { startEnterpriseErpFixture } from '../fixtures/enterprise-erp/server.mjs';
import { analyzeLiveUrl, analyzeLocalDirectory } from '../src/extract/bundle-loader.mjs';
import { mergeCapabilities, isMutatingSafety } from '../src/ir/schema.mjs';
import { captureSessionViaCdp } from '../src/cdp/browser.mjs';
import { saveSession } from '../src/runtime/session-store.mjs';
import { executeCapability, verifyReadCapabilities } from '../src/runtime/executor.mjs';
import { decideApprovalTicket, listApprovalTickets } from '../src/runtime/approval.mjs';
import { matchUserIntent } from '../src/runtime/intent-router.mjs';
import { renderCapabilitiesPlaybook } from '../src/runtime/playbook.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const REPO_SRC = path.resolve(ROOT, 'fixtures/enterprise-erp/repo-src');
const APPROVAL_DIR = path.resolve(ROOT, '.webgraft/approvals');
const AUDIT_PATH = path.resolve(ROOT, '.webgraft/audit.jsonl');
const SESSION_PATH = path.resolve(ROOT, '.webgraft/session.json');
const IR_PATH = path.resolve(ROOT, 'capabilities.json');
const PLAYBOOK_PATH = path.resolve(ROOT, 'CAPABILITIES.md');

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body)
  });
  res.end(body);
}

async function readJson(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  return raw ? JSON.parse(raw) : {};
}

function renderStudioHtml({ erpUrl, uiCsrf }) {
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>WebGraft · Local Interactive Experience</title>
  <style>
    :root {
      --bg: #070b14; --panel: #0f1626; --panel2: #141d31; --border: #23304a;
      --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; --green: #22c55e;
      --amber: #f59e0b; --red: #ef4444; --purple: #a78bfa;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Segoe UI", sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
    .wrap { max-width: 1180px; margin: 0 auto; padding: 24px 20px 60px; }
    header { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 20px; }
    h1 { margin: 0; font-size: 22px; display: flex; align-items: center; gap: 10px; }
    .tag { font-size: 11px; padding: 2px 8px; border-radius: 999px; background: rgba(56,189,248,.15); color: var(--accent); border: 1px solid rgba(56,189,248,.35); }
    .sub { color: var(--muted); font-size: 13px; margin-top: 6px; }
    .controls { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    button { border: 1px solid var(--border); background: var(--panel2); color: var(--text); padding: 8px 13px; border-radius: 8px; font-size: 13px; font-weight: 600; cursor: pointer; transition: .15s; }
    button:hover { border-color: var(--accent); }
    .btn-primary { background: #0284c7; border-color: #0284c7; color: #fff; }
    .btn-primary:hover { background: #0369a1; }
    .btn-green { background: #15803d; border-color: #16a34a; color: #fff; }
    .btn-red { background: #991b1b; border-color: #dc2626; color: #fff; }
    .btn-amber { background: #92400e; border-color: #d97706; color: #fff; }
    .grid { display: grid; grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr); gap: 18px; }
    @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
    .card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 18px; margin-bottom: 16px; }
    .card h2 { margin: 0 0 12px; font-size: 15px; display: flex; justify-content: space-between; align-items: center; }
    .ask-row { display: flex; gap: 8px; }
    input[type="text"] { flex: 1; background: #060a12; border: 1px solid var(--border); color: #fff; padding: 10px 13px; border-radius: 8px; font-size: 14px; outline: none; }
    input[type="text"]:focus { border-color: var(--accent); }
    .pills { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
    .pill { font-size: 12px; padding: 5px 10px; border-radius: 999px; background: #0b1220; border: 1px solid var(--border); color: #cbd5e1; cursor: pointer; }
    .pill:hover { border-color: var(--accent); color: #fff; }
    pre { background: #04070f; border: 1px solid #1b2538; padding: 12px; border-radius: 8px; overflow: auto; font-size: 12px; color: #cbd5e1; max-height: 300px; margin: 10px 0 0; }
    .badge { display: inline-block; font-size: 11px; font-weight: 700; padding: 2px 7px; border-radius: 999px; margin-right: 6px; }
    .b-read { background: rgba(34,197,94,.16); color: #4ade80; }
    .b-write { background: rgba(245,158,11,.16); color: #fbbf24; }
    .b-danger { background: rgba(239,68,68,.18); color: #f87171; }
    .b-info { background: rgba(56,189,248,.16); color: #38bdf8; }
    .ticket { background: #0b1120; border: 1px solid #2b3a55; border-radius: 10px; padding: 12px; margin-bottom: 10px; }
    .cap-row { display: flex; justify-content: space-between; align-items: center; gap: 8px; padding: 7px 0; border-bottom: 1px solid rgba(35,48,74,.5); font-size: 12px; }
    .cap-row:last-child { border-bottom: 0; }
    .muted { color: var(--muted); font-size: 12px; }
    .audit-item { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; padding: 6px 8px; border-bottom: 1px solid #182234; }
    a { color: var(--accent); text-decoration: none; }
    .status-strip { display: flex; gap: 14px; flex-wrap: wrap; font-size: 12px; margin-top: 8px; color: #cbd5e1; }
  </style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>WebGraft Live Studio <span class="tag">v0.1 Interactive Experience</span></h1>
      <div class="sub">用自然语言直接操控编译后的老旧 ERP 后台（纯 HTTP 毫秒执行 · 继承 RBAC · 防 AI 篡改审批 · 发版自愈）</div>
      <div class="status-strip" id="status-strip">Loading runtime state...</div>
    </div>
    <div class="controls">
      <button id="btn-role">Switch Role: <span id="role-label">...</span></button>
      <button id="btn-upgrade" class="btn-amber">Simulate Portal Upgrade (v1 → v2)</button>
      <button id="btn-reset">Reset ERP to v1</button>
      <a href="${erpUrl}" target="_blank"><button type="button">Open Raw ERP Portal ↗</button></a>
    </div>
  </header>

  <div class="grid">
    <div>
      <section class="card">
        <h2>1. 自然语言指令台（不懂接口名直接说人话）</h2>
        <div class="ask-row">
          <input id="prompt-input" type="text" placeholder="试试：帮我查一下 Acme 待审批的订单 / 帮我把 ORD-1002 退款" value="帮我查一下 Acme 待审批的订单" />
          <button id="btn-ask" class="btn-primary">发送指令</button>
        </div>
        <div class="pills">
          <span class="pill" data-q="帮我查一下 Acme 待审批的订单">🔍 查 Acme 待审批订单</span>
          <span class="pill" data-q="Check stock levels in US-WEST warehouse">📦 查 US-WEST 隐藏库存接口</span>
          <span class="pill" data-q="查看企业版客户概览">🌐 GraphQL 查企业版客户</span>
          <span class="pill" data-q="帮我把 ORD-1001 审批通过">✍️ 审批 ORD-1001（需授权）</span>
          <span class="pill" data-q="帮我把 ORD-1002 退款">🔴 退款 ORD-1002（高危+RBAC）</span>
          <span class="pill" data-q="帮我查一下 Initech 的订单">⚡ 发版 v2 后测自动自愈</span>
        </div>
        <div id="result-meta" style="margin-top: 12px; font-size: 13px;"></div>
        <pre id="result-box">点击上方快捷体验按钮，或输入任意中/英文自然语言需求...</pre>
      </section>

      <section class="card">
        <h2>2. 敏感操作人类审批队列 <span class="muted">AI 无法自批 · 参数 SHA-256 绑定 · 单次有效</span></h2>
        <div id="approvals-box" class="muted">暂无待审批票据。试着发送一条「审批」或「退款」指令！</div>
      </section>
    </div>

    <div>
      <section class="card">
        <h2>3. 编译后能力图谱与就绪状态 <span id="cap-count" class="muted"></span></h2>
        <div id="caps-box"></div>
      </section>

      <section class="card">
        <h2>4. 实时安全审计日志 <span class="muted">.webgraft/audit.jsonl</span></h2>
        <div id="audit-box" style="max-height: 260px; overflow: auto;"></div>
      </section>
    </div>
  </div>
</div>

<script>
const CSRF = ${JSON.stringify(uiCsrf)};
const $ = (id) => document.getElementById(id);

async function api(path, body) {
  const res = await fetch(path, body ? {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-ui-csrf': CSRF },
    body: JSON.stringify(body)
  } : {});
  return res.json();
}

function renderState(st) {
  $('role-label').textContent = st.role;
  $('btn-upgrade').textContent = st.erpVersion === 'v1'
    ? 'Simulate Portal Upgrade (v1 → v2)'
    : 'ERP is on v2 (Active!)';
  $('status-strip').innerHTML =
    '<span><b>ERP Version:</b> ' + st.erpVersion + '</span>' +
    '<span><b>Logged-in Role:</b> ' + st.role + '</span>' +
    '<span><b>Bundle Hash:</b> <code>' + st.bundleHash.slice(0, 10) + '</code></span>' +
    '<span><b>Readiness:</b> ' + st.readiness.VERIFIED_READY + ' VERIFIED_READY · ' + st.readiness.APPROVAL_REQUIRED + ' APPROVAL_REQUIRED</span>';

  $('cap-count').textContent = st.capabilities.length + ' capabilities';
  $('caps-box').innerHTML = st.capabilities.map(c => {
    const cls = c.safety === 'DANGEROUS_WRITE' ? 'b-danger' : c.safety === 'WRITE' ? 'b-write' : 'b-read';
    return '<div class="cap-row">' +
      '<div><span class="badge ' + cls + '">' + c.safety + '</span><code>' + c.id + '</code><div class="muted">' + c.method + ' ' + c.pathTemplate + (c.operationName ? ' #' + c.operationName : '') + '</div></div>' +
      '<span class="badge b-info">' + (c.readiness || 'UNVERIFIED') + '</span>' +
    '</div>';
  }).join('');

  if (!st.tickets.length) {
    $('approvals-box').innerHTML = '<div class="muted">暂无待审批票据。试着发送「审批 ORD-1001」或「退款 ORD-1002」！</div>';
  } else {
    $('approvals-box').innerHTML = st.tickets.slice(0, 6).map(t => {
      const cls = t.safety === 'DANGEROUS_WRITE' ? 'b-danger' : 'b-write';
      const btns = t.status === 'PENDING'
        ? '<div style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap">' +
            '<button class="btn-green" onclick="decideTicket(\\'' + t.ticketId + '\\', \\'APPROVE_EXEC\\')">✔ 人类批准并立即执行</button>' +
            '<button class="btn-amber" onclick="simulateTamper(\\'' + t.ticketId + '\\')">🚨 模拟 AI 篡改参数攻击</button>' +
            '<button class="btn-red" onclick="decideTicket(\\'' + t.ticketId + '\\', \\'DENY\\')">✖ 拒绝</button>' +
          '</div>'
        : '<div class="muted" style="margin-top:6px">Status: <b>' + t.status + '</b>' + (t.decidedBy ? ' (' + t.decidedBy + ')' : '') + '</div>';
      return '<div class="ticket">' +
        '<div><span class="badge ' + cls + '">' + t.safety + '</span><span class="badge b-info">' + t.status + '</span><code>' + t.ticketId + '</code></div>' +
        '<div style="margin-top:6px"><b>' + t.capabilityId + '</b> · <code>' + t.method + ' ' + (t.preview?.url || t.pathTemplate) + '</code></div>' +
        '<pre style="margin-top:6px;max-height:110px">' + JSON.stringify(t.args, null, 2) + '</pre>' +
        btns +
      '</div>';
    }).join('');
  }

  $('audit-box').innerHTML = (st.audit || []).slice(-12).reverse().map(a =>
    '<div class="audit-item">' +
      (a.ok ? '🟢' : a.event === 'APPROVAL_REJECTED' ? '🚨' : '🟡') + ' ' +
      (a.event || a.capabilityId) + ' · ' +
      (a.healed ? '⚡' + a.healed + ' · ' : '') +
      (a.anomaly ? a.anomaly + ' · ' : '') +
      (a.code ? a.code + ' · ' : '') +
      (a.latencyMs != null ? a.latencyMs + 'ms' : '') +
    '</div>'
  ).join('') || '<div class="muted">No audit events yet.</div>';
}

async function refresh() {
  const st = await api('/api/state');
  renderState(st);
}

async function sendPrompt(q) {
  $('prompt-input').value = q;
  $('result-meta').innerHTML = '<span class="muted">Routing intent & executing via pure HTTP...</span>';
  const res = await api('/api/ask', { prompt: q });
  const rec = res.match?.recommended;
  let metaHtml = rec
    ? '<span class="badge b-info">Matched: ' + rec.capabilityId + '</span>' +
      '<span class="badge ' + (rec.safety === 'DANGEROUS_WRITE' ? 'b-danger' : rec.safety === 'WRITE' ? 'b-write' : 'b-read') + '">' + rec.safety + '</span>'
    : '<span class="badge b-danger">No match</span>';
  if (res.execution?.latencyMs != null) {
    metaHtml += '<span class="badge b-read">⚡ ' + res.execution.latencyMs + ' ms (0 Chrome)</span>';
  }
  if (res.execution?.healed) {
    metaHtml += '<span class="badge b-info">🔥 SELF-HEALED: ' + res.execution.healed.diff.oldPath + ' → ' + res.execution.healed.diff.newPath + '</span>';
  }
  if (res.execution?.status === 'APPROVAL_REQUIRED') {
    metaHtml += '<span class="badge b-write">🛡 已拦截！请在下方审批队列确认票据 ' + res.execution.ticketId + '</span>';
  }
  $('result-meta').innerHTML = metaHtml;
  $('result-box').textContent = JSON.stringify(res, null, 2);
  await refresh();
}

window.decideTicket = async (ticketId, action) => {
  const res = await api('/api/decide', { ticketId, action });
  $('result-meta').innerHTML = res.execution?.ok
    ? '<span class="badge b-read">✔ 人类批准并执行成功 (' + res.execution.latencyMs + ' ms)</span>'
    : '<span class="badge b-danger">结果: ' + (res.execution?.anomaly?.kind || res.status || res.error) + '</span>';
  $('result-box').textContent = JSON.stringify(res, null, 2);
  await refresh();
};

window.simulateTamper = async (ticketId) => {
  const res = await api('/api/tamper-test', { ticketId });
  $('result-meta').innerHTML = '<span class="badge b-danger">🚨 防篡改演练：批准后 AI 偷改订单号 → 被拦截 (' + res.tamperResult?.error + ')</span>';
  $('result-box').textContent = JSON.stringify(res, null, 2);
  await refresh();
};

$('btn-ask').onclick = () => sendPrompt($('prompt-input').value);
$('prompt-input').onkeydown = (e) => { if (e.key === 'Enter') sendPrompt($('prompt-input').value); };
document.querySelectorAll('.pill').forEach(el => { el.onclick = () => sendPrompt(el.dataset.q); });
$('btn-role').onclick = async () => { await api('/api/switch-role', {}); await refresh(); };
$('btn-upgrade').onclick = async () => {
  const r = await api('/api/upgrade', {});
  $('result-meta').innerHTML = '<span class="badge b-write">⚡ ERP 已热升级到 ' + r.version + '（旧接口 /api/v1/orders 已 404，参数改名为 searchTerm）— 现在点「发版 v2 后测自动自愈」试试！</span>';
  await refresh();
};
$('btn-reset').onclick = async () => {
  await api('/api/reset', {});
  $('result-meta').innerHTML = '<span class="badge b-info">已重置 ERP 到 v1 并重新编译。</span>';
  await refresh();
};

refresh();
</script>
</body>
</html>`;
}

async function main() {
  const erpPort = Number(process.env.ERP_PORT || 4180);
  const studioPort = Number(process.env.STUDIO_PORT || 4179);
  const uiCsrf = crypto.randomBytes(16).toString('hex');

  const erp = await startEnterpriseErpFixture({ port: erpPort, version: 'v1' });
  let currentRole = 'admin';
  let activeSession = null;
  let ir = null;
  let lastVerify = null;

  async function captureRole(role) {
    const cap = await captureSessionViaCdp(erp.baseUrl, {
      async interact(browser) {
        await browser.evaluate(`(async () => {
          document.getElementById('username').value = ${JSON.stringify(role)};
          document.getElementById('btn-login').click();
          await new Promise(r => setTimeout(r, 120));
        })()`);
      }
    });
    currentRole = role;
    activeSession = cap.session;
    await saveSession(SESSION_PATH, activeSession);
    return cap;
  }

  async function compileFresh(role = currentRole) {
    const [bundleRes, repoRes, cap] = await Promise.all([
      analyzeLiveUrl(erp.baseUrl),
      analyzeLocalDirectory(REPO_SRC, { evidenceTag: 'repo' }),
      captureRole(role)
    ]);
    ir = mergeCapabilities([...bundleRes.capabilities, ...repoRes.capabilities, ...cap.runtimeCandidates], {
      baseUrl: erp.baseUrl,
      bundleHash: bundleRes.bundleHash,
      chunkCount: bundleRes.chunkCount
    });
    lastVerify = await verifyReadCapabilities({ ir, session: activeSession });
    await fs.writeFile(IR_PATH, JSON.stringify(ir, null, 2), 'utf8');
    await fs.writeFile(PLAYBOOK_PATH, renderCapabilitiesPlaybook(ir, { portalName: 'acme-erp' }), 'utf8');
  }

  await fs.rm(APPROVAL_DIR, { recursive: true, force: true }).catch(() => {});
  await fs.rm(AUDIT_PATH, { force: true }).catch(() => {});
  await compileFresh('admin');

  async function readAuditTail() {
    try {
      const raw = await fs.readFile(AUDIT_PATH, 'utf8');
      return raw
        .trim()
        .split('\n')
        .filter(Boolean)
        .map((line) => JSON.parse(line));
    } catch {
      return [];
    }
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host}`);

    if (req.method === 'GET' && url.pathname === '/') {
      const html = renderStudioHtml({ erpUrl: erp.baseUrl, uiCsrf });
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(html);
      return;
    }

    if (req.method === 'GET' && url.pathname === '/api/state') {
      const tickets = await listApprovalTickets(APPROVAL_DIR);
      const audit = await readAuditTail();
      return sendJson(res, 200, {
        erpUrl: erp.baseUrl,
        erpVersion: erp.getVersion(),
        role: currentRole,
        bundleHash: ir.target.bundleHash,
        readiness: lastVerify.readinessSummary,
        capabilities: ir.capabilities,
        tickets,
        audit
      });
    }

    if (req.method === 'POST') {
      if (req.headers['x-ui-csrf'] !== uiCsrf) {
        return sendJson(res, 403, { ok: false, error: 'INVALID_UI_CSRF' });
      }
      const body = await readJson(req);

      if (url.pathname === '/api/ask') {
        const prompt = String(body.prompt || '').trim();
        const match = matchUserIntent(ir, prompt);
        if (!match.recommended) {
          return sendJson(res, 200, { match, execution: null });
        }
        const rec = match.recommended;
        // Fill sensible demo defaults for missing optional/note/reason fields so users can experience approval flow immediately
        const args = { ...rec.suggestedArgs };
        if (rec.capabilityId === 'orders.approveOrder' && !args.note) args.note = 'Approved via WebGraft Studio';
        if (rec.capabilityId === 'orders.refundOrder' && !args.reason) args.reason = 'Requested via WebGraft Studio';

        const execution = await executeCapability({
          ir,
          capabilityId: rec.capabilityId,
          args,
          session: activeSession,
          approvalMode: 'ticket',
          approvalStoreDir: APPROVAL_DIR,
          reason: `User prompt: "${prompt}"`,
          auditLogPath: AUDIT_PATH,
          onPersistIr: async (updated) => {
            await fs.writeFile(IR_PATH, JSON.stringify(updated, null, 2), 'utf8');
            await fs.writeFile(PLAYBOOK_PATH, renderCapabilitiesPlaybook(updated, { portalName: 'acme-erp' }), 'utf8');
          }
        });
        return sendJson(res, 200, { match, execution });
      }

      if (url.pathname === '/api/decide') {
        const { ticketId, action } = body;
        if (action === 'DENY') {
          const denied = await decideApprovalTicket({
            storeDir: APPROVAL_DIR,
            ticketId,
            decision: 'DENIED',
            decidedBy: 'human-studio-ui'
          });
          return sendJson(res, 200, denied);
        }
        const approved = await decideApprovalTicket({
          storeDir: APPROVAL_DIR,
          ticketId,
          decision: 'APPROVED',
          decidedBy: 'human-studio-ui'
        });
        if (!approved.ok) return sendJson(res, 400, approved);
        const t = approved.ticket;
        const execution = await executeCapability({
          ir,
          capabilityId: t.capabilityId,
          args: t.args,
          session: activeSession,
          approvalMode: 'ticket',
          approvalTicketId: ticketId,
          approvalStoreDir: APPROVAL_DIR,
          auditLogPath: AUDIT_PATH
        });
        return sendJson(res, 200, { ok: true, ticket: t, execution });
      }

      if (url.pathname === '/api/tamper-test') {
        const { ticketId } = body;
        const approved = await decideApprovalTicket({
          storeDir: APPROVAL_DIR,
          ticketId,
          decision: 'APPROVED',
          decidedBy: 'human-studio-ui'
        });
        if (!approved.ok) return sendJson(res, 400, approved);
        const t = approved.ticket;
        // Simulate a prompt-injected AI changing the target order ID AFTER human approval!
        const tamperedArgs = { ...t.args, id: t.args.id === 'ORD-1003' ? 'ORD-1001' : 'ORD-1003' };
        const tamperResult = await executeCapability({
          ir,
          capabilityId: t.capabilityId,
          args: tamperedArgs,
          session: activeSession,
          approvalMode: 'ticket',
          approvalTicketId: ticketId,
          approvalStoreDir: APPROVAL_DIR,
          auditLogPath: AUDIT_PATH
        });
        return sendJson(res, 200, {
          simulation: 'Human approved original args, then rogue AI tried swapping order ID before execution',
          approvedArgs: t.args,
          tamperedArgs,
          tamperResult
        });
      }

      if (url.pathname === '/api/switch-role') {
        const nextRole = currentRole === 'admin' ? 'operator' : 'admin';
        await captureRole(nextRole);
        return sendJson(res, 200, { ok: true, role: currentRole });
      }

      if (url.pathname === '/api/upgrade') {
        erp.setVersion('v2');
        return sendJson(res, 200, { ok: true, version: erp.getVersion() });
      }

      if (url.pathname === '/api/reset') {
        erp.setVersion('v1');
        await fs.rm(APPROVAL_DIR, { recursive: true, force: true }).catch(() => {});
        await compileFresh('admin');
        return sendJson(res, 200, { ok: true, version: erp.getVersion() });
      }
    }

    res.writeHead(404);
    res.end('Not found');
  });

  await new Promise((resolve) => server.listen(studioPort, '127.0.0.1', resolve));
  console.log(`\nWebGraft Live Experience Studio ready!`);
  console.log(`  Studio UI:      http://127.0.0.1:${studioPort}`);
  console.log(`  Target ERP App: http://127.0.0.1:${erpPort}`);
  console.log(`  Compiled IR:    ${IR_PATH}`);
  console.log(`  Playbook:       ${PLAYBOOK_PATH}\n`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
