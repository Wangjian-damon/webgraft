import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { URL } from 'node:url';
import { analyzeLiveUrl } from '../extract/bundle-loader.mjs';
import { mergeCapabilities } from '../ir/schema.mjs';
import { decideApprovalTicket } from './approval.mjs';
import { verifyReadCapabilities } from './executor.mjs';
import { saveRegisteredApp } from './registry.mjs';
import { createMcpHandler } from '../mcp/server.mjs';

function createSandboxOrders() {
  return [
    { id: 'ORD-1001', customer: 'Acme Corp', amount: 12400, status: 'pending', note: '' },
    { id: 'ORD-1002', customer: 'Globex Inc', amount: 4800, status: 'approved', note: 'Verified' },
    { id: 'ORD-1003', customer: 'Initech LLC', amount: 28900, status: 'pending', note: 'Q4 renewal' }
  ];
}

function parseCookies(header = '') {
  /** @type {Record<string, string>} */
  const out = {};
  for (const part of String(header || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const rawVal = part.slice(idx + 1).trim();
    try {
      out[part.slice(0, idx).trim()] = decodeURIComponent(rawVal);
    } catch {
      out[part.slice(0, idx).trim()] = rawVal;
    }
  }
  return out;
}

/**
 * @param {http.IncomingMessage} req
 */
async function readJsonBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    return {};
  }
}

/**
 * @param {http.ServerResponse} res
 * @param {number} status
 * @param {any} payload
 * @param {Record<string, string>} [extraHeaders]
 */
function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(Buffer.byteLength(body)),
    ...extraHeaders
  });
  res.end(body);
}

/**
 * @param {http.ServerResponse} res
 * @param {number} status
 * @param {string} contentType
 * @param {string} text
 */
function sendText(res, status, contentType, text) {
  res.writeHead(status, {
    'content-type': contentType,
    'content-length': String(Buffer.byteLength(text))
  });
  res.end(text);
}

function renderDemoHtml(version) {
  const entry = version === 'v2' ? '/assets/app-v2.js' : '/assets/app-v1.js';
  return `<!doctype html><html><head><meta charset="utf-8"><title>Acme Portal (${version})</title></head><body><div id="app"></div><script type="module" src="${entry}"></script></body></html>`;
}

function renderDemoAppBundle(version) {
  const ordersChunk = version === 'v2' ? './orders-v2.js' : './orders-v1.js';
  return `const r=async(e)=>{const t=e.method||"GET",n=new URL(e.url,location.origin);if(e.params)for(const[o,s]of Object.entries(e.params))s!=null&&s!==""&&n.searchParams.set(o,String(s));const a={"content-type":"application/json"};window.__CSRF__&&(a["x-csrf-token"]=window.__CSRF__);const i=await fetch(n.toString(),{method:t,credentials:"include",headers:a,body:e.data?JSON.stringify(e.data):void 0});return i.json()};
export const n=r;
const routes=[{path:"/orders",component:()=>import("${ordersChunk}")},{path:"/customers",component:()=>import("./customers.js")}];
export const getSession=()=>r({url:"/api/auth/session",method:"GET"});
export {routes};`;
}

function renderDemoOrdersChunk(version) {
  if (version === 'v2') {
    return `import{n}from"./app-v2.js";
const b="/api/v2";
export const listOrders=(searchTerm,status)=>n({url:b+"/orders",method:"GET",params:{searchTerm,status}});
export const getOrder=(id)=>n({url:b+"/orders/"+id,method:"GET"});
export const approveOrder=(id,note)=>n({url:b+"/orders/"+id+"/approve",method:"POST",data:{note}});
export const refundOrder=(id,reason)=>n({url:b+"/orders/"+id+"/refund",method:"POST",data:{reason}});`;
  }
  return `import{n}from"./app-v1.js";
const b="/api/v1";
export const listOrders=(keyword,status)=>n({url:b+"/orders",method:"GET",params:{keyword,status}});
export const getOrder=(id)=>n({url:b+"/orders/"+id,method:"GET"});
export const approveOrder=(id,note)=>n({url:b+"/orders/"+id+"/approve",method:"POST",data:{note}});
export const refundOrder=(id,reason)=>n({url:b+"/orders/"+id+"/refund",method:"POST",data:{reason}});`;
}

function renderDemoCustomersChunk() {
  return `const q="query GetCustomerOverview($tier: String) { customers(tier: $tier) { id name tier arr } }";
export const fetchCustomers=(tier)=>fetch("/graphql",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({operationName:"GetCustomerOverview",query:q,variables:{tier}})});`;
}

/**
 * Self-contained local HTTP SPA sandbox used by `webgraft demo`.
 * Requires zero external Chrome, zero fixtures outside `src/`, and zero network access.
 */
async function startDemoSandboxServer() {
  let version = 'v1';
  const orders = createSandboxOrders();
  const customers = [
    { id: 'CUST-01', name: 'Acme Corp', tier: 'enterprise', arr: 180000 },
    { id: 'CUST-02', name: 'Initech LLC', tier: 'enterprise', arr: 240000 }
  ];
  /** @type {Map<string, { username: string, role: string, permissions: string[], csrfToken: string }>} */
  const sessions = new Map();

  const server = http.createServer(async (req, res) => {
    try {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = url.pathname;
    const method = (req.method || 'GET').toUpperCase();

    if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      return sendText(res, 200, 'text/html; charset=utf-8', renderDemoHtml(version));
    }
    if (method === 'GET' && pathname === `/assets/app-${version}.js`) {
      return sendText(res, 200, 'application/javascript; charset=utf-8', renderDemoAppBundle(version));
    }
    if (method === 'GET' && pathname === `/assets/orders-${version}.js`) {
      return sendText(res, 200, 'application/javascript; charset=utf-8', renderDemoOrdersChunk(version));
    }
    if (method === 'GET' && pathname === '/assets/customers.js') {
      return sendText(res, 200, 'application/javascript; charset=utf-8', renderDemoCustomersChunk());
    }

    if (method === 'POST' && pathname === '/api/auth/login') {
      const body = await readJsonBody(req);
      const username = String(body.username || 'operator');
      const role = username === 'admin' ? 'admin' : 'operator';
      const permissions =
        role === 'admin'
          ? ['orders:read', 'orders:approve', 'orders:refund']
          : ['orders:read', 'orders:approve'];
      const sid = crypto.randomBytes(12).toString('hex');
      const csrfToken = crypto.randomBytes(10).toString('hex');
      sessions.set(sid, { username, role, permissions, csrfToken });
      return sendJson(
        res,
        200,
        { ok: true, user: { username, role, permissions }, csrfToken },
        { 'set-cookie': `wg_demo_sid=${sid}; HttpOnly; Path=/; SameSite=Lax` }
      );
    }

    const cookies = parseCookies(req.headers.cookie);
    const sess = cookies.wg_demo_sid ? sessions.get(cookies.wg_demo_sid) : null;

    if (method === 'GET' && pathname === '/api/auth/session') {
      if (!sess) return sendJson(res, 401, { ok: false, error: 'AUTH_REQUIRED' });
      return sendJson(res, 200, { ok: true, user: { username: sess.username, role: sess.role, permissions: sess.permissions } });
    }

    if (!sess) {
      return sendJson(res, 401, { ok: false, error: 'AUTH_REQUIRED' });
    }

    const activePrefix = version === 'v2' ? '/api/v2' : '/api/v1';

    if (method === 'GET' && pathname === `${activePrefix}/orders`) {
      const qParam = version === 'v2' ? 'searchTerm' : 'keyword';
      const q = (url.searchParams.get(qParam) || '').toLowerCase();
      const status = (url.searchParams.get('status') || '').toLowerCase();
      const items = orders.filter((o) => {
        if (q && !`${o.id} ${o.customer}`.toLowerCase().includes(q)) return false;
        if (status && o.status !== status) return false;
        return true;
      });
      return sendJson(res, 200, { ok: true, apiVersion: version, total: items.length, items });
    }

    const detailMatch = pathname.match(new RegExp(`^${activePrefix}/orders/([^/]+)$`));
    if (method === 'GET' && detailMatch) {
      const order = orders.find((o) => o.id === detailMatch[1]);
      if (!order) return sendJson(res, 404, { ok: false, error: 'ORDER_NOT_FOUND' });
      return sendJson(res, 200, { ...order });
    }

    const approveMatch = pathname.match(new RegExp(`^${activePrefix}/orders/([^/]+)/approve$`));
    if (method === 'POST' && approveMatch) {
      if (req.headers['x-csrf-token'] !== sess.csrfToken) {
        return sendJson(res, 403, { ok: false, error: 'INVALID_CSRF_TOKEN' });
      }
      const order = orders.find((o) => o.id === approveMatch[1]);
      if (!order) return sendJson(res, 404, { ok: false, error: 'ORDER_NOT_FOUND' });
      const body = await readJsonBody(req);
      order.status = 'approved';
      order.note = String(body.note || 'Approved via WebGraft');
      return sendJson(res, 200, { ok: true, order });
    }

    const refundMatch = pathname.match(new RegExp(`^${activePrefix}/orders/([^/]+)/refund$`));
    if (method === 'POST' && refundMatch) {
      if (sess.role !== 'admin') {
        return sendJson(res, 403, { ok: false, error: 'FORBIDDEN_ADMIN_REQUIRED', requiredRole: 'admin' });
      }
      const order = orders.find((o) => o.id === refundMatch[1]);
      if (!order) return sendJson(res, 404, { ok: false, error: 'ORDER_NOT_FOUND' });
      order.status = 'refunded';
      return sendJson(res, 200, { ok: true, order });
    }

    if (method === 'POST' && pathname === '/graphql') {
      const body = await readJsonBody(req);
      const tier = body.variables?.tier;
      const matched = tier ? customers.filter((c) => c.tier === tier) : customers;
      return sendJson(res, 200, { data: { customers: matched } });
    }

    return sendJson(res, 404, { ok: false, error: 'NOT_FOUND', path: pathname, apiVersion: version });
    } catch (err) {
      if (!res.headersSent) {
        sendJson(res, 500, { ok: false, error: 'SANDBOX_INTERNAL_ERROR', message: err?.message || String(err) });
      }
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve(undefined);
    });
  });
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    baseUrl,
    setVersion(next) {
      version = next;
    },
    close() {
      return new Promise((resolve) => server.close(() => resolve(undefined)));
    }
  };
}

/**
 * @param {any} mcp
 * @param {number} id
 * @param {string} name
 * @param {Record<string, any>} args
 */
async function callMcpTool(mcp, id, name, args) {
  const reply = await mcp.handleRequest({ id, method: 'tools/call', params: { name, arguments: args } });
  if (reply?.error) {
    throw new Error(`MCP tool "${name}" RPC error: ${reply.error.message || JSON.stringify(reply.error)}`);
  }
  const text = reply?.result?.content?.[0]?.text;
  if (typeof text !== 'string') {
    throw new Error(`MCP tool "${name}" returned unexpected payload: ${JSON.stringify(reply)}`);
  }
  return JSON.parse(text);
}

/**
 * Run the zero-Chrome, zero-clone, 100% live-executed WebGraft interactive showcase.
 * @param {{ json?: boolean, color?: boolean }} [opts]
 */
export async function runStandaloneDemo(opts = {}) {
  const asJson = Boolean(opts.json);
  const useColor = opts.color ?? (!asJson && process.stdout.isTTY && !process.env.NO_COLOR);
  const c = useColor
    ? {
        reset: '\x1b[0m',
        bold: '\x1b[1m',
        dim: '\x1b[2m',
        cyan: '\x1b[36m',
        green: '\x1b[32m',
        yellow: '\x1b[33m',
        red: '\x1b[31m',
        magenta: '\x1b[35m'
      }
    : { reset: '', bold: '', dim: '', cyan: '', green: '', yellow: '', red: '', magenta: '' };

  let sandbox = null;
  let homeDir = '';
  let mcp = null;

  try {
    sandbox = await startDemoSandboxServer();
    homeDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-demo-'));
    const approvalStoreDir = path.join(homeDir, 'approvals');
    mcp = createMcpHandler({
      homeDir,
      approvalStoreDir,
      strictTickets: true
    });
    // Act 1: Compile live JS bundles via oxc-parser AST (0 Chrome)
    const tCompile0 = performance.now();
    const bundleRes = await analyzeLiveUrl(sandbox.baseUrl);
    const compileMs = Math.round((performance.now() - tCompile0) * 10) / 10;

    // Inherit authenticated operator session (HttpOnly cookie + CSRF) via pure HTTP login
    const loginResp = await fetch(`${sandbox.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'operator' })
    });
    const setCookie = loginResp.headers.get('set-cookie') || '';
    const sidMatch = setCookie.match(/wg_demo_sid=([^;]+)/);
    const loginJson = await loginResp.json();
    const session = {
      capturedAt: new Date().toISOString(),
      origin: sandbox.baseUrl,
      cookies: sidMatch
        ? [{ name: 'wg_demo_sid', value: sidMatch[1], domain: '127.0.0.1', path: '/', httpOnly: true }]
        : [],
      csrfToken: loginJson.csrfToken || '',
      csrfHeaderName: 'x-csrf-token',
      principal: {
        username: loginJson.user.username,
        roles: [loginJson.user.role],
        permissions: loginJson.user.permissions
      }
    };

    const ir = mergeCapabilities(bundleRes.capabilities, {
      baseUrl: sandbox.baseUrl,
      apiBaseUrls: bundleRes.baseUrls,
      bundleHash: bundleRes.bundleHash,
      chunkCount: bundleRes.chunkCount,
      session
    });
    const listCap = ir.capabilities.find((cap) => cap.pathTemplate === '/api/v1/orders' && cap.method === 'GET');
    const approveCap = ir.capabilities.find((cap) => cap.pathTemplate.endsWith('/approve'));
    const refundCap = ir.capabilities.find((cap) => cap.pathTemplate.endsWith('/refund'));
    const gqlCap = ir.capabilities.find((cap) => cap.protocol === 'graphql');

    if (!listCap || !approveCap || !refundCap || !gqlCap) {
      throw new Error('Demo sandbox failed to compile expected capabilities');
    }
    // Annotate demo-specific RBAC role gate so operator permission boundary is demonstrable offline
    refundCap.requiredRoles = ['admin'];

    await verifyReadCapabilities({ ir, session });
    await saveRegisteredApp({ homeDir, appId: 'acme-portal', name: 'Acme Portal', ir, session });

    // Act 2: Pure-HTTP Reads + RBAC Boundary Check
    const tRead0 = performance.now();
    const [readOrders, readGql] = await Promise.all([
      callMcpTool(mcp, 1, 'run_read', {
        appId: 'acme-portal',
        capabilityId: listCap.id,
        args: { status: 'pending' }
      }),
      callMcpTool(mcp, 2, 'run_read', {
        appId: 'acme-portal',
        capabilityId: gqlCap.id,
        args: { tier: 'enterprise' }
      })
    ]);
    const pureHttpReadMs = Math.round((performance.now() - tRead0) * 10) / 10;
    if (!readOrders.ok || !Array.isArray(readOrders.data?.items) || readOrders.data.items.length < 1) {
      throw new Error(`Demo Act 2 pure-HTTP REST read failed: ${JSON.stringify(readOrders)}`);
    }
    if (!readGql.ok || !Array.isArray(readGql.data?.data?.customers) || readGql.data.data.customers.length < 1) {
      throw new Error(`Demo Act 2 pure-HTTP GraphQL read failed: ${JSON.stringify(readGql)}`);
    }

    const rbacCheck = await callMcpTool(mcp, 3, 'match_intent', {
      appId: 'acme-portal',
      request: 'refund order ORD-1002'
    });
    if (rbacCheck.feasibility?.verdict !== 'BLOCKED_PERMISSION') {
      throw new Error(`Demo Act 2 expected BLOCKED_PERMISSION, got: ${JSON.stringify(rbacCheck.feasibility)}`);
    }

    // Act 3: Hard Read/Write Separation + Fail-Closed Approval Ticket + Post-Write Read-Back
    const readToolRefusal = await callMcpTool(mcp, 4, 'run_read', {
      appId: 'acme-portal',
      capabilityId: approveCap.id,
      args: { id: 'ORD-1001', note: 'attempted bypass' }
    });
    if (readToolRefusal.ok !== false || readToolRefusal.error !== 'READ_ONLY_TOOL_VIOLATION') {
      throw new Error(`Demo Act 3a expected READ_ONLY_TOOL_VIOLATION, got: ${JSON.stringify(readToolRefusal)}`);
    }

    const gateBlocked = await callMcpTool(mcp, 5, 'run_write', {
      appId: 'acme-portal',
      capabilityId: approveCap.id,
      impactSummary: 'Approve pending order ORD-1001 (Acme Corp, $12,400)',
      args: { id: 'ORD-1001', note: 'Approved in webgraft demo' }
    });
    const ticketId = gateBlocked.ticketId || gateBlocked.approvalTicket?.ticketId;
    if (!ticketId) {
      throw new Error(`Expected fail-closed approval ticket, got: ${JSON.stringify(gateBlocked)}`);
    }

    await decideApprovalTicket({
      storeDir: approvalStoreDir,
      ticketId,
      decision: 'APPROVED',
      decidedBy: 'demo-human'
    });
    const writeVerified = await callMcpTool(mcp, 6, 'run_write', {
      appId: 'acme-portal',
      capabilityId: approveCap.id,
      impactSummary: 'Approve pending order ORD-1001 (Acme Corp, $12,400)',
      args: { id: 'ORD-1001', note: 'Approved in webgraft demo' },
      approvalTicketId: ticketId
    });
    if (!writeVerified.ok || !writeVerified.qualityGate?.postWriteVerification?.verified) {
      throw new Error(`Demo write or Post-Write Read-Back verification failed: ${JSON.stringify(writeVerified)}`);
    }

    // Act 4: Silent Breaking v1 -> v2 Deploy & Bundle-Diff AST Self-Heal
    sandbox.setVersion('v2');
    const tHeal0 = performance.now();
    const healedRead = await callMcpTool(mcp, 7, 'run_read', {
      appId: 'acme-portal',
      capabilityId: listCap.id,
      args: { keyword: 'Initech' }
    });
    const healWallMs = Math.round((performance.now() - tHeal0) * 10) / 10;
    if (
      !healedRead.ok ||
      healedRead.healed?.diff?.newPath !== '/api/v2/orders' ||
      healedRead.data?.items?.[0]?.id !== 'ORD-1003'
    ) {
      throw new Error(`Demo Act 4 Bundle-Diff self-heal failed: ${JSON.stringify(healedRead)}`);
    }

    const summary = {
      ok: true,
      mode: 'standalone-zero-chrome-sandbox',
      compile: {
        elapsedMs: compileMs,
        chunksScanned: bundleRes.chunkCount,
        capabilitiesDiscovered: ir.stats.total,
        protocols: ['rest', 'graphql'],
        endpoints: ir.capabilities.map((cap) => ({
          id: cap.id,
          method: cap.method,
          path: cap.pathTemplate,
          safety: cap.safety
        }))
      },
      pureHttpRead: {
        elapsedMs: pureHttpReadMs,
        chromeRamMb: 0,
        visionTokens: 0,
        pendingOrdersCount: readOrders.data?.items?.length ?? 0,
        enterpriseCustomersCount: readGql.data?.data?.customers?.length ?? 0
      },
      rbacBoundary: {
        request: 'refund order ORD-1002',
        verdict: rbacCheck.feasibility.verdict,
        requiredRole: 'admin',
        currentRole: 'operator',
        popupsTriggered: 0,
        blockedReason: `Role "operator" lacks permission for ${refundCap.id} (admin role required)`
      },
      safetyGates: {
        readToolBlockedWrite: readToolRefusal.ok === false && readToolRefusal.error === 'READ_ONLY_TOOL_VIOLATION',
        readToolError: readToolRefusal.error || null,
        failClosedTicketIssued: Boolean(gateBlocked.approvalRequired && gateBlocked.status === 'APPROVAL_REQUIRED'),
        ticketId,
        writeOk: Boolean(writeVerified.ok),
        postWriteVerified: Boolean(writeVerified.qualityGate?.postWriteVerification?.verified),
        beforeAfterChanges: Array.isArray(writeVerified.qualityGate?.postWriteVerification?.changes)
          ? writeVerified.qualityGate.postWriteVerification.changes
          : []
      },
      selfHeal: {
        ok: Boolean(healedRead.ok),
        elapsedMs: healedRead.latencyMs ?? healWallMs,
        oldPath: healedRead.healed?.diff?.oldPath || null,
        newPath: healedRead.healed?.diff?.newPath || null,
        paramRenames: healedRead.healed?.diff?.paramRenames || {},
        recoveredOrderId: healedRead.data?.items?.[0]?.id || null,
        recoveredCustomer: healedRead.data?.items?.[0]?.customer || null
      }
    };

    if (asJson) {
      console.log(JSON.stringify(summary, null, 2));
      return summary;
    }

    const changesList = Array.isArray(summary.safetyGates.beforeAfterChanges)
      ? summary.safetyGates.beforeAfterChanges
      : [];
    const statusChange = changesList.find((ch) => ch.field === 'status');
    const statusDiff = statusChange
      ? `${statusChange.before} -> ${statusChange.after}`
      : changesList.map((ch) => `${ch.field}: ${JSON.stringify(ch.before)} -> ${JSON.stringify(ch.after)}`).join(', ');

    console.log('');
    console.log(`${c.bold}${c.magenta}WebGraft Live Sandbox Demo${c.reset} ${c.dim}(0 Chrome · 0 network · 100% real local execution)${c.reset}`);
    console.log(`${c.dim}────────────────────────────────────────────────────────────────────────${c.reset}`);
    console.log('');
    console.log(`${c.bold}${c.cyan}[1/4] Compile Live JS Bundles via oxc-parser AST${c.reset}`);
    console.log(
      `  ${c.green}✔${c.reset} Scanned ${c.bold}${summary.compile.chunksScanned} ESM chunks${c.reset} in ${c.bold}${summary.compile.elapsedMs}ms${c.reset} -> discovered ${c.bold}${summary.compile.capabilitiesDiscovered} typed capabilities${c.reset} (REST + GraphQL)`
    );
    for (const ep of summary.compile.endpoints) {
      const badge =
        ep.safety === 'DANGEROUS_WRITE'
          ? `${c.red}${ep.safety}${c.reset}`
          : ep.safety === 'WRITE'
            ? `${c.yellow}${ep.safety}${c.reset}`
            : `${c.green}${ep.safety}${c.reset}`;
      console.log(`    ${c.dim}•${c.reset} ${ep.method.padEnd(4)} ${ep.path.padEnd(28)} [${badge}]`);
    }

    console.log('');
    console.log(`${c.bold}${c.cyan}[2/4] Pure-HTTP Execution + Inherited RBAC Boundary${c.reset}`);
    console.log(
      `  ${c.green}✔${c.reset} Parallel REST + GraphQL read in ${c.bold}${summary.pureHttpRead.elapsedMs}ms${c.reset} ${c.dim}(0MB Chrome · $0 vision tokens)${c.reset}`
    );
    console.log(
      `    -> ${summary.pureHttpRead.pendingOrdersCount} pending orders + ${summary.pureHttpRead.enterpriseCustomersCount} enterprise customers`
    );
    console.log(
      `  ${c.yellow}⚑${c.reset} Role boundary check (${c.dim}"refund order ORD-1002"${c.reset} as ${c.bold}operator${c.reset}): ${c.yellow}${summary.rbacBoundary.verdict}${c.reset} ${c.dim}(0 popups; admin role required)${c.reset}`
    );

    console.log('');
    console.log(`${c.bold}${c.cyan}[3/4] Fail-Closed Safety Gate + Post-Write Read-Back Verification${c.reset}`);
    console.log(
      `  ${c.green}✔${c.reset} Hard tool isolation: ${c.dim}run_read(${approveCap.id})${c.reset} -> ${c.red}${summary.safetyGates.readToolError}${c.reset}`
    );
    console.log(
      `  ${c.green}✔${c.reset} Fail-closed write gate: issued single-use SHA-256 ticket ${c.bold}${ticketId}${c.reset}`
    );
    console.log(
      `  ${c.green}✔${c.reset} After human approval -> executed + Post-Write Read-Back verified: ${c.bold}ORD-1001 status ${statusDiff}${c.reset}`
    );

    console.log('');
    console.log(`${c.bold}${c.cyan}[4/4] Breaking Portal Upgrade (v1 -> v2) & Bundle-Diff Self-Heal${c.reset}`);
    console.log(
      `  ${c.dim}⚡ Server silently upgraded: /api/v1/orders -> /api/v2/orders, keyword -> searchTerm${c.reset}`
    );
    console.log(
      `  ${c.green}✔${c.reset} Caught 404 -> re-parsed v2 bundle AST -> healed in ${c.bold}${summary.selfHeal.elapsedMs}ms${c.reset} (0 clicks)`
    );
    console.log(
      `    -> remapped ${c.bold}${summary.selfHeal.oldPath} -> ${summary.selfHeal.newPath}${c.reset} · params ${JSON.stringify(summary.selfHeal.paramRenames)}`
    );
    console.log(
      `    -> returned ${c.bold}${summary.selfHeal.recoveredOrderId}${c.reset} (${summary.selfHeal.recoveredCustomer})`
    );

    console.log('');
    console.log(`${c.dim}────────────────────────────────────────────────────────────────────────${c.reset}`);
    console.log(`${c.bold}Next steps:${c.reset}`);
    console.log(`  1. Scan any public SPA right now:  ${c.cyan}npx webgraft analyze https://vue.ruoyi.vip${c.reset}`);
    console.log(`  2. Add to Claude Code / Cursor:    ${c.cyan}claude mcp add webgraft -- npx -y webgraft mcp${c.reset}`);
    console.log('');

    return summary;
  } finally {
    if (mcp) await mcp.close().catch(() => {});
    if (sandbox) await sandbox.close().catch(() => {});
    if (homeDir) await fs.rm(homeDir, { recursive: true, force: true }).catch(() => {});
  }
}
