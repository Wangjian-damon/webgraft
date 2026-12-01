import http from 'node:http';
import crypto from 'node:crypto';
import { URL } from 'node:url';

function createInitialOrders() {
  return [
    { id: 'ORD-1001', customer: 'Acme Corp', amount: 12400, status: 'pending', note: '' },
    { id: 'ORD-1002', customer: 'Globex Inc', amount: 4800, status: 'approved', note: 'Auto-checked' },
    { id: 'ORD-1003', customer: 'Initech LLC', amount: 28900, status: 'pending', note: 'Q4 renewal' },
    { id: 'ORD-1004', customer: 'Soylent Co', amount: 950, status: 'refunded', note: 'Duplicate billing' }
  ];
}

function createInitialCustomers() {
  return [
    { id: 'CUST-01', name: 'Acme Corp', tier: 'enterprise', arr: 180000 },
    { id: 'CUST-02', name: 'Globex Inc', tier: 'growth', arr: 42000 }
  ];
}

function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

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

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    ...extraHeaders
  });
  res.end(body);
}

function sendText(res, status, contentType, text) {
  res.writeHead(status, {
    'content-type': contentType,
    'content-length': Buffer.byteLength(text)
  });
  res.end(text);
}

function renderIndexHtml(version) {
  const entry = version === 'v2' ? '/assets/app-v2.js' : '/assets/app-v1.js';
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Enterprise ERP Portal (${version})</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; background: #0b1020; color: #e2e8f0; }
    button { background: #2563eb; color: #fff; border: 0; padding: 8px 14px; border-radius: 6px; cursor: pointer; margin-right: 8px; }
    input { padding: 7px 10px; border-radius: 6px; border: 1px solid #334155; background: #111827; color: #fff; margin-right: 8px; }
    .card { background: #111827; border: 1px solid #1f2937; padding: 16px; border-radius: 10px; margin-top: 16px; }
    pre { background: #020617; padding: 12px; border-radius: 8px; overflow: auto; }
  </style>
</head>
<body>
  <h1>Enterprise ERP Admin (${version})</h1>
  <div id="auth-box" class="card">
    <input id="username" value="operator" placeholder="username" />
    <input id="password" type="password" value="demo-pass" placeholder="password" />
    <button id="btn-login">Sign In</button>
    <span id="session-status">Signed out</span>
  </div>
  <div id="workspace" class="card">
    <input id="search-input" value="Acme" placeholder="Search keyword" />
    <button id="btn-load-orders">Load Orders</button>
    <button id="btn-search-orders">Advanced Search</button>
    <button id="btn-load-customers">Load Customers (GraphQL)</button>
    <pre id="output">Ready.</pre>
  </div>
  <script type="module" src="${entry}"></script>
  <script type="module" src="/assets/vendor-charts.js"></script>
</body>
</html>`;
}

function renderAppBundle(version) {
  const ordersChunk = version === 'v2' ? './orders-chunk-v2.js' : './orders-chunk-v1.js';
  // Realistic minified Vite/Rollup entry bundle with lazy chunk imports and wrapped request helper
  return `const r=async(e)=>{const t=e.method||"GET",n=new URL(e.url,location.origin);if(e.params)for(const[o,s]of Object.entries(e.params))s!=null&&s!==""&&n.searchParams.set(o,String(s));const a={"content-type":"application/json"};window.__CSRF__&&(a["x-csrf-token"]=window.__CSRF__);const i=await fetch(n.toString(),{method:t,credentials:"include",headers:a,body:e.data?JSON.stringify(e.data):void 0});return i.json()};
export const n=r;
const c={LOGIN:"/api/auth/login",SESSION:"/api/auth/session"};
async function d(e,t){const o=await r({url:c.LOGIN,method:"POST",data:{username:e,password:t}});return o.csrfToken&&(window.__CSRF__=o.csrfToken),o}
async function u(){const e=await r({url:c.SESSION,method:"GET"});return e.csrfToken&&(window.__CSRF__=e.csrfToken),e}
const routes=[{path:"/orders",component:()=>import("${ordersChunk}")},{path:"/customers",component:()=>import("./customers-chunk.js")}];
document.getElementById("btn-login")?.addEventListener("click",async()=>{const e=document.getElementById("username").value,t=document.getElementById("password").value;const o=await d(e,t);document.getElementById("session-status").textContent=o.ok?"Signed in as "+o.user.role:"Failed";document.getElementById("output").textContent=JSON.stringify(o,null,2)});
document.getElementById("btn-load-orders")?.addEventListener("click",async()=>{const e=await routes[0].component();const t=document.getElementById("search-input").value;const o=await e.listOrders(t,"pending");document.getElementById("output").textContent=JSON.stringify(o,null,2)});
document.getElementById("btn-search-orders")?.addEventListener("click",async()=>{const e=await routes[0].component();const t=document.getElementById("search-input").value;const o=await e.searchOrders({keyword:t,minAmount:1000});document.getElementById("output").textContent=JSON.stringify(o,null,2)});
document.getElementById("btn-load-customers")?.addEventListener("click",async()=>{const e=await routes[1].component();const t=await e.fetchCustomers();document.getElementById("output").textContent=JSON.stringify(t,null,2)});
u().catch(()=>{});`;
}

function renderOrdersChunk(version) {
  if (version === 'v2') {
    // Upgraded portal v2: /api/v2/orders with searchTerm instead of keyword!
    return `import{n}from"./app-v2.js";
const b="/api/v2";
const e={LIST:"/orders",SEARCH:"/orders/search",INVENTORY:"/inventory/summary"};
export const listOrders=(t,o)=>n({url:b+e.LIST,method:"GET",params:{searchTerm:t,status:o,page:1}});
export const searchOrders=(t)=>n({url:b+e.SEARCH,method:"POST",data:{searchTerm:t.searchTerm,status:t.status,minAmount:t.minAmount}});
export const getOrderDetail=(t)=>n({url:\`\${b}/orders/\${t}\`,method:"GET"});
export const approveOrder=(t,o)=>n({url:\`\${b}/orders/\${t}/approve\`,method:"POST",data:{note:o}});
export const refundOrder=(t,o)=>n({url:\`\${b}/orders/\${t}/refund\`,method:"POST",data:{reason:o}});
export const getInventorySummary=(t)=>n({url:b+e.INVENTORY,method:"GET",params:{warehouse:t}});`;
  }
  // Original portal v1: /api/v1/orders with keyword
  return `import{n}from"./app-v1.js";
const b="/api/v1";
const e={LIST:"/orders",SEARCH:"/orders/search",INVENTORY:"/inventory/summary"};
export const listOrders=(t,o)=>n({url:b+e.LIST,method:"GET",params:{keyword:t,status:o,page:1}});
export const searchOrders=(t)=>n({url:b+e.SEARCH,method:"POST",data:{keyword:t.keyword,status:t.status,minAmount:t.minAmount}});
export const getOrderDetail=(t)=>n({url:\`\${b}/orders/\${t}\`,method:"GET"});
export const approveOrder=(t,o)=>n({url:\`\${b}/orders/\${t}/approve\`,method:"POST",data:{note:o}});
export const refundOrder=(t,o)=>n({url:\`\${b}/orders/\${t}/refund\`,method:"POST",data:{reason:o}});
export const getInventorySummary=(t)=>n({url:b+e.INVENTORY,method:"GET",params:{warehouse:t}});`;
}

function renderCustomersChunk() {
  return `import{n}from"./app-v1.js";
const g="/graphql";
const q1="query GetCustomerOverview($tier: String) { customers(tier: $tier) { id name tier arr } }";
const q2="mutation UpdateCustomerTier($id: ID!, $tier: String!) { updateCustomerTier(id: $id, tier: $tier) { id tier } }";
export const fetchCustomers=(t)=>n({url:g,method:"POST",data:{operationName:"GetCustomerOverview",query:q1,variables:{tier:t}}});
export const updateCustomerTier=(t,o)=>n({url:g,method:"POST",data:{operationName:"UpdateCustomerTier",query:q2,variables:{id:t,tier:o}}});`;
}

function renderVendorChunk() {
  // Simulates a noisy third-party vendor bundle (like echarts/antd) that must be ignored
  return `/* echarts vendor bundle simulation */
export const ECHARTS_VERSION="5.6.0";
export function fakeChartHelper(){return{url:"https://echarts.apache.org/examples",method:"render",data:{series:[1,2,3]}}}`;
}

export async function startEnterpriseErpFixture(options = {}) {
  let version = options.version || 'v1';
  let orders = createInitialOrders();
  let customers = createInitialCustomers();
  const sessions = new Map();

  function issueSession(username) {
    const role = username === 'admin' ? 'admin' : 'operator';
    const permissions =
      role === 'admin'
        ? ['orders:read', 'orders:approve', 'orders:refund', 'inventory:read', 'customers:read', 'customers:update']
        : ['orders:read', 'orders:approve', 'inventory:read', 'customers:read', 'customers:update'];
    const sid = crypto.randomBytes(16).toString('hex');
    const csrfToken = 'csrf_' + crypto.randomBytes(10).toString('hex');
    const session = { sid, username, role, permissions, csrfToken, createdAt: Date.now() };
    sessions.set(sid, session);
    return session;
  }

  function getSession(req) {
    const cookies = parseCookies(req.headers.cookie || '');
    const sid = cookies.erp_sid || (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (!sid) return null;
    return sessions.get(sid) || null;
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host}`);
    const pathname = url.pathname;
    const method = req.method.toUpperCase();

    // Static HTML & JS bundles
    if (method === 'GET' && pathname === '/') {
      return sendText(res, 200, 'text/html; charset=utf-8', renderIndexHtml(version));
    }
    if (method === 'GET' && (pathname === '/assets/app-v1.js' || pathname === '/assets/app-v2.js')) {
      return sendText(res, 200, 'application/javascript; charset=utf-8', renderAppBundle(version));
    }
    if (method === 'GET' && pathname === '/assets/orders-chunk-v1.js') {
      return sendText(res, 200, 'application/javascript; charset=utf-8', renderOrdersChunk('v1'));
    }
    if (method === 'GET' && pathname === '/assets/orders-chunk-v2.js') {
      return sendText(res, 200, 'application/javascript; charset=utf-8', renderOrdersChunk('v2'));
    }
    if (method === 'GET' && pathname === '/assets/customers-chunk.js') {
      return sendText(res, 200, 'application/javascript; charset=utf-8', renderCustomersChunk());
    }
    if (method === 'GET' && pathname === '/assets/vendor-charts.js') {
      return sendText(res, 200, 'application/javascript; charset=utf-8', renderVendorChunk());
    }

    // Control plane for PoC testing (upgrade v1 -> v2, expire sessions, reset state)
    if (method === 'POST' && pathname === '/__control/upgrade') {
      const body = await readJsonBody(req);
      version = body.version || (version === 'v1' ? 'v2' : 'v1');
      return sendJson(res, 200, { ok: true, version });
    }
    if (method === 'POST' && pathname === '/__control/expire-sessions') {
      sessions.clear();
      return sendJson(res, 200, { ok: true, cleared: true });
    }
    if (method === 'POST' && pathname === '/__control/reset') {
      version = 'v1';
      orders = createInitialOrders();
      customers = createInitialCustomers();
      sessions.clear();
      return sendJson(res, 200, { ok: true, version });
    }

    // Auth endpoints
    if (method === 'POST' && pathname === '/api/auth/login') {
      const body = await readJsonBody(req);
      const username = body.username || 'operator';
      const session = issueSession(username);
      return sendJson(
        res,
        200,
        {
          ok: true,
          code: 0,
          user: { username: session.username, role: session.role, permissions: session.permissions },
          csrfToken: session.csrfToken,
          token: session.sid
        },
        {
          'set-cookie': `erp_sid=${session.sid}; Path=/; HttpOnly; SameSite=Lax`
        }
      );
    }

    if (method === 'GET' && pathname === '/api/auth/session') {
      const session = getSession(req);
      if (!session) {
        return sendJson(res, 401, { ok: false, code: 401, msg: 'Unauthenticated' });
      }
      return sendJson(res, 200, {
        ok: true,
        code: 0,
        user: { username: session.username, role: session.role, permissions: session.permissions },
        csrfToken: session.csrfToken
      });
    }

    // Protected ERP APIs (requires active session)
    const session = getSession(req);
    if (!session) {
      // Intentionally uses enterprise HTTP-200 envelope for /api/v* orders, and HTTP 401 for /graphql
      if (pathname.startsWith('/api/')) {
        return sendJson(res, 200, { code: 401, msg: 'SESSION_EXPIRED', data: null });
      }
      return sendJson(res, 401, { error: 'Unauthorized' });
    }

    const activePrefix = `/api/${version}`;

    // Version mismatch check (triggers Bundle-Diff self-heal!)
    if (pathname.startsWith('/api/v') && !pathname.startsWith(activePrefix + '/')) {
      return sendJson(res, 404, {
        code: 404,
        msg: `Endpoint version deprecated; active version is ${version}`
      });
    }

    // 1. GET /api/v{1|2}/orders
    if (method === 'GET' && pathname === `${activePrefix}/orders`) {
      // In v2, keyword is rejected if sent without searchTerm (simulates schema drift!)
      if (version === 'v2' && url.searchParams.has('keyword') && !url.searchParams.has('searchTerm')) {
        return sendJson(res, 400, {
          code: 400,
          msg: 'Unknown query parameter "keyword"; expected "searchTerm" in v2'
        });
      }
      const q = (url.searchParams.get(version === 'v2' ? 'searchTerm' : 'keyword') || '').toLowerCase();
      const status = url.searchParams.get('status') || '';
      const filtered = orders.filter((o) => {
        if (status && o.status !== status) return false;
        if (q && !o.customer.toLowerCase().includes(q) && !o.id.toLowerCase().includes(q)) return false;
        return true;
      });
      return sendJson(res, 200, { code: 0, version, total: filtered.length, items: filtered });
    }

    // 2. POST /api/v{1|2}/orders/search (READ_POST)
    if (method === 'POST' && pathname === `${activePrefix}/orders/search`) {
      const body = await readJsonBody(req);
      const q = String(version === 'v2' ? body.searchTerm || '' : body.keyword || '').toLowerCase();
      const minAmount = Number(body.minAmount || 0);
      const status = body.status || '';
      const filtered = orders.filter((o) => {
        if (status && o.status !== status) return false;
        if (o.amount < minAmount) return false;
        if (q && !o.customer.toLowerCase().includes(q)) return false;
        return true;
      });
      return sendJson(res, 200, { code: 0, version, total: filtered.length, items: filtered });
    }

    // 3. GET /api/v{1|2}/inventory/summary (Hidden/unclicked in UI!)
    if (method === 'GET' && pathname === `${activePrefix}/inventory/summary`) {
      const warehouse = url.searchParams.get('warehouse') || 'ALL';
      return sendJson(res, 200, {
        code: 0,
        warehouse,
        skuCount: 412,
        lowStockCount: 7,
        totalValueUsd: 924500
      });
    }

    // 4. GET /api/v{1|2}/orders/:id
    const detailMatch = pathname.match(new RegExp(`^${activePrefix}/orders/([^/]+)$`));
    if (method === 'GET' && detailMatch) {
      const order = orders.find((o) => o.id === detailMatch[1]);
      if (!order) return sendJson(res, 404, { code: 404, msg: 'Order not found' });
      return sendJson(res, 200, { code: 0, item: order });
    }

    // 5. POST /api/v{1|2}/orders/:id/approve (WRITE + CSRF required)
    const approveMatch = pathname.match(new RegExp(`^${activePrefix}/orders/([^/]+)/approve$`));
    if (method === 'POST' && approveMatch) {
      if (req.headers['x-csrf-token'] !== session.csrfToken) {
        return sendJson(res, 403, { code: 403, msg: 'INVALID_CSRF_TOKEN' });
      }
      const order = orders.find((o) => o.id === approveMatch[1]);
      if (!order) return sendJson(res, 404, { code: 404, msg: 'Order not found' });
      const body = await readJsonBody(req);
      order.status = 'approved';
      order.note = body.note || `Approved by ${session.username}`;
      return sendJson(res, 200, { code: 0, msg: 'Approved', item: order });
    }

    // 6. POST /api/v{1|2}/orders/:id/refund (ADMIN-ONLY WRITE + CSRF required — proves RBAC!)
    const refundMatch = pathname.match(new RegExp(`^${activePrefix}/orders/([^/]+)/refund$`));
    if (method === 'POST' && refundMatch) {
      if (req.headers['x-csrf-token'] !== session.csrfToken) {
        return sendJson(res, 403, { code: 403, msg: 'INVALID_CSRF_TOKEN' });
      }
      if (session.role !== 'admin') {
        return sendJson(res, 200, { code: 403, msg: 'FORBIDDEN_ADMIN_ONLY' });
      }
      const order = orders.find((o) => o.id === refundMatch[1]);
      if (!order) return sendJson(res, 404, { code: 404, msg: 'Order not found' });
      const body = await readJsonBody(req);
      order.status = 'refunded';
      order.note = body.reason || 'Refunded by admin';
      return sendJson(res, 200, { code: 0, msg: 'Refunded', item: order });
    }

    // 7. POST /graphql (Multi-operation GraphQL endpoint)
    if (method === 'POST' && pathname === '/graphql') {
      const body = await readJsonBody(req);
      const op = body.operationName || '';
      const vars = body.variables || {};
      if (op === 'GetCustomerOverview') {
        const list = vars.tier ? customers.filter((c) => c.tier === vars.tier) : customers;
        return sendJson(res, 200, { data: { customers: list } });
      }
      if (op === 'UpdateCustomerTier') {
        if (req.headers['x-csrf-token'] !== session.csrfToken) {
          return sendJson(res, 403, { errors: [{ message: 'INVALID_CSRF_TOKEN' }] });
        }
        const cust = customers.find((c) => c.id === vars.id);
        if (!cust) return sendJson(res, 200, { errors: [{ message: 'Customer not found' }] });
        cust.tier = vars.tier || cust.tier;
        return sendJson(res, 200, { data: { updateCustomerTier: { id: cust.id, tier: cust.tier } } });
      }
      return sendJson(res, 400, { errors: [{ message: `Unknown GraphQL operation: ${op}` }] });
    }

    return sendJson(res, 404, { code: 404, msg: 'Not found' });
  });

  await new Promise((resolve) => server.listen(options.port ?? 0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    baseUrl,
    port,
    server,
    getVersion: () => version,
    setVersion: (v) => { version = v; },
    expireSessions: () => { sessions.clear(); },
    close: () => new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())))
  };
}
