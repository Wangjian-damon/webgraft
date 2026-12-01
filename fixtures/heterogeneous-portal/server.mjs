import http from 'node:http';

const VALID_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJvcHMtOTkiLCJyb2xlcyI6WyJvcGVyYXRvciJdLCJpc3MiOiJjb3JwLWlkcCJ9.sig_heterogeneous_v03_fixture';

function listenOnRandomPort(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ port: addr.port, origin: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function readRawBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
  });
}

/**
 * Heterogeneous Enterprise Portal Fixture (3 distinct origins):
 *  - App Origin:  Portal SPA + /login -> /oauth/callback (localStorage JWT) -> /dashboard
 *  - IdP Origin:  Multi-hop SSO + MFA (/oauth/authorize sets intermediate sso_state cookie -> /mfa -> callback)
 *  - API Origin:  Cross-origin gateway supporting dynamic-prefix endpoints, application/x-www-form-urlencoded,
 *                 multipart/form-data upload, CSV attachment export, and x-sign frontend-signed dispatch.
 */
export async function startHeterogeneousPortalFixture() {
  const uploadedFiles = [];
  const escalatedTickets = [];
  const dispatches = [];

  let appOrigin = '';
  let idpOrigin = '';
  let apiOrigin = '';

  // 1. Mock External IdP (Multi-hop SSO + MFA)
  const idpServer = http.createServer(async (req, res) => {
    const u = new URL(req.url, idpOrigin || 'http://127.0.0.1');
    if (u.pathname === '/oauth/authorize') {
      const redirect = u.searchParams.get('redirect') || `${appOrigin}/oauth/callback`;
      // Sets an intermediate SSO cookie BEFORE MFA completes — must NOT trigger premature auto-auth close!
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'set-cookie': 'sso_state=intermediate_sso_cookie_1234567890; Path=/; HttpOnly'
      });
      res.end(`<!doctype html><html><body>
        <h1>Corp IdP SSO</h1>
        <a id="go-mfa" href="/mfa?redirect=${encodeURIComponent(redirect)}">Continue to MFA</a>
      </body></html>`);
      return;
    }
    if (u.pathname === '/mfa') {
      const redirect = u.searchParams.get('redirect') || `${appOrigin}/oauth/callback`;
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'set-cookie': 'mfa_challenge=challenge_xyz_987654321; Path=/; HttpOnly'
      });
      res.end(`<!doctype html><html><body>
        <h1>Corp IdP MFA</h1>
        <button id="btn-mfa-ok" onclick="window.location.href='${redirect}?code=valid_sso_code'">Verify OTP</button>
      </body></html>`);
      return;
    }
    res.writeHead(404);
    res.end('IdP Not Found');
  });

  // 2. Mock Cross-Origin API Gateway
  const apiServer = http.createServer(async (req, res) => {
    const reqOrigin = req.headers.origin || appOrigin || '*';
    const corsHeaders = {
      'access-control-allow-origin': reqOrigin,
      'access-control-allow-credentials': 'true',
      'access-control-allow-methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
      'access-control-allow-headers': 'authorization, content-type, x-sign, x-csrf-token, accept'
    };

    if (req.method === 'OPTIONS') {
      res.writeHead(204, corsHeaders);
      res.end();
      return;
    }

    const u = new URL(req.url, apiOrigin || 'http://127.0.0.1');
    const auth = String(req.headers.authorization || '');
    const authed = auth === `Bearer ${VALID_JWT}`;

    if (!authed) {
      res.writeHead(401, { ...corsHeaders, 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 401, msg: 'Missing or invalid Bearer token' }));
      return;
    }

    const rawBuf = await readRawBody(req);
    const rawStr = rawBuf.toString('utf8');
    const ct = String(req.headers['content-type'] || '').toLowerCase();

    // Dynamic-prefix runtime endpoints
    if (req.method === 'POST' && u.pathname === '/prod-gw/api/v1/resource-ql') {
      const body = JSON.parse(rawStr || '{}');
      res.writeHead(200, { ...corsHeaders, 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          code: 0,
          name: u.searchParams.get('name') || '',
          actions: body.actions || [],
          items: [{ key: 'portal.title', value: 'Corp Ops Center' }]
        })
      );
      return;
    }

    if (req.method === 'POST' && u.pathname === '/prod-gw/api/v1/standalone-ql') {
      const body = JSON.parse(rawStr || '{}');
      res.writeHead(200, { ...corsHeaders, 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          code: 0,
          scope: u.searchParams.get('scope') || '',
          query: body.query || '',
          matched: 4
        })
      );
      return;
    }

    // Legacy form-urlencoded endpoint (strictly rejects JSON!)
    if (req.method === 'POST' && u.pathname === '/legacy/tickets/escalate') {
      if (!ct.includes('application/x-www-form-urlencoded')) {
        res.writeHead(415, { ...corsHeaders, 'content-type': 'application/json' });
        res.end(JSON.stringify({ code: 415, msg: 'Expected application/x-www-form-urlencoded' }));
        return;
      }
      const sp = new URLSearchParams(rawStr);
      const record = {
        ticketId: sp.get('ticketId') || '',
        level: sp.get('level') || '',
        escalated: true
      };
      escalatedTickets.push(record);
      res.writeHead(200, { ...corsHeaders, 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, ticket: record }));
      return;
    }

    // Multipart file upload endpoint
    if (req.method === 'POST' && u.pathname === '/api/v1/attachments/upload') {
      if (!ct.includes('multipart/form-data')) {
        res.writeHead(415, { ...corsHeaders, 'content-type': 'application/json' });
        res.end(JSON.stringify({ code: 415, msg: 'Expected multipart/form-data' }));
        return;
      }
      const fileMatch = rawStr.match(/name="file";\s*filename="([^"]+)"/i);
      const ticketMatch = rawStr.match(/name="ticketId"\r?\n\r?\n([^\r\n]+)/i);
      const rec = {
        ticketId: ticketMatch?.[1] || '',
        filename: fileMatch?.[1] || 'unknown',
        totalBytes: rawBuf.length,
        containsPayload: rawStr.includes('ATTACHMENT_HELLO_WORLD')
      };
      uploadedFiles.push(rec);
      res.writeHead(200, { ...corsHeaders, 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, uploaded: true, ...rec }));
      return;
    }

    // CSV attachment export endpoint
    if (req.method === 'GET' && u.pathname === '/api/v1/reports/compliance.csv') {
      const csv = 'ticketId,owner,status\nTKT-801,alice,open\nTKT-802,bob,closed\n';
      res.writeHead(200, {
        ...corsHeaders,
        'content-type': 'text/csv; charset=utf-8',
        'content-disposition': 'attachment; filename="compliance-q3.csv"'
      });
      res.end(csv);
      return;
    }

    // Frontend-signed endpoint requiring browser page context (x-sign header)
    if (req.method === 'POST' && u.pathname === '/api/v1/secure/dispatch') {
      const expectedSig = `sig-${rawStr.length}`;
      if (req.headers['x-sign'] !== expectedSig) {
        res.writeHead(403, { ...corsHeaders, 'content-type': 'application/json' });
        res.end(JSON.stringify({ code: 40301, msg: 'Missing valid x-sign signature header' }));
        return;
      }
      const body = JSON.parse(rawStr || '{}');
      const rec = { callee: body.callee, templateId: body.templateId, signed: true };
      dispatches.push(rec);
      res.writeHead(200, { ...corsHeaders, 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, dispatched: true, ...rec }));
      return;
    }

    res.writeHead(404, { ...corsHeaders, 'content-type': 'application/json' });
    res.end(JSON.stringify({ code: 404, msg: `Unknown API route: ${u.pathname}` }));
  });

  // 3. Main App Portal Server
  const appServer = http.createServer(async (req, res) => {
    const u = new URL(req.url, appOrigin || 'http://127.0.0.1');

    if (u.pathname === '/app.js') {
      res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' });
      res.end(`
        const API_ORIGIN = '${apiOrigin}';
        function gwCall(cfg) {
          const env = window.__GW_ENV__ || 'prod-gw';
          return axios({ url: API_ORIGIN + '/' + env + '/api/v1' + cfg.path, method: cfg.method || 'POST', data: cfg.data });
        }
        export function loadResourceQl(locale) {
          return gwCall({ path: '/resource-ql?name=i18n_' + locale, data: { actions: ['read'] } });
        }
        export function queryStandaloneQl(scope) {
          return gwCall({ path: '/standalone-ql?scope=' + scope, data: { query: '*' } });
        }
        export function escalateTicket(ticketId, level) {
          const sp = new URLSearchParams({ ticketId, level });
          return fetch(API_ORIGIN + '/legacy/tickets/escalate', { method: 'POST', body: sp });
        }
        export function uploadTicketAttachment(ticketId, file) {
          const fd = new FormData();
          fd.append('ticketId', ticketId);
          fd.append('file', file);
          return fetch(API_ORIGIN + '/api/v1/attachments/upload', { method: 'POST', body: fd });
        }
        export function exportComplianceCsv() {
          return fetch(API_ORIGIN + '/api/v1/reports/compliance.csv');
        }
        export function dispatchSignedCall(callee, templateId) {
          return axios.post(API_ORIGIN + '/api/v1/secure/dispatch', { callee, templateId });
        }
        export function getStoredToken() {
          return localStorage.getItem('portal_access_token');
        }
      `);
      return;
    }

    if (u.pathname === '/' || u.pathname === '/login') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html><head><script src="/app.js"></script></head><body>
        <h1>Heterogeneous Enterprise Portal</h1>
        <button id="btn-sso" onclick="window.location.href='${idpOrigin}/oauth/authorize?redirect=${encodeURIComponent(appOrigin + '/oauth/callback')}'">Sign in with Corp SSO</button>
        <script>
          window.__WEBGRAFT_REQUEST__ = async ({ url, method, headers, body }) => {
            const payloadStr = typeof body === 'string' ? body : '';
            const res = await fetch(url, {
              method,
              credentials: 'include',
              headers: { ...(headers || {}), 'x-sign': 'sig-' + payloadStr.length },
              body
            });
            const text = await res.text();
            let data = text;
            try { data = JSON.parse(text); } catch {}
            return { status: res.status, data };
          };
        </script>
      </body></html>`);
      return;
    }

    if (u.pathname === '/oauth/callback') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html><body>
        <script>
          localStorage.setItem('portal_access_token', ${JSON.stringify(VALID_JWT)});
          setTimeout(() => { window.location.href = '/dashboard'; }, 120);
        </script>
      </body></html>`);
      return;
    }

    if (u.pathname === '/dashboard') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html><head><script src="/app.js"></script></head><body>
        <h1>Dashboard Ready</h1>
        <script>
          window.__GW_ENV__ = 'prod-gw';
          window.__WEBGRAFT_REQUEST__ = async ({ url, method, headers, body }) => {
            const payloadStr = typeof body === 'string' ? body : '';
            const res = await fetch(url, {
              method,
              credentials: 'include',
              headers: { ...(headers || {}), 'x-sign': 'sig-' + payloadStr.length },
              body
            });
            const text = await res.text();
            let data = text;
            try { data = JSON.parse(text); } catch {}
            return { status: res.status, data };
          };
          (async () => {
            const tok = localStorage.getItem('portal_access_token');
            if (!tok) return;
            await fetch('${apiOrigin}/prod-gw/api/v1/resource-ql?name=i18n_zh', {
              method: 'POST',
              headers: { 'content-type': 'application/json', authorization: 'Bearer ' + tok },
              body: JSON.stringify({ actions: ['read'] })
            });
          })();
        </script>
      </body></html>`);
      return;
    }

    res.writeHead(404);
    res.end('App Not Found');
  });

  const [idpInfo, apiInfo, appInfo] = await Promise.all([
    listenOnRandomPort(idpServer),
    listenOnRandomPort(apiServer),
    listenOnRandomPort(appServer)
  ]);
  idpOrigin = idpInfo.origin;
  apiOrigin = apiInfo.origin;
  appOrigin = appInfo.origin;

  return {
    appOrigin,
    idpOrigin,
    apiOrigin,
    validJwt: VALID_JWT,
    uploadedFiles,
    escalatedTickets,
    dispatches,
    async close() {
      await Promise.all([
        new Promise((r) => appServer.close(r)),
        new Promise((r) => apiServer.close(r)),
        new Promise((r) => idpServer.close(r))
      ]);
    }
  };
}
