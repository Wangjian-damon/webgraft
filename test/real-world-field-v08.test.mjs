import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { classifySafetyDetailed } from '../src/ir/safety.mjs';
import { extractFromCode } from '../src/extract/ast-extractor.mjs';
import { analyzeLiveUrl } from '../src/extract/bundle-loader.mjs';
import { runAnalyzeWorkflow } from '../src/core/workflows.mjs';

const execFileAsync = promisify(execFile);
const CLI_PATH = path.resolve(process.cwd(), 'bin/cli.mjs');

function startServer(handler) {
  return new Promise((resolve, reject) => {
    const srv = http.createServer(handler);
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      srv.off('error', reject);
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        baseUrl: `http://127.0.0.1:${port}`,
        close: () => new Promise((r) => srv.close(() => r(undefined)))
      });
    });
  });
}

test('Real-World Field Fix 1 (Grafana RTK Query): generic callback symbolName("query") MUST NOT downgrade mutating POSTs to READ_POST, and rotate/reload classify accurately', () => {
  // RTK Query `builder.mutation({ query: (arg) => ({ url: '/access-control/roles', method: 'POST', body: arg }) })`
  const createRole = classifySafetyDetailed({
    method: 'POST',
    pathTemplate: '/access-control/roles',
    symbolName: 'query'
  });
  assert.equal(createRole.safety, 'WRITE');
  assert.equal(createRole.safetyAxes.requiresHuman, true);
  assert.equal(createRole.safetyAxes.blastRadius, 'high');

  const rotateToken = classifySafetyDetailed({
    method: 'POST',
    pathTemplate: '/api/user/auth-tokens/rotate',
    symbolName: 'query'
  });
  assert.equal(rotateToken.safety, 'DANGEROUS_WRITE');
  assert.equal(rotateToken.safetyAxes.requiresHuman, true);

  const reloadLdap = classifySafetyDetailed({
    method: 'POST',
    pathTemplate: '/admin/ldap/reload',
    symbolName: 'query'
  });
  assert.equal(reloadLdap.safety, 'WRITE');

  // Genuine path-level search POST stays READ_POST even with symbolName='query'
  const searchRoles = classifySafetyDetailed({
    method: 'POST',
    pathTemplate: '/access-control/teams/roles/search',
    symbolName: 'query'
  });
  assert.equal(searchRoles.safety, 'READ_POST');

  // Explicit OA RPC actionKey `method=queryLeave` stays READ_POST
  const oaQuery = classifySafetyDetailed({
    method: 'POST',
    pathTemplate: '/oa/api.do',
    actionKey: 'method=queryLeave'
  });
  assert.equal(oaQuery.safety, 'READ_POST');

  // Noun/verb non-collision checks (issue, sign, expire)
  assert.equal(classifySafetyDetailed({ method: 'POST', pathTemplate: '/api/v1/issue/search' }).safety, 'READ_POST');
  assert.equal(classifySafetyDetailed({ method: 'POST', pathTemplate: '/api/v1/verifySign' }).safety, 'READ_POST');
  assert.equal(classifySafetyDetailed({ method: 'GET', pathTemplate: '/api/v1/getExpireTime' }).safety, 'READ');
});

test('Real-World Field Fix 2 (Grafana/Arco Asset CDN): zero-auth first-party entry asset CDN discovery with strict auth-header stripping, telemetry blocking & explicit allowCrossOrigin: false opt-out', async () => {
  let cdnRequests = [];
  let telemetryHits = 0;
  let redirLoopHits = 0;

  const cdnSrv = await startServer((req, res) => {
    cdnRequests.push({
      url: req.url,
      cookie: req.headers.cookie || null,
      authorization: req.headers.authorization || null,
      xToken: req.headers['x-token'] || null,
      xApiKey: req.headers['x-api-key'] || null,
      xTenantId: req.headers['x-tenant-id'] || null,
      csrfToken: req.headers['csrf-token'] || null
    });
    if (req.url === '/grafana/public/build/runtime.a1b2c3d4.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`const e = { 78121: "deadbeef" }; export function chunkUrl(id){ return id + "." + e[id] + ".js"; }`);
      return;
    }
    if (req.url === '/grafana/public/build/78121.deadbeef.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`export function loadHome() { return fetch('/api/dashboards/home'); }`);
      return;
    }
    if (req.url === '/collect-autotrack.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`export function bad() { return fetch('/api/from-blocked-redirect'); }`);
      return;
    }
    res.writeHead(404);
    res.end();
  });

  const telemetrySrv = await startServer((req, res) => {
    telemetryHits += 1;
    res.writeHead(200, { 'content-type': 'application/javascript' });
    res.end(`export function ping() { return fetch('/api/fake-telemetry'); }`);
  });

  const appSrv = await startServer((req, res) => {
    if (req.url === '/redir-to-blocked.js') {
      res.writeHead(302, { location: `${cdnSrv.baseUrl}/collect-autotrack.js` });
      res.end();
      return;
    }
    if (req.url === '/redir-to-cdn.js') {
      res.writeHead(302, { location: `${cdnSrv.baseUrl}/grafana/public/build/78121.deadbeef.js` });
      res.end('<html>Redirecting...</html>');
      return;
    }
    if (req.url === '/redir-to-nested.js') {
      res.writeHead(302, { location: '/nested/sub/real-entry.js' });
      res.end('<html>Redirecting...</html>');
      return;
    }
    if (req.url === '/nested/sub/real-entry.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`import { NESTED_API } from './config.js'; import('./post-redir-lazy.js'); export function loadLinked() { return fetch(NESTED_API); }`);
      return;
    }
    if (req.url === '/nested/sub/config.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`export const NESTED_API = '/api/from-post-redirect-esm-link';`);
      return;
    }
    if (req.url === '/nested/sub/post-redir-lazy.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`export function loadNested() { return fetch('/api/from-post-redirect-lazy'); }`);
      return;
    }
    if (req.url === '/redir-loop.js') {
      redirLoopHits += 1;
      res.writeHead(302, { location: '/redir-loop.js' });
      res.end('loop');
      return;
    }
    if (req.url === '/redir-file.js') {
      res.writeHead(302, { location: 'file:///etc/passwd' });
      res.end('bad proto');
      return;
    }
    if (req.url === '/missing-404.js') {
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('Not found');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(`<!doctype html><html><head>
      <script type="module" src="${cdnSrv.baseUrl}/grafana/public/build/runtime.a1b2c3d4.js"></script>
      <script src="/redir-to-blocked.js"></script>
      <script src="/redir-to-cdn.js"></script>
      <script src="/redir-to-nested.js"></script>
      <script src="/redir-loop.js"></script>
      <script src="/redir-file.js"></script>
      <script src="/missing-404.js"></script>
      <script async src="${telemetrySrv.baseUrl}/obj/static/collect-autotrack.js"></script>
    </head><body>Grafana</body></html>`);
  });

  try {
    // 1. Default mode: auto-discovers first-party CDN entry + relative lazy chunk with STRICT safe-header allowlist
    const defaultRes = await analyzeLiveUrl(appSrv.baseUrl, {
      useChunkCache: false,
      headers: {
        cookie: 'sid=TOP_SECRET_COOKIE',
        authorization: 'Bearer TOP_SECRET_JWT',
        'x-token': 'SECRET_X_TOKEN',
        'x-api-key': 'SECRET_API_KEY',
        'x-tenant-id': 'SECRET_TENANT',
        'csrf-token': 'SECRET_CSRF_ALT'
      }
    });
    assert.ok(
      defaultRes.capabilities.some((c) => c.url === '/api/dashboards/home'),
      'Default analyzeLiveUrl must discover endpoints from first-party entry asset CDN and its relative chunks'
    );
    assert.ok(
      defaultRes.capabilities.some((c) => c.url === '/api/from-post-redirect-lazy'),
      'Relative imports inside a redirected script MUST resolve against the post-redirect URL'
    );
    assert.ok(
      defaultRes.capabilities.some((c) => c.url === '/api/from-post-redirect-esm-link'),
      'Static relative ESM imports inside a redirected script MUST link against post-redirect finalShortName'
    );
    assert.equal(redirLoopHits, 6, 'Self-redirect loop must cap strictly at 5 redirects (6 total fetches)');
    assert.ok(
      !defaultRes.analyzedUrls.some((u) => /redir-loop\.js|redir-file\.js|missing-404\.js/.test(u)),
      'Loop, file:// redirect, and 404 scripts must not appear in analyzedUrls'
    );
    assert.ok(
      !defaultRes.capabilities.some((c) => c.url === '/api/from-blocked-redirect'),
      'Same-origin 302 redirect to blocked telemetry path MUST be refused'
    );
    assert.equal(telemetryHits, 0, 'Telemetry script /collect-autotrack.js MUST be blocked even on default CDN discovery');
    assert.ok(cdnRequests.length >= 2, 'Expected both CDN entry and CDN lazy chunk requests');
    for (const reqLog of cdnRequests) {
      assert.equal(reqLog.cookie, null, `Cookie MUST NOT leak to cross-origin CDN (${reqLog.url})`);
      assert.equal(reqLog.authorization, null, `Authorization MUST NOT leak to cross-origin CDN (${reqLog.url})`);
      assert.equal(reqLog.xToken, null, `X-Token MUST NOT leak to cross-origin CDN (${reqLog.url})`);
      assert.equal(reqLog.xApiKey, null, `X-Api-Key MUST NOT leak to cross-origin CDN (${reqLog.url})`);
      assert.equal(reqLog.xTenantId, null, `X-Tenant-Id MUST NOT leak to cross-origin CDN (${reqLog.url})`);
      assert.equal(reqLog.csrfToken, null, `Csrf-Token MUST NOT leak to cross-origin CDN (${reqLog.url})`);
    }

    // 2. Default runAnalyzeWorkflow (CLI path) MUST also auto-discover first-party entry CDN!
    const wfRes = await runAnalyzeWorkflow({ target: appSrv.baseUrl });
    assert.ok(
      wfRes.ir.capabilities.some((c) => c.pathTemplate === '/api/dashboards/home'),
      'runAnalyzeWorkflow default must inherit first-party entry CDN auto-discovery'
    );

    // 3. Explicit allowCrossOrigin: false MUST block BOTH direct CDN fetches AND same-origin 302 -> cross-origin redirects!
    cdnRequests = [];
    const strictRes = await analyzeLiveUrl(appSrv.baseUrl, {
      allowCrossOrigin: false,
      useChunkCache: false,
      headers: { 'x-token': 'SECRET_X_TOKEN', 'x-api-key': 'SECRET_API_KEY' }
    });
    assert.equal(cdnRequests.length, 0, 'Explicit allowCrossOrigin: false must block both direct and 302-redirected cross-origin CDN scripts');
    assert.ok(
      !strictRes.capabilities.some((c) => c.url === '/api/dashboards/home'),
      'Cross-origin CDN capability must not be extracted when allowCrossOrigin is false'
    );
    assert.ok(
      strictRes.capabilities.some((c) => c.url === '/api/from-post-redirect-lazy'),
      'Same-origin redirected chunks still work when allowCrossOrigin is false'
    );

    // 4. CLI black-box flag propagation: omitted enables default CDN discovery; --allow-cross-origin=false disables it
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'wg-field-cli-'));
    try {
      const outDefault = path.join(tmpDir, 'default.json');
      const outStrict = path.join(tmpDir, 'strict.json');
      await execFileAsync(process.execPath, [CLI_PATH, 'analyze', appSrv.baseUrl, '--out', outDefault], { timeout: 15000 });
      const cliDefaultIr = JSON.parse(await fs.readFile(outDefault, 'utf8'));
      assert.ok(
        cliDefaultIr.capabilities.some((c) => c.pathTemplate === '/api/dashboards/home'),
        'CLI analyze without --allow-cross-origin must discover first-party CDN endpoints'
      );

      cdnRequests = [];
      await execFileAsync(process.execPath, [CLI_PATH, 'analyze', appSrv.baseUrl, '--allow-cross-origin=false', '--out', outStrict], { timeout: 15000 });
      const cliStrictIr = JSON.parse(await fs.readFile(outStrict, 'utf8'));
      assert.equal(cdnRequests.length, 0, 'CLI --allow-cross-origin=false must block cross-origin CDN fetches');
      assert.ok(
        !cliStrictIr.capabilities.some((c) => c.pathTemplate === '/api/dashboards/home'),
        'CLI --allow-cross-origin=false must exclude cross-origin CDN endpoints'
      );
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  } finally {
    await Promise.all([appSrv.close(), cdnSrv.close(), telemetrySrv.close()]);
  }
});

test('Real-World Field Fix 3 (RuoYi Live Vue 2/3): extracts compiled permission directives from minified Vue 2 render calls and minified Vue 3 withDirectives', () => {
  const minifiedVue2 = `
    function render() {
      var t = this, e = t.$createElement, a = t._self._c || e;
      return a("div", [
        a("el-button", {
          directives: [{ name: "hasPermi", rawName: "v-hasPermi", value: ["monitor:job:add"], expression: "['monitor:job:add']" }],
          attrs: { type: "primary" }
        }),
        a("el-button", {
          directives: [{ name: "hasPermi", rawName: "v-hasPermi.any", value: ["monitor:logininfor:remove"] }]
        })
      ]);
    }
  `;
  const v2 = extractFromCode(minifiedVue2, 'chunk-04621586.js');
  const v2Codes = new Set((v2.permissionGates || []).map((g) => g.code));
  assert.ok(v2Codes.has('monitor:job:add'), 'Must extract minified Vue 2 directive monitor:job:add');
  assert.ok(v2Codes.has('monitor:logininfor:remove'), 'Must extract minified Vue 2 directive with modifier v-hasPermi.any');

  const minifiedVue3 = `
    function renderA(ctx) {
      const n = e("hasPermi");
      const innerParamShadow = ({ n }) => r(h("span"), [[n, "param_shadowed"]]);
      const innerDestructShadow = () => {
        const { n } = getCustom();
        const _directive_hasPermi = null;
        return [r(h("span"), [[n, "local_destruct_shadowed"]]), r(h("span"), [[_directive_hasPermi, "named_shadowed"]])];
      };
      return [
        r(h("button"), [[n, ["system:user:export", "system:user:remove"]]]),
        r(h("button"), [[e("hasPermi"), ["system:inline:run"]]]),
        innerParamShadow,
        innerDestructShadow
      ];
    }
    function renderB(ctx) {
      const n = e("loading");
      return r(h("div"), [[n, "spinner_active"]]);
    }
  `;
  const v3 = extractFromCode(minifiedVue3, 'user-chunk.js');
  const v3Codes = new Set((v3.permissionGates || []).map((g) => g.code));
  assert.ok(v3Codes.has('system:user:export'), 'Must extract minified Vue 3 directive system:user:export');
  assert.ok(v3Codes.has('system:user:remove'), 'Must extract minified Vue 3 directive system:user:remove');
  assert.ok(v3Codes.has('system:inline:run'), 'Must extract inline minified Vue 3 resolveDirective call');
  assert.equal(v3Codes.has('spinner_active'), false, 'Sibling renderB local `n = e("loading")` MUST NOT inherit renderA hasPermi directive');
  assert.equal(v3Codes.has('param_shadowed'), false, 'Nested destructured param `{ n }` MUST shadow outer hasPermi binding');
  assert.equal(v3Codes.has('local_destruct_shadowed'), false, 'Nested destructured local `const { n }` MUST shadow outer hasPermi binding');
  assert.equal(v3Codes.has('named_shadowed'), false, 'Explicitly shadowed `_directive_hasPermi` MUST NOT fall back to heuristic name');

  const sfcVue3 = `
    function renderStandardSfc(_ctx, _cache) {
      const _directive_hasPermi = _resolveDirective("hasPermi");
      const _directive_hasRole = resolveDirective$1("hasRole");
      return [
        _withDirectives(_createElementVNode("button"), [[_directive_hasPermi, ["system:sfc:edit"]]]),
        withDirectives$1(h("button"), [[_directive_hasRole, ["admin:sfc:audit"]]])
      ];
    }
  `;
  const sfc = extractFromCode(sfcVue3, 'sfc-standard.js');
  const sfcCodes = new Set((sfc.permissionGates || []).map((g) => g.code));
  assert.ok(sfcCodes.has('system:sfc:edit'), 'Standard Vue 3 SFC _resolveDirective + _withDirectives MUST still extract cleanly');
  assert.ok(sfcCodes.has('admin:sfc:audit'), 'Rollup-suffixed resolveDirective$1 + withDirectives$1 MUST extract cleanly');
});

test('Real-World Field Fix 4 (Gitea Minified Lexical Scope): function-local dynamic URLs, destructured locals and short vars MUST NOT bleed across sibling functions', () => {
  const giteaLike = `
    const base = "/api/v1/outer";
    const cfg = { url: "/api/v1/outer-member" };
    function f1(repoLink, issueNumber) {
      const r = \`\${repoLink}/issues/\${issueNumber}\`;
      return fetch(r);
    }
    function f2(p8) {
      const r = location.protocol === 'https:' ? 'wss:' : 'ws:';
      return fetch(\`\${r}//\${window.location.host}\${p8}/-/ws\`);
    }
    function f3(h5, uid) {
      const e = \`\${h5}/repo/search?q=test&uid=\${uid}\`;
      return fetch(e);
    }
    function f4(t, o) {
      const e = getBase();
      return fetch(\`\${e}/_preview/\${t}/\${o}\`);
    }
    function f5() {
      const { base } = getDynamicConfig();
      return fetch(\`\${base}/items\`);
    }
    function f6() {
      const { cfg } = getDynamicConfig();
      return fetch(cfg.url);
    }
  `;
  const ext = extractFromCode(giteaLike, 'index.BJ2hRx5x.js');
  const allPaths = [
    ...ext.capabilities.map((c) => c.pathTemplate || c.url),
    ...(ext.unresolved || []).map((u) => u.pathTemplate)
  ];
  assert.ok(
    !allPaths.some((p) => p.includes('/issues/:issueNumber//') || (p.includes('/repo/search') && p.includes('/_preview/'))),
    `Sibling function minified vars leaked across functions: ${JSON.stringify(allPaths)}`
  );
  assert.ok(
    !allPaths.includes('/api/v1/outer/items'),
    `Destructured local \`const { base } = getDynamicConfig()\` must shadow outer \`base\`, got: ${JSON.stringify(allPaths)}`
  );
  assert.ok(
    !allPaths.includes('/api/v1/outer-member'),
    `Destructured local \`const { cfg } = getDynamicConfig()\` must shadow outer \`cfg.url\`, got: ${JSON.stringify(allPaths)}`
  );
});
