import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import {
  attachCdpBrowser,
  captureSessionViaCdp,
  launchCdpBrowser,
  normalizeBrowserUrl,
  probeChromeAttach,
  readDevToolsActivePort,
  resolveChromeHttpEndpoint,
  rewriteDebuggerWsUrl
} from '../src/cdp/browser.mjs';
import { importHarObject } from '../src/runtime/har-importer.mjs';
import { collapseDynamicPathSegments, computeInformativeResponseShape } from '../src/runtime/path-collapse.mjs';
import {
  extractSessionSecretValues,
  maskSecretPreview,
  mergeCapabilities,
  scanObjectForSecrets,
  scanStringForSecrets,
  scrubKnownSecretsFromPath,
  validateIrContract
} from '../src/ir/schema.mjs';
import { runDoctorChecks } from '../src/runtime/doctor.mjs';
import { saveRegisteredApp } from '../src/runtime/registry.mjs';
import { createMcpHandler } from '../src/mcp/server.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../bin/cli.mjs');

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function encodeServerTextFrame(text) {
  const payload = Buffer.from(text, 'utf8');
  if (payload.length < 126) {
    return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  }
  const hdr = Buffer.allocUnsafe(4);
  hdr[0] = 0x81;
  hdr[1] = 126;
  hdr.writeUInt16BE(payload.length, 2);
  return Buffer.concat([hdr, payload]);
}

/**
 * Minimal RFC 6455 mock CDP WebSocket server for testing Chrome 146 auto-connect & remote --browser-url.
 */
function startMockCdpServer({ exposeHttpJson = true, targets = [] } = {}) {
  return new Promise((resolve) => {
    const sockets = new Set();
    const methodsCalled = [];
    const srv = http.createServer((req, res) => {
      if (!exposeHttpJson) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      if (req.url === '/json/version') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            Browser: 'Chrome/146.0.0.0',
            webSocketDebuggerUrl: `ws://localhost:${port}/devtools/browser/mock-146`
          })
        );
        return;
      }
      if (req.url === '/json/list') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify(
            targets.map((t) => ({
              id: t.targetId,
              type: t.type || 'page',
              url: t.url,
              webSocketDebuggerUrl: `ws://localhost:${port}/devtools/page/${t.targetId}`
            }))
          )
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });

    srv.on('upgrade', (req, socket) => {
      sockets.add(socket);
      socket.on('close', () => sockets.delete(socket));
      const key = String(req.headers['sec-websocket-key'] || '');
      const accept = crypto.createHash('sha1').update(`${key}${WS_GUID}`).digest('base64');
      socket.write(
        [
          'HTTP/1.1 101 Switching Protocols',
          'Upgrade: websocket',
          'Connection: Upgrade',
          `Sec-WebSocket-Accept: ${accept}`,
          '\r\n'
        ].join('\r\n')
      );

      let buf = Buffer.alloc(0);
      socket.on('data', (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        while (buf.length >= 2) {
          const opcode = buf[0] & 0x0f;
          const masked = (buf[1] & 0x80) !== 0;
          let len = buf[1] & 0x7f;
          let offset = 2;
          if (len === 126) {
            if (buf.length < 4) return;
            len = buf.readUInt16BE(2);
            offset = 4;
          }
          const headerLen = offset + (masked ? 4 : 0);
          if (buf.length < headerLen + len) return;
          const mask = masked ? buf.subarray(offset, offset + 4) : null;
          const payload = Buffer.from(buf.subarray(headerLen, headerLen + len));
          if (mask) {
            for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
          }
          buf = buf.subarray(headerLen + len);
          if (opcode === 8) {
            socket.end();
            return;
          }
          if (opcode !== 1) continue;
          const msg = JSON.parse(payload.toString('utf8'));
          methodsCalled.push(msg.method);
          let result = {};
          if (msg.method === 'Target.getTargets') {
            result = { targetInfos: targets };
          } else if (msg.method === 'Target.attachToTarget') {
            result = { sessionId: `sid-${msg.params?.targetId || '0'}` };
          } else if (msg.method === 'Network.getCookies') {
            result = { cookies: [{ name: 'sid', value: 'mock_cookie_value_1234', domain: 'erp.corp.internal', path: '/' }] };
          } else if (msg.method === 'Runtime.evaluate') {
            result = { result: { value: [] } };
          }
          socket.write(encodeServerTextFrame(JSON.stringify({ id: msg.id, result })));
        }
      });
    });

    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        port,
        methodsCalled,
        close: () =>
          new Promise((done) => {
            for (const s of sockets) s.destroy();
            srv.close(() => done(undefined));
          })
      });
    });
  });
}

async function runCli(args, { expectFail = false } = {}) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      env: { ...process.env, NO_COLOR: '1' },
      maxBuffer: 10 * 1024 * 1024
    });
    if (expectFail) throw new Error(`Expected CLI failure for [${args.join(' ')}], got exit 0`);
    return { code: 0, stdout, stderr };
  } catch (err) {
    if (!expectFail) {
      throw new Error(`CLI failed (code=${err.code}) for [${args.join(' ')}]:\nstdout: ${err.stdout}\nstderr: ${err.stderr}`);
    }
    return { code: err.code || 1, stdout: err.stdout || '', stderr: err.stderr || '' };
  }
}

test('Upgrade 1: normalizeBrowserUrl, rewriteDebuggerWsUrl, DevToolsActivePort & Chrome 146 direct-WS auto-connect (including SEC-08 fail-closed)', async () => {
  // 1. URL normalization & fail-closed validation
  assert.equal(normalizeBrowserUrl('172.17.0.1:9222'), 'http://172.17.0.1:9222');
  assert.equal(normalizeBrowserUrl('https://10.0.0.5:9443/'), 'https://10.0.0.5:9443');
  assert.throws(() => normalizeBrowserUrl('http://user:pass@127.0.0.1:9222'), /credentials/i);
  assert.throws(() => normalizeBrowserUrl('file:///etc/passwd'), /http:\/\/ or https:\/\//i);
  assert.throws(() => normalizeBrowserUrl('http://127.0.0.1:9222/json/list'), /without a path/i);
  assert.throws(() => normalizeBrowserUrl('http://127.0.0.1:9222\r\nX-Inject: 1'), /control characters/i);

  assert.equal(
    rewriteDebuggerWsUrl('ws://localhost:9222/devtools/browser/abc', 'http://172.17.0.1:9222'),
    'ws://172.17.0.1:9222/devtools/browser/abc'
  );
  assert.equal(
    rewriteDebuggerWsUrl('ws://127.0.0.1:9222/devtools/page/1', 'https://chrome.internal:9443'),
    'wss://chrome.internal:9443/devtools/page/1'
  );

  // 2. Chrome 146 auto-connect: DevToolsActivePort + direct browser-WS (HTTP /json/list returns 404)
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-chrome146-'));
  const directWsServer = await startMockCdpServer({
    exposeHttpJson: false,
    targets: [
      { targetId: 'tab-1', type: 'page', url: 'https://portal.corp.internal/dashboard' },
      { targetId: 'tab-2', type: 'page', url: 'https://mail.personal.test/inbox' }
    ]
  });
  const remoteHttpServer = await startMockCdpServer({
    exposeHttpJson: true,
    targets: [{ targetId: 'tab-erp', type: 'page', url: 'https://erp.corp.internal/orders' }]
  });

  try {
    await fs.writeFile(
      path.join(tmpDir, 'DevToolsActivePort'),
      `${directWsServer.port}\n/devtools/browser/mock-146\n`,
      'utf8'
    );

    const readRes = await readDevToolsActivePort({ userDataDir: tmpDir });
    assert.equal(readRes.ok, true);
    assert.equal(readRes.port, directWsServer.port);
    assert.equal(readRes.wsPath, '/devtools/browser/mock-146');

    // Direct WS auto-connect attaches cleanly to matching tab
    const attached = await attachCdpBrowser({
      port: 'auto',
      userDataDir: tmpDir,
      targetUrlMatch: 'https://portal.corp.internal'
    });
    assert.equal(attached.attached, true);
    assert.equal(attached.autoConnected, true);
    assert.equal(attached.directBrowserWsOnly, true);
    assert.equal(attached.pageUrl, 'https://portal.corp.internal/dashboard');
    await attached.close();

    // SEC-08 fail-closed MUST still reject when targetUrlMatch matches no tab over direct WS
    await assert.rejects(
      () =>
        attachCdpBrowser({
          port: 'auto',
          userDataDir: tmpDir,
          targetUrlMatch: 'https://unopened-erp.corp.internal'
        }),
      (err) => err?.code === 'CDP_TARGET_TAB_NOT_FOUND'
    );

    // Stale DevToolsActivePort returns actionable Chrome 146 setup hint
    const staleDir = path.join(tmpDir, 'stale');
    await fs.mkdir(staleDir, { recursive: true });
    await fs.writeFile(path.join(staleDir, 'DevToolsActivePort'), '1\n/devtools/browser/dead\n', 'utf8');
    const staleRes = await readDevToolsActivePort({ userDataDir: staleDir, timeoutMs: 300 });
    assert.equal(staleRes.ok, false);
    assert.match(staleRes.message, /chrome:\/\/inspect\/#remote-debugging/);

    // Remote --browser-url attaches via HTTP /json/list + WS rewrite
    const remoteProbe = await probeChromeAttach({ browserUrl: `http://127.0.0.1:${remoteHttpServer.port}` });
    assert.equal(remoteProbe.ok, true);
    assert.equal(remoteProbe.mode, 'browser-url');
    assert.equal(remoteProbe.browserVersion, 'Chrome/146.0.0.0');

    const remoteAttached = await attachCdpBrowser({
      browserUrl: `http://127.0.0.1:${remoteHttpServer.port}`,
      targetUrlMatch: 'https://erp.corp.internal'
    });
    assert.equal(remoteAttached.attached, true);
    assert.equal(remoteAttached.pageUrl, 'https://erp.corp.internal/orders');
    await remoteAttached.close();

    // Audit regression: resolveChromeHttpEndpoint preserves HTTPS hostnames (TLS SNI) & IPv6 literals
    assert.equal(
      await resolveChromeHttpEndpoint('https://chrome.corp.internal:9443'),
      'https://chrome.corp.internal:9443'
    );
    assert.equal(await resolveChromeHttpEndpoint('http://[::1]:9222'), 'http://[::1]:9222');

    // Audit regression: WEBGRAFT_BROWSER_URL auto-discovery vs explicit numeric port isolation
    const envProbe = await probeChromeAttach({
      attachPort: 'auto',
      env: { WEBGRAFT_BROWSER_URL: `http://127.0.0.1:${remoteHttpServer.port}` }
    });
    assert.equal(envProbe.ok, true);
    assert.equal(envProbe.mode, 'browser-url');

    const isolatedPortProbe = await probeChromeAttach({
      attachPort: 1,
      env: { WEBGRAFT_BROWSER_URL: `http://127.0.0.1:${remoteHttpServer.port}` },
      timeoutMs: 250
    });
    assert.equal(isolatedPortProbe.ok, false);
    assert.equal(isolatedPortProbe.mode, 'port');

    // Invalid numeric ports fail cleanly without RangeError or auto-connect fallback
    const badPortProbe = await probeChromeAttach({ attachPort: 70000 });
    assert.equal(badPortProbe.ok, false);
    assert.equal(badPortProbe.mode, 'port');

    // Audit regression (Critical): captureSessionViaCdp with browserUrl only (no attachPort)
    // MUST NOT force-navigate the user's open remote tab AND MUST honor waitMs!
    remoteHttpServer.methodsCalled.length = 0;
    const t0 = performance.now();
    const capRes = await captureSessionViaCdp('https://erp.corp.internal/orders', {
      browserUrl: `http://127.0.0.1:${remoteHttpServer.port}`,
      waitMs: 120,
      harvestRuntimeScripts: false
    });
    const elapsed = performance.now() - t0;
    assert.ok(elapsed >= 95, `captureSessionViaCdp({ browserUrl, waitMs: 120 }) must wait ~120ms, got ${elapsed}ms`);
    assert.ok(
      !remoteHttpServer.methodsCalled.includes('Page.navigate'),
      'captureSessionViaCdp with browserUrl must not force-navigate open remote tab'
    );
    assert.equal(capRes.session.cookies[0]?.name, 'sid');
  } finally {
    await directWsServer.close();
    await remoteHttpServer.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Upgrade 2: response-shape path collapsing merges slug routes while protecting distinct shapes, bare action envelopes, RPC & 403', () => {
  // Bare enterprise status envelope MUST NOT be considered informative
  assert.equal(computeInformativeResponseShape({ code: 200, msg: '操作成功', data: null }), null);
  assert.equal(computeInformativeResponseShape({ ok: true, status: 'ok' }), null);
  assert.ok(
    computeInformativeResponseShape({ code: 0, data: { items: [{ id: 1, name: 'Alice', role: 'admin' }], total: 1 } })
  );

  const makeEntry = (method, url, status, bodyObj, headers = []) => ({
    _resourceType: 'xhr',
    request: { method, url, headers, cookies: [] },
    response: {
      status,
      headers: [{ name: 'content-type', value: 'application/json' }],
      content: { mimeType: 'application/json', text: JSON.stringify(bodyObj) }
    }
  });

  const har = {
    log: {
      version: '1.2',
      entries: [
        // 1. Dynamic tenant slugs with identical informative domain shape -> MUST collapse to /api/orgs/:org/members
        makeEntry('GET', 'https://erp.corp.test/api/orgs/acme/members', 200, {
          code: 0,
          data: { items: [{ id: 1, name: 'Alice', role: 'ops' }], total: 1 }
        }),
        makeEntry('GET', 'https://erp.corp.test/api/orgs/initech/members', 200, {
          code: 0,
          data: { items: [{ id: 2, name: 'Bob', role: 'ops' }], total: 1 }
        }),
        makeEntry('GET', 'https://erp.corp.test/api/orgs/globex/members', 200, {
          code: 0,
          data: { items: [{ id: 3, name: 'Carol', role: 'admin' }], total: 1 }
        }),
        // 403 on restricted tenant MUST NOT poison collapsed 200 route
        makeEntry('GET', 'https://erp.corp.test/api/orgs/restricted/members', 403, { code: 403, msg: 'Forbidden' }),

        // 2. Distinct sibling resources with different response shapes -> MUST stay separate
        makeEntry('GET', 'https://erp.corp.test/api/v1/jobs', 200, { jobCount: 5, openPositions: ['eng'] }),
        makeEntry('GET', 'https://erp.corp.test/api/v1/teams', 200, { teamLead: 'Dana', headcount: 12 }),
        makeEntry('GET', 'https://erp.corp.test/api/v1/budgets', 200, { fiscalYear: 2026, allocatedUsd: 50000 }),

        // 3. Action verb endpoints returning identical bare envelope -> MUST NOT collapse!
        makeEntry('POST', 'https://erp.corp.test/api/v1/orders/approve', 200, { code: 200, msg: '操作成功', data: null }),
        makeEntry('POST', 'https://erp.corp.test/api/v1/orders/reject', 200, { code: 200, msg: '操作成功', data: null }),
        makeEntry('POST', 'https://erp.corp.test/api/v1/orders/cancel', 200, { code: 200, msg: '操作成功', data: null })
      ]
    }
  };

  const imported = importHarObject(har, { baseUrl: 'https://erp.corp.test', compileWorkflow: false });
  // Merge alongside an AST-extracted `/api/orgs/:orgSlug/members` to verify seamless AST+HAR join!
  const ir = mergeCapabilities(
    [{ method: 'GET', url: '/api/orgs/:orgSlug/members', evidence: ['bundle'] }, ...imported.runtimeCandidates],
    { baseUrl: 'https://erp.corp.test', session: imported.session }
  );

  const orgCaps = ir.capabilities.filter((c) => c.pathTemplate.includes('/api/orgs/') && c.pathTemplate.endsWith('/members'));
  const readyOrgCap = orgCaps.find((c) => c.evidenceTier === 'runtime_verified');
  assert.ok(readyOrgCap, 'Collapsed /api/orgs/:org/members should merge with AST /api/orgs/:orgSlug/members as runtime_verified');
  assert.equal(readyOrgCap.pathTemplate, '/api/orgs/:orgSlug/members');
  assert.ok(
    !orgCaps.some((c) => /\/(acme|initech|globex)\//.test(c.pathTemplate)),
    'Concrete tenant slugs acme/initech/globex must be collapsed'
  );
  assert.ok(
    orgCaps.some((c) => c.pathTemplate === '/api/orgs/restricted/members' && c.evidenceTier === 'pruned_403'),
    '403 restricted tenant must remain isolated rather than poisoning the 200 collapsed route'
  );

  // Distinct resource shapes stay distinct
  assert.ok(ir.capabilities.some((c) => c.pathTemplate === '/api/v1/jobs'));
  assert.ok(ir.capabilities.some((c) => c.pathTemplate === '/api/v1/teams'));
  assert.ok(ir.capabilities.some((c) => c.pathTemplate === '/api/v1/budgets'));

  // Bare-envelope action verbs stay distinct
  assert.ok(ir.capabilities.some((c) => c.pathTemplate === '/api/v1/orders/approve'));
  assert.ok(ir.capabilities.some((c) => c.pathTemplate === '/api/v1/orders/reject'));
  assert.ok(ir.capabilities.some((c) => c.pathTemplate === '/api/v1/orders/cancel'));

  // Direct unit check on collapseDynamicPathSegments return metadata
  const direct = [
    { method: 'GET', url: '/users/alice/profile', sampleResponse: { status: 200, keys: ['id', 'email', 'dept'] } },
    { method: 'GET', url: '/users/bob/profile', sampleResponse: { status: 200, keys: ['id', 'email', 'dept'] } },
    { method: 'GET', url: '/users/carol/profile', sampleResponse: { status: 200, keys: ['id', 'email', 'dept'] } }
  ];
  const res = collapseDynamicPathSegments(direct);
  assert.equal(res.collapsedCount, 3);
  assert.deepEqual(res.collapsedRoutes, ['GET /users/:user/profile']);

  // Audit regression (Required): empty paginated lists MUST NOT collapse unrelated endpoints!
  const emptyPaginated = [
    {
      method: 'GET',
      url: '/api/v1/orders',
      sampleResponse: { status: 200, keys: ['code', 'msg', 'data'], dataKeys: ['list', 'total', 'page', 'pageSize'], isList: true },
      _responseShape: computeInformativeResponseShape({ code: 0, msg: 'ok', data: { list: [], total: 0, page: 1, pageSize: 20 } })
    },
    {
      method: 'GET',
      url: '/api/v1/invoices',
      sampleResponse: { status: 200, keys: ['code', 'msg', 'data'], dataKeys: ['list', 'total', 'page', 'pageSize'], isList: true },
      _responseShape: computeInformativeResponseShape({ code: 0, msg: 'ok', data: { list: [], total: 0, page: 1, pageSize: 20 } })
    },
    {
      method: 'GET',
      url: '/api/v1/tickets',
      sampleResponse: { status: 200, keys: ['code', 'msg', 'data'], dataKeys: ['list', 'total', 'page', 'pageSize'], isList: true },
      _responseShape: computeInformativeResponseShape({ code: 0, msg: 'ok', data: { list: [], total: 0, page: 1, pageSize: 20 } })
    }
  ];
  assert.equal(emptyPaginated[0]._responseShape, null);
  const emptyRes = collapseDynamicPathSegments(emptyPaginated);
  assert.equal(emptyRes.collapsedCount, 0);
  assert.equal(emptyPaginated[0].url, '/api/v1/orders');
  assert.equal('_responseShape' in emptyPaginated[0], false, '_responseShape must always be stripped');

  // Audit regression (Required): HTTP-200 AUTH_REQUIRED/FAILED envelopes, RPC .do, and GraphQL MUST NOT collapse
  const guarded = [
    { method: 'GET', url: '/api/v1/alpha', readiness: 'AUTH_REQUIRED', sampleResponse: { status: 200, keys: ['error', 'redirectUrl'] } },
    { method: 'GET', url: '/api/v1/beta', readiness: 'AUTH_REQUIRED', sampleResponse: { status: 200, keys: ['error', 'redirectUrl'] } },
    { method: 'GET', url: '/api/v1/gamma', readiness: 'AUTH_REQUIRED', sampleResponse: { status: 200, keys: ['error', 'redirectUrl'] } },
    { method: 'POST', url: '/oa/a.do', sampleResponse: { status: 200, keys: ['id', 'title'] } },
    { method: 'POST', url: '/oa/b.do', sampleResponse: { status: 200, keys: ['id', 'title'] } },
    { method: 'POST', url: '/oa/c.do', sampleResponse: { status: 200, keys: ['id', 'title'] } },
    { method: 'POST', url: '/gql/a', operationName: 'GetA', sampleResponse: { status: 200, keys: ['id', 'title'] } },
    { method: 'POST', url: '/gql/b', operationName: 'GetB', sampleResponse: { status: 200, keys: ['id', 'title'] } },
    { method: 'POST', url: '/gql/c', operationName: 'GetC', sampleResponse: { status: 200, keys: ['id', 'title'] } }
  ];
  assert.equal(collapseDynamicPathSegments(guarded).collapsedCount, 0);

  // Early-return (< minDistinct) MUST still strip _responseShape scratch field
  const single = [{ method: 'GET', url: '/api/v1/only', _responseShape: 'obj:{a:string,b:number}' }];
  collapseDynamicPathSegments(single);
  assert.equal('_responseShape' in single[0], false);
});

test('Upgrade 3a: deep secret leak scanner, reverse credential tainting & path scrubbing', () => {
  const realSecret = 'corp_sess_9876543210abcdef';
  const fakeJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyXzEyMyJ9.signature_abcdef123456';
  const session = {
    origin: 'https://erp.corp.test',
    bearerToken: realSecret,
    cookies: [{ name: 'JSESSIONID', value: 'JSESS_LIVE_0123456789ABCD', domain: 'erp.corp.test', path: '/' }]
  };
  const knownSecrets = extractSessionSecretValues(session);
  assert.ok(knownSecrets.includes(realSecret));
  assert.ok(knownSecrets.includes('JSESS_LIVE_0123456789ABCD'));

  // Path scrubbing strips real session secrets & raw JWTs embedded in URL path segments
  assert.equal(
    scrubKnownSecretsFromPath(`/api/v1/files/${realSecret}/download`, knownSecrets),
    '/api/v1/files/:secretToken/download'
  );
  assert.equal(
    scrubKnownSecretsFromPath(`/api/v1/sso/${fakeJwt}/callback`, knownSecrets),
    '/api/v1/sso/:jwtToken/callback'
  );
  // Tomcat / Java matrix param scrubbing
  assert.equal(
    scrubKnownSecretsFromPath(`/oa/report.do;jsessionid=JSESS_LIVE_0123456789ABCD`, knownSecrets),
    '/oa/report.do;jsessionid=:secretToken'
  );
  // Short secrets <= 12 chars are masked completely without leaking prefix/suffix
  assert.equal(maskSecretPreview('123456789'), '*** (len=9)');

  // HAR import scrubs a real session token that appeared in a URL path segment
  const taintedHar = {
    log: {
      version: '1.2',
      entries: [
        {
          _resourceType: 'xhr',
          request: {
            method: 'GET',
            url: `https://erp.corp.test/api/v1/reports/${realSecret}/status`,
            headers: [{ name: 'authorization', value: `Bearer ${realSecret}` }],
            cookies: []
          },
          response: {
            status: 200,
            headers: [{ name: 'content-type', value: 'application/json' }],
            content: { mimeType: 'application/json', text: JSON.stringify({ state: 'ready', rows: 42 }) }
          }
        }
      ]
    }
  };
  const imported = importHarObject(taintedHar, { baseUrl: 'https://erp.corp.test', compileWorkflow: false });
  assert.equal(imported.runtimeCandidates[0].url, '/api/v1/reports/:secretToken/status');

  // Deep scanner catches provider keys, cookie literals, Bearer/Basic/PEM, mixed prose+secrets, and reverse-tainted keys/values
  const badObj = {
    bearer: 'Bearer live_secret_token_9988776655443322',
    basic: 'Basic dXNlcjpzdXBlcl9zZWNyZXRfcGFzc3dvcmQ=',
    pem: '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA',
    aws: 'AKIAIOSFODNN7EXAMPLE',
    gh: 'ghp_1234567890abcdefghij1234567890abcd',
    cookie: 'cf_clearance=abcdef0123456789_live_cookie',
    cookieAfterPlaceholder: 'JSESSIONID=<redacted>; cf_clearance=abcdef0123456789_live_cookie',
    taintedVal: `prefix_${realSecret}_suffix`,
    // Critical audit regressions: prose words (`your`, `example`, `sample`) and ellipses (`...`, `***`) MUST NEVER bypass detection!
    proseYour: `Use your token: ${realSecret}`,
    proseExampleUrl: `https://portal.example.com/api?t=${realSecret}`,
    proseEllipsisBearer: 'Truncated header... Bearer live_secret_token_9988776655443322',
    proseSampleJwt: `sample response leaked ${fakeJwt}`,
    proseStarsGh: '*** ghp_1234567890abcdefghij1234567890abcd',
    [realSecret]: 'nested',
    // Safe placeholders (including >=16 char snake_case placeholders) MUST NOT trigger false positives
    safePlaceholder: 'Bearer your_api_token_here',
    safeRedacted: '<redacted>',
    safeTemplate: '{{session.token}}',
    safeEnvName: 'ACME_SESSION_COOKIE'
  };
  const scan = scanObjectForSecrets(badObj, { knownSecrets });
  assert.equal(scan.ok, false);
  const rules = new Set(scan.findings.map((f) => f.rule));
  assert.ok(rules.has('bearer_token'));
  assert.ok(rules.has('basic_auth'));
  assert.ok(rules.has('private_key_pem'));
  assert.ok(rules.has('aws_access_key'));
  assert.ok(rules.has('github_token'));
  assert.ok(rules.has('session_cookie_literal:cf_clearance'));
  assert.ok(rules.has('session_secret_taint'));
  assert.ok(rules.has('session_secret_taint_key'));
  for (const key of ['cookieAfterPlaceholder', 'proseYour', 'proseExampleUrl', 'proseEllipsisBearer', 'proseSampleJwt', 'proseStarsGh']) {
    assert.ok(
      scan.findings.some((f) => f.path.endsWith(`.${key}`)),
      `Expected secret finding for ${key}`
    );
  }
  assert.ok(!scan.findings.some((f) => f.path.includes('safe')));
  assert.equal(scanStringForSecrets('Bearer your_api_token_here').length, 0);
  // Masked previews MUST NOT echo the full raw secret
  assert.ok(!JSON.stringify(scan.findings).includes(realSecret));

  // validateIrContract catches leaked provider key & reverse-tainted session secret inside IR
  const ir = mergeCapabilities(
    [{ method: 'GET', url: '/api/v1/orders', evidence: ['bundle'] }],
    { baseUrl: 'https://erp.corp.test' }
  );
  ir.capabilities[0].description = `debug leak ${realSecret}`;
  const valRes = validateIrContract(ir, { knownSecrets });
  assert.equal(valRes.ok, false);
  assert.ok(valRes.errors.some((e) => e.includes('session_secret_taint')));
});

test('Upgrade 3b: webgraft doctor CLI & validate --session E2E (exit codes 0/1/2, permissions, leak audit & site preflight)', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-doctor-e2e-'));
  const homeDir = path.join(tmpDir, 'wg-home');

  try {
    // 1. Clean doctor run (no explicit --attach -> unreachable Chrome is warn, exit code 0)
    const cleanRes = await runCli(['doctor', '--home', homeDir, '--json']);
    const cleanJson = JSON.parse(cleanRes.stdout);
    assert.equal(cleanJson.ok, true);
    assert.ok(cleanJson.checks.some((c) => c.name === 'node_version' && c.status === 'ok'));
    assert.ok(cleanJson.checks.some((c) => c.name === 'runtime_deps' && c.status === 'ok'));

    // 2. Explicit unreachable --attach port -> doctor fails closed with status=error and exit code 1
    const failAttach = await runCli(['doctor', '--home', homeDir, '--attach', '1', '--json'], { expectFail: true });
    assert.equal(failAttach.code, 1);
    const failAttachJson = JSON.parse(failAttach.stdout);
    assert.equal(failAttachJson.ok, false);
    assert.ok(failAttachJson.checks.some((c) => c.name === 'chrome_attach' && c.status === 'error'));

    // 3. Invalid --attach value & bare value flags -> usage error exit code 2
    const badAttach = await runCli(['doctor', '--home', homeDir, '--attach=notaport'], { expectFail: true });
    assert.equal(badAttach.code, 2);
    const bareBrowserUrl = await runCli(['doctor', '--home', homeDir, '--browser-url'], { expectFail: true });
    assert.equal(bareBrowserUrl.code, 2);

    // 3b. MCP attachPort validation & zero browserUrl SSRF surface
    let hookSawAttachPort = null;
    const mcp = createMcpHandler({
      homeDir,
      cdpCaptureHook: async (_url, opts) => {
        hookSawAttachPort = opts.attachPort;
        return {
          session: { origin: 'https://erp.corp.test', cookies: [] },
          runtimeCandidates: [],
          runtimeScriptCandidates: [],
          trafficCount: 0
        };
      }
    });
    try {
      const toolsReply = await mcp.handleRequest({ id: 1, method: 'tools/list' });
      const toolsJson = JSON.stringify(toolsReply.result.tools);
      assert.equal(toolsReply.result.tools.length, 8);
      assert.ok(!toolsJson.includes('browserUrl'), 'MCP tool schemas must not expose SSRF-prone browserUrl input');

      for (const invalidPort of ['notaport', 0, -1, 70000]) {
        const badConn = await mcp.handleRequest({
          id: 2,
          method: 'tools/call',
          params: { name: 'connect_app', arguments: { url: 'https://erp.corp.test', login: 'attach', attachPort: invalidPort } }
        });
        const badConnPayload = JSON.parse(badConn.result.content[0].text);
        assert.equal(badConnPayload.ok, false);
        assert.equal(badConnPayload.error, 'INVALID_ATTACH_PORT');

        const badHarv = await mcp.handleRequest({
          id: 3,
          method: 'tools/call',
          params: { name: 'harvest_app', arguments: { url: 'https://erp.corp.test', mode: 'attach', attachPort: invalidPort } }
        });
        const badHarvPayload = JSON.parse(badHarv.result.content[0].text);
        assert.equal(badHarvPayload.ok, false);
        assert.equal(badHarvPayload.error, 'INVALID_ATTACH_PORT');
      }

      // Valid attachPort: 'auto' passes through cleanly to capture hook
      const preSaved = await saveRegisteredApp({
        homeDir,
        appId: 'auto-erp',
        name: 'Auto ERP',
        ir: mergeCapabilities([{ method: 'GET', url: '/api/v1/ping', evidence: ['bundle'] }], { baseUrl: 'https://erp.corp.test' }),
        session: null
      });
      assert.ok(preSaved.paths.irPath);
      const okHarv = await mcp.handleRequest({
        id: 4,
        method: 'tools/call',
        params: { name: 'harvest_app', arguments: { appId: 'auto-erp', mode: 'attach', attachPort: 'auto' } }
      });
      const okHarvPayload = JSON.parse(okHarv.result.content[0].text);
      assert.equal(okHarvPayload.ok, true);
      assert.equal(hookSawAttachPort, 'auto');
    } finally {
      await mcp.close();
    }

    // 4. Site profile preflight catches missing expectedPermissions file
    const badSitePath = path.join(tmpDir, 'bad-site.json');
    await fs.writeFile(
      badSitePath,
      JSON.stringify({ name: 'bad', hosts: [{ url: 'https://portal.corp.test' }], expectedPermissions: './missing.json' }),
      'utf8'
    );
    const badSiteRes = await runCli(['doctor', '--home', homeDir, '--site', badSitePath, '--json'], { expectFail: true });
    assert.equal(badSiteRes.code, 1);
    assert.ok(JSON.parse(badSiteRes.stdout).checks.some((c) => c.name === 'site_profile' && c.status === 'error'));

    // 5. Save a registered app whose capabilities.json leaks a session token -> doctor + validate --session BOTH catch it!
    const secretTok = 'erp_live_secret_value_77889900';
    const session = {
      origin: 'https://erp.corp.test',
      bearerToken: secretTok,
      cookies: [{ name: 'sid', value: 'cookie_live_1122334455', domain: 'erp.corp.test', path: '/', expires: 1000 }]
    };
    const ir = mergeCapabilities(
      [{ method: 'GET', url: '/api/v1/items', evidence: ['runtime'] }],
      { baseUrl: 'https://erp.corp.test', session }
    );
    if (ir.runManifest) ir.runManifest.elapsedMs = 12;
    ir.capabilities[0].description = `leaked=${secretTok}`;
    const saved = await saveRegisteredApp({ homeDir, appId: 'leaked-erp', name: 'Leaked ERP', ir, session });

    // Bare --session on validate MUST fail closed with exit code 2 instead of skipping taint check
    const bareSession = await runCli(['validate', saved.paths.irPath, '--session'], { expectFail: true });
    assert.equal(bareSession.code, 2);

    // CLI validate --strict --session MUST fail with exit code 1
    const valLeak = await runCli(
      ['validate', saved.paths.irPath, '--strict', '--session', saved.paths.sessionPath],
      { expectFail: true }
    );
    assert.equal(valLeak.code, 1);
    assert.match(valLeak.stdout, /session_secret_taint/);
    assert.ok(!valLeak.stdout.includes(secretTok), 'validate output must mask leaked secret');

    // Doctor sessions_audit MUST fail with status=error on leaked IR
    const docLeak = await runCli(['doctor', '--home', homeDir, '--app', 'leaked-erp', '--json'], { expectFail: true });
    assert.equal(docLeak.code, 1);
    const docLeakJson = JSON.parse(docLeak.stdout);
    assert.ok(docLeakJson.checks.some((c) => c.name === 'sessions_audit' && c.status === 'error'));

    // Fix the leak, loosen session.json permissions on POSIX -> doctor warns on loose 0644 permissions
    ir.capabilities[0].description = 'clean description';
    await fs.writeFile(saved.paths.irPath, JSON.stringify(ir, null, 2), 'utf8');
    if (process.platform !== 'win32') {
      await fs.chmod(saved.paths.sessionPath, 0o644);
      const docWarn = await runDoctorChecks({ homeDir, appId: 'leaked-erp' });
      const sessCheck = docWarn.checks.find((c) => c.name === 'sessions_audit');
      assert.equal(sessCheck?.status, 'warn');
      assert.match(sessCheck?.message || '', /loose session\.json permissions/);
    }
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('launchCdpBrowser teardown: kills orphan process tree, closes stderr pipe & removes userDataDir on error/early-exit/timeout', async () => {
  // 1. Non-existent executable -> proc 'error' rejects cleanly
  await assert.rejects(
    () => launchCdpBrowser({ executablePath: path.join(os.tmpdir(), `missing-chrome-${Date.now()}`), launchTimeoutMs: 500 }),
    /ENOENT|spawn/i
  );

  // 2. Early exit (passing Node itself with Chrome flags fails immediately with non-zero code)
  await assert.rejects(
    () => launchCdpBrowser({ executablePath: process.execPath, launchTimeoutMs: 1500 }),
    /Chrome exited early/
  );

  // 3. POSIX timeout against a fast shell stub that ignores SIGTERM, spawns a grandchild holding stderr,
  //    and records its own PID, grandchild PID, and the exact --user-data-dir path passed by launchCdpBrowser.
  if (process.platform !== 'win32') {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-mock-chrome-'));
    const infoFile = path.join(tmpDir, 'proc-info.txt');
    const mockExe = path.join(tmpDir, 'mock-chrome.sh');
    await fs.writeFile(
      mockExe,
      `#!/bin/sh\n` +
        `trap '' TERM\n` +
        `UD=""\n` +
        `for arg in "$@"; do\n` +
        `  case "$arg" in --user-data-dir=*) UD="\${arg#--user-data-dir=}" ;; esac\n` +
        `done\n` +
        `sleep 30 &\n` +
        `CHILD=$!\n` +
        `printf '%s\\n%s\\n%s\\n' "$$" "$CHILD" "$UD" > ${JSON.stringify(`${infoFile}.tmp`)}\n` +
        `mv ${JSON.stringify(`${infoFile}.tmp`)} ${JSON.stringify(infoFile)}\n` +
        `wait "$CHILD"\n`,
      { mode: 0o755 }
    );

    try {
      let caughtErr = null;
      try {
        await launchCdpBrowser({ executablePath: mockExe, launchTimeoutMs: 2500 });
      } catch (err) {
        caughtErr = err;
      }
      assert.ok(caughtErr, 'launchCdpBrowser must reject on timeout');
      assert.match(String(caughtErr.message), /Timed out waiting for Chrome DevTools WS URL after 2500ms/);
      let infoRaw = '';
      try {
        infoRaw = await fs.readFile(infoFile, 'utf8');
      } catch (readErr) {
        throw new Error(`proc-info.txt missing after timeout (${caughtErr.message}): ${readErr.message}`);
      }
      const [parentPidStr, childPidStr, recordedUserDataDir] = infoRaw.trim().split('\n');
      const parentPid = Number(parentPidStr);
      const childPid = Number(childPidStr);
      assert.ok(parentPid > 0 && childPid > 0, `Expected valid PIDs, got ${parentPidStr}/${childPidStr}`);
      assert.ok(recordedUserDataDir && recordedUserDataDir.includes('webgraft-chrome-'), 'Expected recorded userDataDir');

      const isPidAlive = (pid) => {
        try {
          process.kill(pid, 0);
          return true;
        } catch {
          return false;
        }
      };
      assert.equal(isPidAlive(parentPid), false, 'Timed-out Chrome parent PID must be killed');
      // Wait briefly for PID 1 to reap the killed grandchild so zombie state cannot flake on busy CI runners
      let childAlive = isPidAlive(childPid);
      for (let i = 0; i < 10 && childAlive; i++) {
        await new Promise((r) => setTimeout(r, 40));
        childAlive = isPidAlive(childPid);
      }
      assert.equal(childAlive, false, 'Timed-out Chrome grandchild PID must also be killed via process group');
      await assert.rejects(() => fs.access(recordedUserDataDir), 'Timed-out Chrome userDataDir must be removed');
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
    }
  }
});
