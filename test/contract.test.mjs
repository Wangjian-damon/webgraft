import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { extractFromCode } from '../src/extract/ast-extractor.mjs';
import { assertIrContract, mergeCapabilities, validateIrContract } from '../src/ir/schema.mjs';
import { importHarObject } from '../src/runtime/har-importer.mjs';
import { matchUserIntent } from '../src/runtime/intent-router.mjs';
import { verifyReadCapabilities } from '../src/runtime/executor.mjs';
import { runConnectWorkflow, runHarvestWorkflow } from '../src/core/workflows.mjs';
import { runInitSetup } from '../src/init/setup.mjs';
import { matchIntentAcrossApps } from '../src/runtime/registry.mjs';

test('IR Contract Validator: accepts valid v0.6.0 IR and rejects every structural, cold-scan & secret-leak violation', () => {
  const validIr = mergeCapabilities(
    [
      { method: 'GET', url: '/api/v1/items', evidence: ['bundle'] },
      { method: 'DELETE', url: '/api/v1/items/:id', evidence: ['bundle'] }
    ],
    {
      baseUrl: 'https://portal.example',
      elapsedMs: 42,
      permissionGates: [{ code: 'ITEMS_VIEW', kind: 'call', evidence: { chunk: 'app.js', source: 'static', span: { line: 1, col: 1 } } }],
      expectedPermissionCodes: ['ITEMS_VIEW', 'ITEMS_ADMIN'],
      unresolved: [
        {
          method: 'POST',
          rawPath: '/acf-ql',
          pathTemplate: '/:systemKey-proxy/acf-ql',
          prefixTemplate: '/:systemKey-proxy',
          unresolvedPrefix: true,
          reason: 'Dynamic prefix',
          evidence: ['bundle']
        }
      ]
    }
  );

  const okRes = assertIrContract(validIr, 'validIr', { requireElapsedMs: true });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.errors.length, 0);

  // 1. Missing elapsedMs rejected in strict mode
  const noElapsed = structuredClone(validIr);
  delete noElapsed.runManifest.elapsedMs;
  assert.equal(validateIrContract(noElapsed, { requireElapsedMs: true }).ok, false);
  assert.equal(validateIrContract(noElapsed, { requireElapsedMs: false }).ok, true);

  // 2. Cold-scan dishonesty (claiming authenticated_reachable on cold-static unauth IR) rejected
  const dishonestCold = structuredClone(validIr);
  dishonestCold.capabilities[0].evidenceTier = 'authenticated_reachable';
  dishonestCold.stats.evidenceTiers.discovered -= 1;
  dishonestCold.stats.evidenceTiers.authenticated_reachable += 1;
  const coldCheck = validateIrContract(dishonestCold);
  assert.equal(coldCheck.ok, false);
  assert.ok(coldCheck.errors.some((e) => /cold-static unauthenticated IR must have evidenceTier="discovered"/.test(e)));

  // 3. Raw secret leak inside target.authHints rejected
  const leakedAuth = structuredClone(validIr);
  leakedAuth.target.authHints.bearerToken = 'secret-raw-token';
  assert.equal(validateIrContract(leakedAuth).ok, false);

  const leakedJwt = structuredClone(validIr);
  leakedJwt.target.authHints.reason = 'Found eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef1234';
  assert.equal(validateIrContract(leakedJwt).ok, false);

  // 4. Unredacted password example inside bodyParams rejected
  const leakedBody = structuredClone(validIr);
  leakedBody.capabilities[1].bodyParams = { password: { type: 'string', example: 'Hunter2!' } };
  const bodyCheck = validateIrContract(leakedBody);
  assert.equal(bodyCheck.ok, false);
  assert.ok(bodyCheck.errors.some((e) => /unredacted sensitive example/.test(e)));

  // 5. Stats mismatch & permissionAudit inconsistency rejected
  const driftedStats = structuredClone(validIr);
  driftedStats.stats.total = 999;
  driftedStats.permissionAudit.missedCount = 99;
  const driftCheck = validateIrContract(driftedStats);
  assert.equal(driftCheck.ok, false);
  assert.ok(driftCheck.errors.some((e) => /stats\.total/.test(e)));
  assert.ok(driftCheck.errors.some((e) => /permissionAudit/.test(e)));

  // 6. Duplicate canonicalKey rejected
  const dupKey = structuredClone(validIr);
  dupKey.capabilities.push(structuredClone(dupKey.capabilities[0]));
  dupKey.stats.total += 1;
  dupKey.stats.evidenceTiers.discovered += 1;
  dupKey.stats.schemaCompleteness[dupKey.capabilities[0].schemaCompleteness] += 1;
  const dupCheck = validateIrContract(dupKey);
  assert.equal(dupCheck.ok, false);
  assert.ok(dupCheck.errors.some((e) => /duplicate canonicalKey/.test(e)));

  // 7. Nested object secret leak & camelCase sensitive key rejected; <redacted-jwt> accepted
  const nestedLeak = structuredClone(validIr);
  nestedLeak.capabilities[1].bodyParams = {
    payload: { type: 'object', example: { newPassword: 'PlainPassword123!' } }
  };
  assert.equal(validateIrContract(nestedLeak).ok, false, 'Nested camelCase password leak must be rejected');

  const redactedJwtOk = structuredClone(validIr);
  redactedJwtOk.capabilities[1].bodyParams = {
    idToken: { type: 'string', example: '<redacted-jwt>' }
  };
  assert.equal(validateIrContract(redactedJwtOk).ok, true, '<redacted-jwt> must be accepted by validateIrContract');

  // 8. runtime-unauthenticated mode & probed cold 403 accepted cleanly
  const unauthRuntime = mergeCapabilities(
    [{ method: 'GET', url: '/api/v1/public/status', evidence: ['runtime'] }],
    { baseUrl: 'https://ip-trusted.internal', elapsedMs: 12 }
  );
  assert.equal(unauthRuntime.runManifest.mode, 'runtime-unauthenticated');
  assertIrContract(unauthRuntime, 'runtime-unauthenticated', { requireElapsedMs: true });

  const probedCold403 = structuredClone(validIr);
  probedCold403.runManifest.probeBreakdown = { probed: 1, ok: 0, http403: 1 };
  probedCold403.capabilities[0].readiness = 'FORBIDDEN';
  probedCold403.capabilities[0].evidenceTier = 'pruned_403';
  probedCold403.stats.evidenceTiers.discovered -= 1;
  probedCold403.stats.evidenceTiers.pruned_403 += 1;
  assertIrContract(probedCold403, 'probedCold403', { requireElapsedMs: true });
});

test('Review Blind-Spot Regressions: variable-name --prefix resolution, re-merge sources/resolved preservation, HAR nested redaction & HTTP-200 error envelopes, cold match_intent & init 7-tool sync', async () => {
  // 1. Variable-name prefixes {"systemKey":"space-proxy"} and {"systemKey":"space"} both resolve /:systemKey-proxy/acf-ql -> /space-proxy/acf-ql!
  const unresItem = {
    method: 'POST',
    rawPath: '/acf-ql',
    pathTemplate: '/:systemKey-proxy/acf-ql',
    prefixTemplate: '/:systemKey-proxy',
    unresolvedPrefix: true,
    reason: 'Dynamic prefix',
    sourceFile: 'chunk-a.js',
    span: { line: 10, col: 4 },
    evidence: ['bundle']
  };
  const irPref1 = mergeCapabilities([], {
    baseUrl: 'https://portal.internal',
    unresolved: [unresItem],
    resolvedPrefixes: { systemKey: 'space-proxy' },
    elapsedMs: 5
  });
  const cap1 = irPref1.capabilities.find((c) => c.pathTemplate === '/space-proxy/acf-ql');
  assert.ok(cap1, '{"systemKey":"space-proxy"} must resolve /:systemKey-proxy/acf-ql -> /space-proxy/acf-ql');
  assert.equal(cap1.resolvedFromUnresolved.source, 'explicit-prefix');
  assert.equal(cap1.span?.line, 10, 'Promoted capability must preserve unresolved span');
  assertIrContract(irPref1, 'irPref1', { requireElapsedMs: true });

  const irPref2 = mergeCapabilities([], {
    baseUrl: 'https://portal.internal',
    unresolved: [unresItem],
    resolvedPrefixes: { systemKey: 'space' },
    elapsedMs: 5
  });
  assert.ok(
    irPref2.capabilities.some((c) => c.pathTemplate === '/space-proxy/acf-ql'),
    '{"systemKey":"space"} must substitute into /:systemKey-proxy -> /space-proxy/acf-ql'
  );

  // Re-merging existing IR capabilities must preserve sources[] and resolvedFromUnresolved!
  const remerged = mergeCapabilities(
    irPref1.capabilities.map((c) => ({ ...c, url: c.pathTemplate })),
    { baseUrl: 'https://portal.internal', elapsedMs: 6 }
  );
  assert.deepEqual(remerged.capabilities[0].sources, ['chunk-a.js'], 'Re-merge must preserve sources[]');
  assert.equal(remerged.stats.resolvedFromUnresolved, 1, 'Re-merge must preserve resolvedFromUnresolved');

  // 2. HAR nested-object secret redaction + Bearer JWT + HTTP-200 { code: 403 } / { code: 401 } envelopes
  const envelopeHar = {
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'POST',
            url: 'https://portal.internal/api/v1/user/reset?token=secretQueryVal',
            headers: [
              { name: 'cookie', value: 'sid=ok' },
              { name: 'content-type', value: 'application/json' }
            ],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({
                payload: {
                  newPassword: 'PlainNestedPassword!',
                  authHeader: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig1234',
                  safeName: 'alice'
                },
                idToken: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig1234'
              })
            }
          },
          response: {
            status: 200,
            headers: [{ name: 'content-type', value: 'application/json' }],
            content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, ok: true }) }
          }
        },
        {
          request: { method: 'GET', url: 'https://portal.internal/api/v1/admin/audit', headers: [] },
          response: {
            status: 200,
            headers: [{ name: 'content-type', value: 'application/json' }],
            content: { mimeType: 'application/json', text: JSON.stringify({ code: 403, message: 'No permission' }) }
          }
        },
        {
          request: { method: 'GET', url: 'https://portal.internal/api/v1/session/expired', headers: [] },
          response: {
            status: 200,
            headers: [{ name: 'content-type', value: 'application/json' }],
            content: { mimeType: 'application/json', text: JSON.stringify({ code: 401, message: 'Token expired' }) }
          }
        }
      ]
    }
  };
  const harOut = importHarObject(envelopeHar, { baseUrl: 'https://portal.internal' });
  const harIr = mergeCapabilities(harOut.runtimeCandidates, {
    baseUrl: 'https://portal.internal',
    captureMode: 'har-import',
    session: harOut.session,
    elapsedMs: 9
  });
  assertIrContract(harIr, 'envelopeHarIr', { requireElapsedMs: true });
  const resetCap = harIr.capabilities.find((c) => c.pathTemplate === '/api/v1/user/reset');
  assert.equal(resetCap.bodyParams.payload.example.newPassword, '<redacted>');
  assert.equal(resetCap.bodyParams.payload.example.authHeader, '<redacted-jwt>');
  assert.equal(resetCap.bodyParams.payload.example.safeName, 'alice');
  assert.equal(resetCap.queryParams.token.example, '<redacted>');
  const env403 = harIr.capabilities.find((c) => c.pathTemplate === '/api/v1/admin/audit');
  const env401 = harIr.capabilities.find((c) => c.pathTemplate === '/api/v1/session/expired');
  assert.equal(env403.evidenceTier, 'pruned_403', 'HTTP 200 { code: 403 } envelope must grade as pruned_403');
  assert.equal(env401.evidenceTier, 'discovered', 'HTTP 200 { code: 401 } envelope must grade as discovered');

  // 3. Cold-scan matchIntentAcrossApps: recommendedTool must be null and guidance must NOT say 可直接完成!
  const coldDelIr = mergeCapabilities(
    [{ method: 'DELETE', url: '/api/v1/xbot/:id', evidence: ['bundle'] }],
    { baseUrl: 'https://portal.internal', elapsedMs: 2 }
  );
  const coldMatch = await matchIntentAcrossApps({
    query: '删除 xbot 记录',
    inMemoryApps: [{ meta: { appId: 'p', name: 'portal' }, ir: coldDelIr, session: null }]
  });
  assert.equal(coldMatch.recommended.recommendedTool, null, 'Cold-scan match must NOT recommend run_write');
  assert.match(coldMatch.guidance, /未验证，不可直接执行/);
  assert.doesNotMatch(coldMatch.guidance, /任务可完成|任务可直接完成/);

  // 4. runInitSetup includes all 7 MCP tools (incl. harvest_app)
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-init-7tool-'));
  try {
    const initRes = await runInitSetup({ targetDir: tmpDir, cliEntryPath: '/path/to/cli.mjs' });
    assert.ok(initRes.recommendedHarnessPermissions.alwaysAllow.includes('harvest_app'));
    const skillMd = await fs.readFile(initRes.skillPath, 'utf8');
    assert.match(skillMd, /harvest_app/);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
});

test('Live Acceptance P1-1: extracts component buttonKey/permissionKey props and customPath route from minified createElement & JSX without HTML accessKey false positives', () => {
  const umiSnippet = `
    function renderBtns() {
      return [
        S.createElement(V.Z, { buttonKey: "BUSINESS_PRODUCTION_EDIT", customPath: "/business" }, "Edit"),
        S.createElement(V.Z, { buttonKey: "BUSINESS_PRODUCTION_NEW", customPath: "/business" }, "New"),
        _.createElement(S.Z, { buttonKey: "BUSINESS_CONFIG_EDIT" }),
        _.createElement(S.Z, { buttonKey: "BUSINESS_CONFIG_FORBIDDEN" }),
        _.createElement(S.Z, { buttonKey: "BUSINESS_CONFIG_DEL" }),
        _.createElement(S.Z, { buttonKey: "BUSINESS_CONFIG_NEW" }),
        React.createElement("button", { accessKey: "s", key: "row_1" }, "Save")
      ];
    }
  `;
  const minExt = extractFromCode(umiSnippet, 'space-oss-proxy/umi.js', { evidenceTag: 'bundle', gateSource: 'runtime' });
  const codes = new Set(minExt.permissionGates.map((g) => g.code));
  for (const expected of [
    'BUSINESS_PRODUCTION_EDIT',
    'BUSINESS_PRODUCTION_NEW',
    'BUSINESS_CONFIG_EDIT',
    'BUSINESS_CONFIG_FORBIDDEN',
    'BUSINESS_CONFIG_DEL',
    'BUSINESS_CONFIG_NEW'
  ]) {
    assert.ok(codes.has(expected), `Missing minified buttonKey gate: ${expected}`);
  }
  assert.equal(codes.has('s'), false, 'Standard HTML accessKey must NOT emit a permission gate');
  assert.equal(codes.has('row_1'), false, 'React key prop must NOT emit a permission gate');

  const prodEdit = minExt.permissionGates.find((g) => g.code === 'BUSINESS_PRODUCTION_EDIT');
  assert.equal(prodEdit?.route, '/business', 'Sibling customPath prop must populate gate.route');
  assert.equal(prodEdit?.evidence?.source, 'runtime');

  const jsxSnippet = `
    export const Panel = () => (
      <div>
        <CustomAction permissionKey="SPACE_REPORT_EXPORT" customPath="/reports" />
        <CustomAction btnKey="SPACE_AUDIT_VIEW" routePath="/audit" />
        <button accessKey="k">Shortcut</button>
      </div>
    );
  `;
  const jsxExt = extractFromCode(jsxSnippet, 'Panel.tsx', { evidenceTag: 'repo', gateSource: 'static' });
  const jsxCodes = new Set(jsxExt.permissionGates.map((g) => g.code));
  assert.ok(jsxCodes.has('SPACE_REPORT_EXPORT'));
  assert.ok(jsxCodes.has('SPACE_AUDIT_VIEW'));
  assert.equal(jsxCodes.has('k'), false);
  assert.equal(jsxExt.permissionGates.find((g) => g.code === 'SPACE_REPORT_EXPORT')?.route, '/reports');
  assert.equal(jsxExt.permissionGates.find((g) => g.code === 'SPACE_AUDIT_VIEW')?.route, '/audit');
});

test('Live Acceptance P1-2: HAR import surfaces principalCaptured=false and principalNote when identity payload is absent', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-har-principal-note-'));
  const homeDir = path.join(tmpDir, 'wg-home');
  const noPrincipalHar = path.join(tmpDir, 'no-principal.har');
  const withPrincipalHar = path.join(tmpDir, 'with-principal.har');
  try {
    await fs.writeFile(
      noPrincipalHar,
      JSON.stringify({
        log: {
          version: '1.2',
          entries: [
            {
              request: {
                method: 'GET',
                url: 'https://portal.internal/api/v1/items',
                headers: [{ name: 'cookie', value: 'sid=abc' }]
              },
              response: {
                status: 200,
                headers: [{ name: 'content-type', value: 'application/json' }],
                content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: [] }) }
              }
            }
          ]
        }
      }),
      'utf8'
    );
    const missingRes = await runHarvestWorkflow({
      homeDir,
      mode: 'har',
      harPath: noPrincipalHar,
      name: 'har-no-principal',
      verify: false
    });
    assert.equal(missingRes.principalCaptured, false);
    assert.match(missingRes.principalNote || '', /Preserve log|home|principal/i);

    await fs.writeFile(
      withPrincipalHar,
      JSON.stringify({
        log: {
          version: '1.2',
          entries: [
            {
              request: {
                method: 'GET',
                url: 'https://portal.internal/api/v1/home',
                headers: [{ name: 'cookie', value: 'sid=abc' }]
              },
              response: {
                status: 200,
                headers: [{ name: 'content-type', value: 'application/json' }],
                content: {
                  mimeType: 'application/json',
                  text: JSON.stringify({ code: 0, data: { user: { userName: 'alice' } } })
                }
              }
            }
          ]
        }
      }),
      'utf8'
    );
    const okRes = await runHarvestWorkflow({
      homeDir,
      mode: 'har',
      harPath: withPrincipalHar,
      name: 'har-with-principal',
      verify: false
    });
    assert.equal(okRes.principalCaptured, true);
    assert.equal(okRes.principalNote, undefined);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
});

test('Live Acceptance P1-3: cold-scan write and read both return NEEDS_AUTH with top-level status and recommendedTool=null', async () => {
  const coldIr = mergeCapabilities(
    [
      { method: 'POST', url: '/api/v1/common/pwd', evidence: ['bundle'] },
      { method: 'GET', url: '/api/v1/items/list', evidence: ['bundle'] }
    ],
    { baseUrl: 'https://portal.internal', elapsedMs: 5 }
  );

  const coldWrite = matchUserIntent(coldIr, '重置用户密码');
  assert.equal(coldWrite.status, 'NEEDS_AUTH');
  assert.equal(coldWrite.feasibility.verdict, 'NEEDS_AUTH');
  assert.equal(coldWrite.feasibility.canComplete, false);
  assert.equal(coldWrite.feasibility.unverifiedColdScan, true);
  assert.equal(coldWrite.recommendedTool, null);
  assert.equal(coldWrite.recommended?.pathTemplate, '/api/v1/common/pwd');
  assert.equal(coldWrite.recommended?.recommendedTool, null);

  const coldRead = matchUserIntent(coldIr, '查询 items 列表');
  assert.equal(coldRead.status, 'NEEDS_AUTH');
  assert.equal(coldRead.feasibility.verdict, 'NEEDS_AUTH');
  assert.equal(coldRead.feasibility.canComplete, false);
  assert.equal(coldRead.recommendedTool, null);

  const authIr = mergeCapabilities(
    [{ method: 'POST', url: '/api/v1/common/pwd', evidence: ['bundle'] }],
    { baseUrl: 'https://portal.internal', session: { cookies: [{ name: 'sid', value: 'ok' }] }, elapsedMs: 5 }
  );
  const authWrite = matchUserIntent(authIr, '重置用户密码');
  assert.equal(authWrite.status, 'NEEDS_CONFIRMATION');
  assert.equal(authWrite.feasibility.verdict, 'NEEDS_CONFIRMATION');
  assert.equal(authWrite.feasibility.canComplete, true);
  assert.equal(authWrite.recommendedTool, 'run_write');
  assert.equal(authWrite.recommended?.recommendedTool, 'run_write');

  const mcpCold = await matchIntentAcrossApps({
    query: '重置用户密码',
    inMemoryApps: [{ meta: { appId: 'p', name: 'portal' }, ir: coldIr, session: null }]
  });
  assert.equal(mcpCold.status, 'NEEDS_AUTH');
  assert.equal(mcpCold.recommendedTool, null);
  assert.equal(mcpCold.feasibility.canComplete, false);
});

test('Live Acceptance P2-1: connect --attach on idle loaded tab emits captureNote when trafficCount is 0', async () => {
  const srv = http.createServer((req, res) => {
    if (req.url === '/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><script src="/app.js"></script></html>');
      return;
    }
    res.writeHead(200, { 'content-type': 'application/javascript' });
    res.end(`fetch('/api/v1/items');`);
  });
  const origin = await new Promise((resolve) =>
    srv.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${srv.address().port}`))
  );
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-attach-note-'));
  try {
    const idleRes = await runConnectWorkflow({
      homeDir: tmpDir,
      target: origin,
      name: 'idle-attach',
      loginMode: 'attach',
      attachPort: 9222,
      verify: false,
      cdpCaptureHook: async () => ({
        attached: true,
        browserLevel: true,
        trafficCount: 0,
        runtimeScriptCount: 0,
        runtimeCandidates: [],
        session: { origin, cookies: [{ name: 'sid', value: 'ok' }] }
      })
    });
    assert.match(idleRes.captureNote || '', /already-loaded|harvest|--navigate/i);

    const activeRes = await runConnectWorkflow({
      homeDir: tmpDir,
      target: origin,
      name: 'active-attach',
      loginMode: 'attach',
      attachPort: 9222,
      verify: false,
      cdpCaptureHook: async () => ({
        attached: true,
        browserLevel: true,
        trafficCount: 2,
        runtimeScriptCount: 0,
        runtimeCandidates: [{ method: 'GET', url: '/api/v1/items', evidence: ['runtime'], readiness: 'VERIFIED_READY' }],
        session: { origin, cookies: [{ name: 'sid', value: 'ok' }] }
      })
    });
    assert.equal(activeRes.captureNote, undefined);
  } finally {
    await new Promise((r) => srv.close(r));
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
});

test('Live Acceptance P2-2: verifyReadCapabilities reports structured probeBreakdown.otherErrorBreakdown', async () => {
  const srv = http.createServer((req, res) => {
    if (req.url === '/api/v1/bad-req') {
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ message: 'missing param' }));
      return;
    }
    if (req.url === '/api/v1/wrong-method') {
      res.writeHead(405, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ message: 'method not allowed' }));
      return;
    }
    if (req.url === '/api/v1/server-err') {
      res.writeHead(502, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ message: 'bad gateway' }));
      return;
    }
    if (req.url === '/api/v1/biz-err') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 50001, message: 'invalid state' }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ code: 0, data: [] }));
  });
  const origin = await new Promise((resolve) =>
    srv.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${srv.address().port}`))
  );
  try {
    const ir = mergeCapabilities(
      [
        { method: 'GET', url: '/api/v1/bad-req', evidence: ['bundle'] },
        { method: 'GET', url: '/api/v1/wrong-method', evidence: ['bundle'] },
        { method: 'GET', url: '/api/v1/server-err', evidence: ['bundle'] },
        { method: 'GET', url: '/api/v1/biz-err', evidence: ['bundle'] },
        { method: 'GET', url: '/api/v1/unreachable', origin: 'http://127.0.0.1:1', evidence: ['bundle'] }
      ],
      { baseUrl: origin, session: { cookies: [{ name: 'sid', value: 'ok' }] }, elapsedMs: 12 }
    );
    const report = await verifyReadCapabilities({
      ir,
      session: { cookies: [{ name: 'sid', value: 'ok' }] }
    });
    assert.equal(report.probeBreakdown.otherError, 5);
    assert.deepEqual(report.probeBreakdown.otherErrorBreakdown, {
      http400: 1,
      http405: 1,
      http5xx: 1,
      networkOrDns: 1,
      envelopeError: 1,
      other: 0
    });
    assertIrContract(ir, 'probeBreakdown-otherErrorBreakdown', { requireElapsedMs: true });
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('Live Acceptance P2-3: identical API paths across distinct hosts keep separate host-scoped canonicalKeys while same-host paths still merge', () => {
  const ir = mergeCapabilities(
    [
      { method: 'POST', url: '/api/v1/health', origin: 'https://portal.internal', evidence: ['bundle'] },
      { method: 'POST', url: '/api/v1/health', evidence: ['runtime'] },
      { method: 'POST', url: '/api/v1/health', origin: 'https://oss-login.internal', evidence: ['bundle'] }
    ],
    { baseUrl: 'https://portal.internal', elapsedMs: 7 }
  );
  assert.equal(ir.capabilities.length, 2, 'Same path on two distinct hosts must remain separate capabilities');
  const portalCap = ir.capabilities.find((c) => c.host === 'portal.internal');
  const loginCap = ir.capabilities.find((c) => c.host === 'oss-login.internal');
  assert.ok(portalCap, 'Primary host capability must exist');
  assert.ok(loginCap, 'Secondary host capability must exist');
  assert.equal(portalCap.canonicalKey, 'POST /api/v1/health');
  assert.equal(loginCap.canonicalKey, 'oss-login.internal|POST /api/v1/health');
  assert.deepEqual(new Set(portalCap.evidence), new Set(['bundle', 'runtime']), 'Same-host candidates must merge');
  assert.notEqual(portalCap.id, loginCap.id);
  assertIrContract(ir, 'multi-host-same-path', { requireElapsedMs: true });
});
