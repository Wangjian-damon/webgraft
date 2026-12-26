import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { assertIrContract } from '../src/ir/schema.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../bin/cli.mjs');

async function runCli(args, { expectFail = false } = {}) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      env: { ...process.env, NO_COLOR: '1' },
      maxBuffer: 10 * 1024 * 1024
    });
    if (expectFail) {
      throw new Error(`Expected CLI to fail for [${args.join(' ')}], but exited 0:\n${stdout}`);
    }
    return { code: 0, stdout, stderr };
  } catch (err) {
    if (!expectFail) {
      throw new Error(`CLI failed (code=${err.code}) for [${args.join(' ')}]:\nstdout: ${err.stdout}\nstderr: ${err.stderr}`);
    }
    return { code: err.code || 1, stdout: err.stdout || '', stderr: err.stderr || '' };
  }
}

test('CLI Black-Box Subprocess E2E: --help, analyze, validate, --site, connect --no-verify, import har, compile --site, diff, apps & cold ask', async () => {
  const listen = (srv) =>
    new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${srv.address().port}`)));

  const makePortalServer = (jsBody, hitCounter) =>
    http.createServer((req, res) => {
      if (hitCounter && req.url.startsWith('/api/')) hitCounter.apiHits += 1;
      if (req.url === '/') {
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end('<!doctype html><html><head><script src="/app.js"></script></head><body>ok</body></html>');
        return;
      }
      if (req.url === '/app.js') {
        res.writeHead(200, { 'content-type': 'application/javascript' });
        res.end(jsBody);
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });

  const portalHits = { apiHits: 0 };
  const s1 = makePortalServer(
    `
    export function listItems(systemKey) {
      if ((0, a.hasPermission)('orgMerchant_add')) {
        fetch('/api/v1/items/list');
      }
      fetch(\`/\${systemKey}-proxy/acf-ql\`, { method: 'POST', body: JSON.stringify({ q: 1 }) });
      fetch('/api/v1/xbot/99', { method: 'DELETE' });
    }
    `,
    portalHits
  );
  const s2 = makePortalServer(
    `
    export function listSubItems() {
      if (hasPermission('SPACE_VIEW')) {
        return fetch('/api/v1/items/list');
      }
    }
    `
  );

  const [origin1, origin2] = await Promise.all([listen(s1), listen(s2)]);
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-cli-e2e-'));
  const homeDir = path.join(tmpDir, 'wg-home');

  try {
    // 1. --help
    const helpRes = await runCli(['--help']);
    assert.match(helpRes.stdout, /webgraft \(v0\.8\.1\)/);
    assert.match(helpRes.stdout, /webgraft demo \[--json\]/);
    assert.match(helpRes.stdout, /import har/);
    assert.match(helpRes.stdout, /--site/);
    assert.match(helpRes.stdout, /validate <capabilities\.json>/);

    // 2. analyze + --check-permissions (exact + normalized + missed) + strict validate
    const permsFile = path.join(tmpDir, 'perms.json');
    await fs.writeFile(permsFile, JSON.stringify(['org_merchant_add', 'SPACE_VIEW', 'NEVER_FOUND']), 'utf8');
    const coldPath = path.join(tmpDir, 'cold.json');
    const coldPlaybookPath = path.join(tmpDir, 'CAPABILITIES-cold.md');

    const analyzeRes = await runCli([
      'analyze',
      origin1,
      '--check-permissions',
      permsFile,
      '--out',
      coldPath,
      '--playbook',
      'CAPABILITIES-cold.md'
    ]);
    const analyzeJson = JSON.parse(analyzeRes.stdout);
    assert.equal(analyzeJson.ok, true);
    assert.equal(analyzeJson.schemaVersion, '0.8.1');
    assert.equal(typeof analyzeJson.runManifest.elapsedMs, 'number');
    assert.equal(analyzeJson.permissionAudit.normalizedMatchedCount, 1);
    assert.ok(analyzeJson.permissionAudit.missed.includes('NEVER_FOUND'));

    const coldIrOnDisk = JSON.parse(await fs.readFile(coldPath, 'utf8'));
    assertIrContract(coldIrOnDisk, 'CLI analyze cold.json', { requireElapsedMs: true });
    const coldMd = await fs.readFile(coldPlaybookPath, 'utf8');
    assert.match(coldMd, /Permission Gate Audit/);
    assert.match(coldMd, /NEVER_FOUND/);
    assert.doesNotMatch(coldMd, /我的个人能力图谱/);

    // 3. webgraft validate --strict (BOTH flag-after AND flag-before positional, plus --flag=value syntax!)
    const valOk = await runCli(['validate', '--strict', coldPath]);
    assert.equal(JSON.parse(valOk.stdout).ok, true, 'Boolean flag --strict before positional must not swallow path');
    const badIrPath = path.join(tmpDir, 'bad-ir.json');
    await fs.writeFile(badIrPath, JSON.stringify({ schemaVersion: '0.1.0', capabilities: [] }), 'utf8');
    const valFail = await runCli(['validate', badIrPath, '--strict'], { expectFail: true });
    assert.equal(valFail.code, 1);
    assert.equal(JSON.parse(valFail.stdout).ok, false);

    // 3b. --prefix systemKey=space-proxy + --out=<path> syntax resolves /:systemKey-proxy/acf-ql!
    const prefixedPath = path.join(tmpDir, 'prefixed.json');
    const prefRes = await runCli([
      'analyze',
      origin1,
      '--prefix=systemKey=space-proxy',
      `--out=${prefixedPath}`
    ]);
    const prefJson = JSON.parse(prefRes.stdout);
    assert.ok(
      prefJson.capabilities.some((c) => c.path === '/space-proxy/acf-ql'),
      'CLI --prefix=systemKey=space-proxy must resolve /:systemKey-proxy/acf-ql -> /space-proxy/acf-ql'
    );
    assertIrContract(JSON.parse(await fs.readFile(prefixedPath, 'utf8')), 'CLI prefixed.json', { requireElapsedMs: true });

    // 4. analyze --site (2 reachable hosts with identical path + 1 unreachable host + relative expectedPermissions)
    const siteProfilePath = path.join(tmpDir, 'site-profile.json');
    await fs.writeFile(
      siteProfilePath,
      JSON.stringify({
        name: 'e2e-suite',
        timeoutMs: 3000,
        retries: 1,
        hosts: [
          { url: origin1, role: 'portal' },
          { url: origin2, role: 'subsystem', systemKey: 'space' },
          { url: 'http://127.0.0.1:1', role: 'subsystem', systemKey: 'offline', timeoutMs: 250, retries: 1 }
        ],
        expectedPermissions: './perms.json'
      }),
      'utf8'
    );
    const siteOutPath = path.join(tmpDir, 'site.json');
    const siteRes = await runCli(['analyze', '--site', siteProfilePath, '--out', siteOutPath]);
    const siteJson = JSON.parse(siteRes.stdout);
    assert.equal(siteJson.ok, true);
    assert.equal(siteJson.runManifest.hosts.length, 3);
    assert.equal(siteJson.permissionAudit.matchedCount, 2, 'Normalized org_merchant_add + exact SPACE_VIEW must both match');
    const siteIrOnDisk = JSON.parse(await fs.readFile(siteOutPath, 'utf8'));
    assertIrContract(siteIrOnDisk, 'CLI analyze --site', { requireElapsedMs: true });
    const listCaps = siteIrOnDisk.capabilities.filter((c) => c.pathTemplate === '/api/v1/items/list');
    assert.equal(listCaps.length, 2, 'Two distinct hosts with /api/v1/items/list must not collide');

    // 5. connect --no-verify must NOT fire live API probes
    portalHits.apiHits = 0;
    const connRes = await runCli([
      'connect',
      origin1,
      '--home',
      homeDir,
      '--name',
      'cli-portal',
      '--no-verify'
    ]);
    const connJson = JSON.parse(connRes.stdout);
    assert.equal(connJson.ok, true);
    assert.equal(connJson.readiness, undefined, '--no-verify must skip live readiness probing');
    assert.equal(portalHits.apiHits, 0, '--no-verify must fire 0 API requests');
    assert.equal(typeof connJson.runManifest.elapsedMs, 'number');

    // 6. import har + --diff against cold.json + strict contract check
    const harPath = path.join(tmpDir, 'session.har');
    const harOutPath = path.join(tmpDir, 'har.json');
    await fs.writeFile(
      harPath,
      JSON.stringify({
        log: {
          version: '1.2',
          entries: [
            {
              request: {
                method: 'GET',
                url: `${origin1}/api/v1/home`,
                headers: [{ name: 'cookie', value: 'sid=cli-test-cookie' }]
              },
              response: {
                status: 200,
                headers: [{ name: 'content-type', value: 'application/json' }],
                content: {
                  mimeType: 'application/json',
                  text: JSON.stringify({
                    code: 0,
                    data: {
                      user: { userName: 'cli_alice', merchantCode: 'M01', permissionLevel: 3 },
                      system: [{ code: 'space', name: '空间服务', entry: '/space' }]
                    }
                  })
                }
              }
            },
            {
              request: { method: 'GET', url: `${origin1}/space-proxy/api/v1/list`, headers: [] },
              response: {
                status: 200,
                headers: [{ name: 'content-type', value: 'application/json' }],
                content: { mimeType: 'application/json', text: '{"code":0,"data":[]}' }
              }
            },
            {
              request: { method: 'DELETE', url: `${origin1}/api/v1/xbot/99`, headers: [] },
              response: {
                status: 403,
                headers: [{ name: 'content-type', value: 'application/json' }],
                content: { mimeType: 'application/json', text: '{"code":403,"message":"Forbidden"}' }
              }
            }
          ]
        }
      }),
      'utf8'
    );

    const harRes = await runCli([
      'import',
      'har',
      harPath,
      '--home',
      homeDir,
      '--app',
      'cli-portal',
      '--diff',
      coldPath,
      '--out',
      harOutPath
    ]);
    const harJson = JSON.parse(harRes.stdout);
    assert.equal(harJson.ok, true);
    assert.equal(harJson.runManifest.mode, 'har-import');
    assert.equal(harJson.verifySkipped, true);
    assert.match(harJson.verifyNote, /Offline HAR import/);
    assert.equal(harJson.session.principal.username, 'cli_alice');
    assert.ok(harJson.diff.evidenceTierChanged.some((e) => e.to === 'pruned_403'));
    const harIrOnDisk = JSON.parse(await fs.readFile(harOutPath, 'utf8'));
    assertIrContract(harIrOnDisk, 'CLI import har', { requireElapsedMs: true });

    // 6b. import har --verify produces authenticated_reachable on uncaptured READ endpoint & passes strict contract!
    const harVerifiedPath = path.join(tmpDir, 'har-verified.json');
    const harVerRes = await runCli([
      'import',
      'har',
      harPath,
      '--home',
      homeDir,
      '--app',
      'cli-portal',
      '--verify',
      '--out',
      harVerifiedPath
    ]);
    const harVerJson = JSON.parse(harVerRes.stdout);
    assert.equal(harVerJson.verifySkipped, undefined);
    assert.ok(harVerJson.stats.evidenceTiers.authenticated_reachable >= 1, 'import har --verify must promote verified READ to authenticated_reachable');
    assertIrContract(JSON.parse(await fs.readFile(harVerifiedPath, 'utf8')), 'CLI import har --verify', { requireElapsedMs: true });

    // 6c. webgraft harvest <existingAppId> must recognize registered appId (NEVER treat appId as direct URL -> APP_NOT_FOUND!)
    const harvCheck = await runCli(
      ['harvest', 'cli-portal', '--home', homeDir, '--attach', '19999', '--wait-ms', '500'],
      { expectFail: true }
    );
    assert.doesNotMatch(harvCheck.stderr, /APP_NOT_FOUND|not found/, 'webgraft harvest <existingAppId> must resolve appId from registry, not fail with APP_NOT_FOUND');

    // 6d. connect --fresh --no-verify deletes stale session.json on disk!
    const sessFile = path.join(homeDir, 'apps', 'cli-portal', 'session.json');
    await fs.access(sessFile); // exists from import har above
    await runCli(['connect', origin1, '--home', homeDir, '--name', 'cli-portal', '--fresh', '--no-verify']);
    await assert.rejects(() => fs.access(sessFile), 'connect --fresh without capture must delete stale session.json');

    // 7. compile --site without positional URL + --diff + --json + CWD session origin isolation!
    const fakeCwd = path.join(tmpDir, 'compile-cwd');
    await fs.mkdir(path.join(fakeCwd, '.webgraft'), { recursive: true });
    await fs.writeFile(
      path.join(fakeCwd, '.webgraft', 'session.json'),
      JSON.stringify({
        origin: 'https://other-portal.example',
        cookies: [{ name: 'sid', value: 'other-secret' }],
        principal: { username: 'other_user' }
      }),
      'utf8'
    );
    const compiledPath = path.join(tmpDir, 'compiled.json');
    const { stdout: compileIsoOut } = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'compile', '--site', siteProfilePath, '--out', compiledPath, '--diff', coldPath, '--json'],
      { cwd: fakeCwd, env: { ...process.env, NO_COLOR: '1' }, maxBuffer: 10 * 1024 * 1024 }
    );
    const compileJson = JSON.parse(compileIsoOut);
    assert.equal(compileJson.ok, true);
    assert.equal(compileJson.schemaVersion, '0.8.1');
    assert.equal(compileJson.authHints.authCaptured, false, 'compile must NOT leak CWD session from a different origin');
    assert.equal(compileJson.runManifest.principalUsername, undefined);
    assert.equal(typeof compileJson.runManifest.elapsedMs, 'number');
    assert.ok(compileJson.diff);
    assertIrContract(JSON.parse(await fs.readFile(compiledPath, 'utf8')), 'CLI compile --site', { requireElapsedMs: true });

    // 8. diff + apps + cold ask (guidance non-overclaiming + --execute blocked on cold scan!)
    const diffRes = await runCli(['diff', coldPath, harOutPath]);
    const diffJson = JSON.parse(diffRes.stdout);
    assert.ok(diffJson.summary.added >= 1);

    const appsRes = await runCli(['apps', '--home', homeDir]);
    const appsJson = JSON.parse(appsRes.stdout);
    assert.equal(appsJson.total, 1);
    assert.equal(appsJson.apps[0].appId, 'cli-portal');

    const askCold = await runCli(['ask', '查询 items 列表', '--ir', coldPath]);
    const askJson = JSON.parse(askCold.stdout);
    assert.equal(askJson.status, 'NEEDS_AUTH');
    assert.equal(askJson.recommendedTool, null);
    assert.equal(askJson.feasibility.verdict, 'NEEDS_AUTH');
    assert.equal(askJson.feasibility.canComplete, false);
    assert.match(askJson.guidance, /未验证，不可直接执行/);
    assert.doesNotMatch(askJson.guidance, /可直接完成/);

    const askColdWrite = await runCli(['ask', '删除 xbot 记录', '--ir', coldPath, '--json']);
    const askColdWriteJson = JSON.parse(askColdWrite.stdout);
    assert.equal(askColdWriteJson.status, 'NEEDS_AUTH');
    assert.equal(askColdWriteJson.recommendedTool, null);
    assert.equal(askColdWriteJson.feasibility.verdict, 'NEEDS_AUTH');
    assert.equal(askColdWriteJson.feasibility.canComplete, false);

    const askColdExec = await runCli(['ask', '查询 items 列表', '--ir', coldPath, '--execute'], { expectFail: true });
    assert.equal(askColdExec.code, 1, 'ask --execute must refuse executing on unverified cold-scan IR');
  } finally {
    await Promise.all([
      new Promise((r) => s1.close(r)),
      new Promise((r) => s2.close(r)),
      fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {})
    ]);
  }
});

test('CLI Black-Box Subprocess E2E: standalone zero-Chrome `webgraft demo` (human + --json)', async () => {
  const jsonRes = await runCli(['demo', '--json']);
  const payload = JSON.parse(jsonRes.stdout);
  assert.equal(payload.ok, true);
  assert.equal(payload.mode, 'standalone-zero-chrome-sandbox');
  assert.ok(payload.compile.chunksScanned >= 3);
  assert.ok(payload.compile.capabilitiesDiscovered >= 6);
  assert.equal(payload.pureHttpRead.chromeRamMb, 0);
  assert.equal(payload.pureHttpRead.pendingOrdersCount, 2);
  assert.equal(payload.pureHttpRead.enterpriseCustomersCount, 2);
  assert.equal(payload.rbacBoundary.verdict, 'BLOCKED_PERMISSION');
  assert.equal(payload.safetyGates.readToolBlockedWrite, true);
  assert.equal(payload.safetyGates.failClosedTicketIssued, true);
  assert.equal(payload.safetyGates.writeOk, true);
  assert.equal(payload.safetyGates.postWriteVerified, true);
  assert.ok(
    Array.isArray(payload.safetyGates.beforeAfterChanges) &&
      payload.safetyGates.beforeAfterChanges.some((c) => c.field === 'status' && c.before === 'pending' && c.after === 'approved'),
    'Post-Write Read-Back must record status pending -> approved'
  );
  assert.equal(payload.selfHeal.ok, true);
  assert.equal(payload.selfHeal.oldPath, '/api/v1/orders');
  assert.equal(payload.selfHeal.newPath, '/api/v2/orders');
  assert.equal(payload.selfHeal.paramRenames.keyword, 'searchTerm');
  assert.equal(payload.selfHeal.recoveredOrderId, 'ORD-1003');

  const humanRes = await runCli(['demo']);
  assert.match(humanRes.stdout, /WebGraft Live Sandbox Demo/);
  assert.match(humanRes.stdout, /ORD-1001 status pending -> approved/);
  assert.match(humanRes.stdout, /\/api\/v1\/orders -> \/api\/v2\/orders/);
});
