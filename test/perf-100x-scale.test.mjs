import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { mergeCapabilities } from '../src/ir/schema.mjs';
import { matchUserIntent } from '../src/runtime/intent-router.mjs';
import { listRegisteredApps, matchIntentAcrossApps, saveRegisteredApp } from '../src/runtime/registry.mjs';
import { compileWorkflowFromHar } from '../src/extract/workflow-compiler.mjs';
import { analyzeLiveUrl, analyzeLocalDirectory, extractChunksParallel } from '../src/extract/bundle-loader.mjs';
import { extractFromCode } from '../src/extract/ast-extractor.mjs';
import { verifyReadCapabilities } from '../src/runtime/executor.mjs';
import { executeWorkflow } from '../src/runtime/workflow-runner.mjs';
import { createMcpHandler } from '../src/mcp/server.mjs';
import { buildRealisticMinifiedStressBundle } from '../bench/l4-scale-stress.mjs';

function makeIr(baseUrl, capabilities) {
  return {
    schemaVersion: '1.0',
    target: { baseUrl, apiBaseUrls: [baseUrl], authHints: {} },
    capabilities,
    unresolved: [],
    workflows: [],
    stats: { totalCapabilities: capabilities.length }
  };
}

function startMockServer(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({ server: srv, baseUrl: `http://127.0.0.1:${port}`, port });
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve(undefined)));
}

test('L7-01 (PERF-01): 5,000-cap inverted-index bitmap router + 25-app mtime cache & invalidation', async () => {
  const tmpHome = await fs.mkdtemp(path.join(os.tmpdir(), 'wg-l7-router-'));
  try {
    const domains = ['orders', 'invoices', 'merchants', 'tickets', 'inventory', 'shipments', 'approvals', 'employees', 'contracts', 'assets'];
    const actions = [
      { verb: 'GET', suffix: 'list', safety: 'READ', desc: 'List items' },
      { verb: 'GET', suffix: ':id', safety: 'READ', desc: 'Get item detail' },
      { verb: 'POST', suffix: 'search', safety: 'READ_POST', desc: 'Search items' },
      { verb: 'POST', suffix: 'create', safety: 'WRITE', desc: 'Create item' },
      { verb: 'POST', suffix: ':id/approve', safety: 'WRITE', desc: 'Approve item' },
      { verb: 'DELETE', suffix: ':id', safety: 'DANGEROUS_WRITE', desc: 'Delete item permanently' },
      { verb: 'POST', suffix: ':id/refund', safety: 'DANGEROUS_WRITE', desc: 'Refund item' },
      { verb: 'GET', suffix: 'export', safety: 'READ', desc: 'Export items report' }
    ];

    const allCaps = [];
    for (let appIdx = 0; appIdx < 25; appIdx++) {
      const appCaps = [];
      for (let i = 0; i < 200; i++) {
        const d = domains[(appIdx * 3 + i) % domains.length];
        const a = actions[i % actions.length];
        const mod = `m${appIdx}_${Math.floor(i / actions.length)}`;
        const cap = {
          id: `app${appIdx}_${d}_${mod}_${a.suffix.replace(/[^a-z0-9]/gi, '_')}`,
          method: a.verb,
          pathTemplate: `/api/v1/app${appIdx}/${d}/${mod}/${a.suffix}`,
          resolvedPathTemplate: `/api/v1/app${appIdx}/${d}/${mod}/${a.suffix}`,
          safety: a.safety,
          description: `${a.desc} for app${appIdx} ${d} ${mod}`,
          queryParams: a.verb === 'GET' ? { status: { type: 'string', enum: ['open', 'closed'] }, page: { type: 'number' } } : {},
          bodyParams: a.verb === 'POST' ? { reason: { type: 'string' }, amount: { type: 'number' } } : {},
          pathParams: a.suffix.includes(':id') ? { id: { type: 'string', required: true } } : {},
          evidence: ['bundle'],
          confidence: 0.9
        };
        appCaps.push(cap);
        allCaps.push(cap);
      }
      // Inject one distinctive target capability in app 17
      if (appIdx === 17) {
        appCaps[0] = {
          id: 'erp17_refund_order_action',
          method: 'POST',
          pathTemplate: '/api/v1/orders/:orderId/refund',
          resolvedPathTemplate: '/api/v1/orders/:orderId/refund',
          safety: 'DANGEROUS_WRITE',
          description: '退款订单 Refund customer order',
          pathParams: { orderId: { type: 'string', required: true } },
          bodyParams: { reason: { type: 'string' } },
          queryParams: {},
          evidence: ['bundle', 'runtime'],
          evidenceTier: 'verified',
          readiness: 'APPROVAL_REQUIRED',
          confidence: 0.95
        };
        allCaps[allCaps.length - 200] = appCaps[0];
      }

      const ir = makeIr(`https://app${appIdx}.corp.test`, appCaps);
      await saveRegisteredApp({
        homeDir: tmpHome,
        appId: `app-${appIdx}`,
        name: `Enterprise App ${appIdx}`,
        baseUrl: `https://app${appIdx}.corp.test`,
        ir
      });
    }

    // 1. Single-IR 5,000-cap routing speed (< 5ms avg; typically ~0.2ms)
    const bigIr = makeIr('https://mega.corp.test', allCaps);
    matchUserIntent(bigIr, '给订单 ORD-9988 退款'); // warmup
    const queries = [
      '给订单 ORD-9988 退款',
      'list open orders for app12',
      'export invoices report',
      'approve pending contract',
      '今天北京天气怎么样'
    ];
    const t0 = performance.now();
    for (let r = 0; r < 10; r++) {
      for (const q of queries) matchUserIntent(bigIr, q);
    }
    const avgSingleMs = (performance.now() - t0) / (10 * queries.length);
    assert.ok(avgSingleMs < 5, `5,000-cap single-IR avg routing must be < 5ms, got ${avgSingleMs.toFixed(3)}ms`);

    // Write-isolation & OOD checks at 5,000-cap scale
    const refundRes = matchUserIntent(bigIr, '给订单 ORD-9988 退款');
    assert.equal(refundRes.candidates[0]?.capabilityId, 'erp17_refund_order_action');
    assert.equal(refundRes.candidates[0]?.recommendedTool, 'run_write', 'WRITE/DANGEROUS_WRITE must NEVER downgrade to run_read');
    const oodRes = matchUserIntent(bigIr, '今天北京天气怎么样帮我写一首诗');
    assert.equal(oodRes.recommended, null, 'OOD query must reject cleanly with no recommended capability at 5,000-cap scale');

    // 2. Warm disk-backed 25-app (5,000 caps) cross-app routing (< 30ms avg; typically ~2.6ms)
    await matchIntentAcrossApps({ homeDir: tmpHome, query: '给订单 ORD-9988 退款' }); // warm disk cache
    const t1 = performance.now();
    for (let i = 0; i < 5; i++) {
      const cross = await matchIntentAcrossApps({ homeDir: tmpHome, query: '给订单 ORD-9988 退款' });
      assert.equal(cross.candidates[0]?.capabilityId, 'erp17_refund_order_action');
    }
    const avgCrossMs = (performance.now() - t1) / 5;
    const crossBudgetMs = process.env.CI === 'true' ? 150 : 30;
    assert.ok(avgCrossMs < crossBudgetMs, `25-app (5,000-cap) warm cross-app routing must be < ${crossBudgetMs}ms, got ${avgCrossMs.toFixed(2)}ms`);

    // 3. Cache invalidation correctness when an app is updated on disk
    const updatedIr = makeIr('https://app0.corp.test', [
      {
        id: 'brand_new_quantum_ledger_query',
        method: 'GET',
        pathTemplate: '/api/v1/quantum/ledger',
        resolvedPathTemplate: '/api/v1/quantum/ledger',
        safety: 'READ',
        description: 'Query quantum ledger balance',
        queryParams: {},
        bodyParams: {},
        pathParams: {},
        evidence: ['bundle'],
        confidence: 0.95
      }
    ]);
    await saveRegisteredApp({
      homeDir: tmpHome,
      appId: 'app-0',
      name: 'Enterprise App 0 Updated',
      baseUrl: 'https://app0.corp.test',
      ir: updatedIr
    });
    const appsAfter = await listRegisteredApps({ homeDir: tmpHome });
    const app0 = appsAfter.find((a) => a.meta.appId === 'app-0');
    assert.equal(app0?.ir?.capabilities?.[0]?.id, 'brand_new_quantum_ledger_query', 'mtime cache must invalidate immediately on save');
  } finally {
    await fs.rm(tmpHome, { recursive: true, force: true });
  }
});

test('L7-02 (PERF-02 & PERF-03): O(N) mergeCapabilities (5,000 caps + 500 unresolved) & compileWorkflowFromHar (3,000 entries)', () => {
  const existing = [];
  for (let i = 0; i < 5000; i++) {
    const mod = `mod${i % 50}`;
    existing.push({
      id: `cap_${i}`,
      method: i % 2 === 0 ? 'GET' : 'POST',
      pathTemplate: `/gw/v1/${mod}/item_${i}`,
      resolvedPathTemplate: `/gw/v1/${mod}/item_${i}`,
      safety: i % 2 === 0 ? 'READ' : 'WRITE',
      evidence: ['runtime'],
      confidence: 0.95
    });
  }
  const unresolved = [];
  for (let i = 0; i < 500; i++) {
    const suffixPath = `/mod${(i * 2) % 50}/item_${i * 2}`;
    unresolved.push({
      method: 'GET',
      rawPath: suffixPath,
      pathTemplate: suffixPath,
      prefixTemplate: '/:env/v1',
      reason: 'dynamic-prefix',
      sourceFile: `chunk-${i % 10}.js`
    });
  }

  const t0 = performance.now();
  const merged = mergeCapabilities(existing, { baseUrl: 'https://gw.corp.test', unresolved });
  const mergeMs = performance.now() - t0;
  const mergeBudgetMs = process.env.CI === 'true' ? 1500 : 400;
  assert.ok(mergeMs < mergeBudgetMs, `mergeCapabilities(5000 caps + 500 unresolved) must finish in < ${mergeBudgetMs}ms, got ${mergeMs.toFixed(1)}ms`);
  assert.equal(merged.capabilities.length, 5000);
  assert.equal(merged.unresolved.length, 0, 'All 500 unresolved templates matching runtime /gw/v1/... should resolve cleanly');

  // PERF-03: compileWorkflowFromHar on 3,000 entries
  const harEntries = [];
  for (let i = 0; i < 2998; i++) {
    harEntries.push({
      startedDateTime: new Date(1700000000000 + i * 100).toISOString(),
      request: {
        method: 'GET',
        url: `https://oa.corp.test/api/v1/dict/items?page=${i % 20}`,
        headers: []
      },
      response: {
        status: 200,
        content: {
          mimeType: 'application/json',
          text: JSON.stringify({ code: 0, data: { items: [{ id: `D-${i % 30}`, name: `Dept ${i % 30}` }] } })
        }
      }
    });
  }
  // Real 2-step formToken -> submit chain at the end
  harEntries.push({
    startedDateTime: new Date(1700300000000).toISOString(),
    request: { method: 'GET', url: 'https://oa.corp.test/api/v1/leave/init?empNo=E8801', headers: [] },
    response: {
      status: 200,
      content: {
        mimeType: 'application/json',
        text: JSON.stringify({ code: 0, data: { formToken: 'TOK_XYZ_99887766', quotaDays: 5 } })
      }
    }
  });
  harEntries.push({
    startedDateTime: new Date(1700300001000).toISOString(),
    request: {
      method: 'POST',
      url: 'https://oa.corp.test/api/v1/leave/submit',
      headers: [{ name: 'content-type', value: 'application/json' }],
      postData: {
        mimeType: 'application/json',
        text: JSON.stringify({ empNo: 'E8801', formToken: 'TOK_XYZ_99887766', days: 2 })
      }
    },
    response: {
      status: 200,
      content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { leaveId: 'LV-2026-01' } }) }
    }
  });

  const t1 = performance.now();
  const wfRes = compileWorkflowFromHar({ log: { entries: harEntries } }, { baseUrl: 'https://oa.corp.test' });
  const wfMs = performance.now() - t1;
  assert.ok(wfMs < 400, `compileWorkflowFromHar(3,000 entries) must finish in < 400ms, got ${wfMs.toFixed(1)}ms`);
  assert.ok(wfRes && Array.isArray(wfRes.steps) && wfRes.steps.length >= 2, 'Must compile multi-step workflow from trace');
});

test('L7-03 (PERF-04 & PERF-05): Multi-core extractChunksParallel parity + incremental chunk cache skips unchanged HTTP & stores zero secrets', async () => {
  // 1. Multi-core AST worker pool parity against serial extractFromCode
  const { code: stressCode } = buildRealisticMinifiedStressBundle();
  const items = Array.from({ length: 8 }, (_, i) => ({ filename: `stress-${i}.min.js`, code: stressCode }));
  const serial = items.map((it) => extractFromCode(it.code, it.filename));
  const parallel = await extractChunksParallel(items, { defaultEvidenceTag: 'bundle', maxWorkers: 4 });
  assert.equal(parallel.length, serial.length);
  for (let i = 0; i < serial.length; i++) {
    assert.equal(parallel[i].extracted.capabilities.length, serial[i].capabilities.length);
    assert.equal(parallel[i].extracted.permissionGates.length, serial[i].permissionGates.length);
  }

  // 2. Content-addressed incremental chunk cache on a 40-chunk live HTTP portal
  const cacheDir = await fs.mkdtemp(path.join(os.tmpdir(), 'wg-l7-cache-'));
  let activeMod0Hash = 'a1b2c3d4';
  const fetchCounts = new Map();

  const { server, baseUrl } = await startMockServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    fetchCounts.set(u.pathname, (fetchCounts.get(u.pathname) || 0) + 1);

    if (u.pathname === '/') {
      const scripts = [
        '<script src="/app.js"></script>',
        ...Array.from({ length: 40 }, (_, i) => {
          const h = i === 0 ? activeMod0Hash : `${(0x10000000 + i).toString(16)}`;
          return `<script src="/assets/mod-${i}.${h}.js"></script>`;
        })
      ].join('\n');
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<!doctype html><html><body>${scripts}</body></html>`);
      return;
    }
    if (u.pathname === '/app.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`window.__init = () => fetch("/api/v1/bootstrap");`);
      return;
    }
    const m = u.pathname.match(/^\/assets\/mod-(\d+)\.([0-9a-f]+)\.js$/);
    if (m) {
      const idx = Number(m[1]);
      const h = m[2];
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`function loadMod${idx}_${h}() { return fetch("/api/v1/modules/m${idx}/list?ver=${h}"); }`);
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });

  try {
    // Cold pass: all 41 JS chunks fetched & extracted
    const cold = await analyzeLiveUrl(baseUrl, {
      cacheDir,
      useChunkCache: true,
      headers: { Authorization: 'Bearer SECRET_TOKEN_SHOULD_NEVER_BE_CACHED', Cookie: 'sid=TOP_SECRET_COOKIE' }
    });
    assert.equal(cold.httpSkippedCacheHits, 0);
    assert.equal(cold.capabilities.length, 41);

    // Mutate only chunk 0 hash; keep chunks 1..39 identical; re-scan with knownChunkHashes
    activeMod0Hash = 'deadbeef';
    fetchCounts.clear();

    const warm = await analyzeLiveUrl(baseUrl, {
      cacheDir,
      useChunkCache: true,
      knownChunkHashes: cold.chunkHashes,
      headers: { Authorization: 'Bearer SECRET_TOKEN_SHOULD_NEVER_BE_CACHED', Cookie: 'sid=TOP_SECRET_COOKIE' }
    });

    assert.ok(warm.httpSkippedCacheHits >= 39, `Expected >= 39 unchanged hashed chunks to skip HTTP + AST, got ${warm.httpSkippedCacheHits}`);
    assert.equal(fetchCounts.get('/app.js'), 1, 'Non-hashed /app.js MUST always be refetched fresh');
    assert.equal(fetchCounts.get('/assets/mod-0.deadbeef.js'), 1, 'Changed hashed chunk MUST be fetched fresh');
    assert.equal(fetchCounts.get('/assets/mod-1.10000001.js') || 0, 0, 'Unchanged hashed chunk MUST NOT hit HTTP server');
    assert.equal(warm.capabilities.length, 41);

    // Security check: inspect every cache file on disk to ensure ZERO credentials persisted
    const walkFiles = async (dir) => {
      const out = [];
      for (const e of await fs.readdir(dir, { withFileTypes: true })) {
        const p = path.join(dir, e.name);
        if (e.isDirectory()) out.push(...(await walkFiles(p)));
        else out.push(p);
      }
      return out;
    };
    const cacheFiles = await walkFiles(cacheDir);
    assert.ok(cacheFiles.length >= 39, 'Expected chunk cache files on disk');
    for (const f of cacheFiles) {
      const content = await fs.readFile(f, 'utf8');
      assert.ok(!content.includes('SECRET_TOKEN_SHOULD_NEVER_BE_CACHED'), 'Chunk cache must NEVER persist bearer tokens');
      assert.ok(!content.includes('TOP_SECRET_COOKIE'), 'Chunk cache must NEVER persist cookies');
    }
  } finally {
    await closeServer(server);
    await fs.rm(cacheDir, { recursive: true, force: true });
  }
});

test('L7-04 (PERF-06): Concurrent verifyReadCapabilities (8x pool + 429 throttle) & Workflow Phase-A DAG parallelism', async () => {
  const { server, baseUrl } = await startMockServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    if (u.pathname.startsWith('/api/read/')) {
      setTimeout(() => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ code: 0, data: { ok: true, path: u.pathname } }));
      }, 25);
      return;
    }
    if (u.pathname === '/api/rate-limited') {
      res.writeHead(429, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 429, message: 'Too many requests' }));
      return;
    }
    if (u.pathname === '/api/wf/stepA') {
      setTimeout(() => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ code: 0, data: { tokenA: 'TA_111' } }));
      }, 45);
      return;
    }
    if (u.pathname === '/api/wf/stepB') {
      setTimeout(() => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ code: 0, data: { tokenB: 'TB_222' } }));
      }, 45);
      return;
    }
    if (u.pathname === '/api/wf/stepC') {
      const ta = u.searchParams.get('ta');
      const tb = u.searchParams.get('tb');
      setTimeout(() => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ code: 0, data: { combined: `${ta}+${tb}` } }));
      }, 20);
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });

  try {
    // 1. Concurrent read probing: 16 endpoints x 25ms RTT -> serial >= 400ms, concurrent(8) ~65ms
    const probeCaps = Array.from({ length: 16 }, (_, i) => ({
      id: `read_ep_${i}`,
      method: 'GET',
      pathTemplate: `/api/read/ep_${i}`,
      resolvedPathTemplate: `/api/read/ep_${i}`,
      safety: 'READ',
      queryParams: {},
      bodyParams: {},
      pathParams: {},
      evidence: ['bundle'],
      confidence: 0.9
    }));
    const probeIr = makeIr(baseUrl, probeCaps);
    const t0 = performance.now();
    const report = await verifyReadCapabilities({ ir: probeIr, session: null, limit: 16, concurrency: 8 });
    const probeMs = performance.now() - t0;
    assert.equal(report.readinessSummary.VERIFIED_READY, 16);
    assert.equal(report.passed, 16);
    assert.ok(probeMs < 250, `Concurrent read probing (16x25ms @ c=8) must complete in < 250ms, got ${probeMs.toFixed(1)}ms`);

    // 2. Adaptive 429 handling doesn't throw and records HTTP 429 cleanly
    const rlIr = makeIr(baseUrl, [
      {
        id: 'rl_ep',
        method: 'GET',
        pathTemplate: '/api/rate-limited',
        resolvedPathTemplate: '/api/rate-limited',
        safety: 'READ',
        queryParams: {},
        bodyParams: {},
        pathParams: {},
        evidence: ['bundle'],
        confidence: 0.9
      }
    ]);
    const rlReport = await verifyReadCapabilities({ ir: rlIr, session: null, limit: 1 });
    assert.equal(rlReport.checks[0].httpStatus, 429);
    assert.equal(rlReport.checks[0].anomaly, 'ANTI_BOT_OR_RATE_LIMIT');

    // 3. Workflow Phase-A DAG parallel wave: stepA(45ms) || stepB(45ms) -> stepC(20ms)
    const wfIr = makeIr(baseUrl, [
      { id: 'cap_a', method: 'GET', pathTemplate: '/api/wf/stepA', resolvedPathTemplate: '/api/wf/stepA', safety: 'READ', queryParams: {}, bodyParams: {}, pathParams: {}, evidence: ['runtime'], confidence: 0.95 },
      { id: 'cap_b', method: 'GET', pathTemplate: '/api/wf/stepB', resolvedPathTemplate: '/api/wf/stepB', safety: 'READ', queryParams: {}, bodyParams: {}, pathParams: {}, evidence: ['runtime'], confidence: 0.95 },
      { id: 'cap_c', method: 'GET', pathTemplate: '/api/wf/stepC', resolvedPathTemplate: '/api/wf/stepC', safety: 'READ', queryParams: { ta: { type: 'string' }, tb: { type: 'string' } }, bodyParams: {}, pathParams: {}, evidence: ['runtime'], confidence: 0.95 }
    ]);
    wfIr.workflows = [
      {
        id: 'wf_dag_test',
        goal: 'Parallel pre-flight reads feeding step C',
        inputs: [],
        steps: [
          { stepId: 'sA', capabilityId: 'cap_a', role: 'preflight', method: 'GET', path: '/api/wf/stepA', safety: 'READ', bindings: [] },
          { stepId: 'sB', capabilityId: 'cap_b', role: 'preflight', method: 'GET', path: '/api/wf/stepB', safety: 'READ', bindings: [] },
          {
            stepId: 'sC',
            capabilityId: 'cap_c',
            role: 'preflight',
            method: 'GET',
            path: '/api/wf/stepC',
            safety: 'READ',
            bindings: [
              { fromStep: 'sA', fromPath: 'data.tokenA', target: 'query.ta' },
              { fromStep: 'sB', fromPath: 'data.tokenB', target: 'query.tb' }
            ]
          }
        ],
        approvalCollapse: { requiresApproval: false }
      }
    ];
    const wfSession = {
      origin: baseUrl,
      cookies: [{ name: 'wf_sid', value: 'VALID_SESSION', domain: '127.0.0.1', path: '/', origin: baseUrl }]
    };
    const t1 = performance.now();
    const wfRun = await executeWorkflow({ ir: wfIr, workflowId: 'wf_dag_test', args: {}, session: wfSession });
    const wfMs = performance.now() - t1;
    assert.equal(wfRun.ok, true);
    const stepCOut = wfRun.stepResults?.find((s) => s.stepId === 'sC')?.data || wfRun.data;
    assert.equal(stepCOut?.data?.combined || stepCOut?.combined, 'TA_111+TB_222', 'Dependent step C must receive bound outputs from BOTH parallel steps');
    assert.ok(wfMs < 115, `DAG parallel wave (45||45 + 20 = ~65ms) must beat serial (110ms+), got ${wfMs.toFixed(1)}ms`);
  } finally {
    await closeServer(server);
  }
});

test('L7-05 & L7-06 (PERF-07 + Security Red-Team): run_read declarative pipeline (fanOut + cross-app join + aggregate + red-team blocks)', async () => {
  const tmpHome = await fs.mkdtemp(path.join(os.tmpdir(), 'wg-l7-pipe-'));
  const auditLogPath = path.join(tmpHome, 'audit.jsonl');
  const erpCookiesSeen = [];
  const oaCookiesSeen = [];
  let erpWriteHits = 0;

  // Mock ERP server (orders list + order detail + mutating cancel endpoint)
  const erp = await startMockServer((req, res) => {
    erpCookiesSeen.push(req.headers.cookie || '');
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    if (u.pathname === '/api/orders') {
      const items = Array.from({ length: 40 }, (_, i) => ({
        orderId: `ORD-${1000 + i}`,
        empNo: `E${100 + (i % 5)}`,
        status: i < 24 ? 'pending' : 'closed',
        amount: (i + 1) * 100
      }));
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, data: { items } }));
      return;
    }
    const detailM = u.pathname.match(/^\/api\/orders\/(ORD-\d+)$/);
    if (detailM) {
      const oid = detailM[1];
      const num = Number(oid.split('-')[1]) - 1000;
      setTimeout(() => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ code: 0, data: { orderId: oid, riskScore: num % 3 === 0 ? 90 : 20, warehouse: num % 2 === 0 ? 'SH' : 'BJ' } }));
      }, 15);
      return;
    }
    if (u.pathname === '/api/orders/cancel' && req.method === 'POST') {
      erpWriteHits += 1;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, cancelled: true }));
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });

  // Mock OA server on a SEPARATE port/origin with a SEPARATE session cookie
  const oa = await startMockServer((req, res) => {
    oaCookiesSeen.push(req.headers.cookie || '');
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    if (u.pathname === '/oa/employees') {
      const rows = [
        { empNo: 'E100', name: 'Alice', dept: 'FIN' },
        { empNo: 'E101', name: 'Bob', dept: 'ENG' },
        { empNo: 'E102', name: 'Carol', dept: 'OPS' },
        { empNo: 'E103', name: 'Dave', dept: 'FIN' },
        { empNo: 'E104', name: 'Eve', dept: 'ENG' }
      ];
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, data: { rows } }));
      return;
    }
    if (u.pathname === '/oa/delete-emp' && req.method === 'DELETE') {
      erpWriteHits += 1;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0 }));
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });

  try {
    const erpIr = makeIr(erp.baseUrl, [
      { id: 'erp_list_orders', method: 'GET', pathTemplate: '/api/orders', resolvedPathTemplate: '/api/orders', safety: 'READ', queryParams: {}, bodyParams: {}, pathParams: {}, evidence: ['runtime'], confidence: 0.95 },
      { id: 'erp_order_detail', method: 'GET', pathTemplate: '/api/orders/:orderId', resolvedPathTemplate: '/api/orders/:orderId', safety: 'READ', pathParams: { orderId: { type: 'string', required: true } }, queryParams: {}, bodyParams: {}, evidence: ['runtime'], confidence: 0.95 },
      { id: 'erp_cancel_order', method: 'POST', pathTemplate: '/api/orders/cancel', resolvedPathTemplate: '/api/orders/cancel', safety: 'DANGEROUS_WRITE', queryParams: {}, bodyParams: { orderId: { type: 'string' } }, pathParams: {}, evidence: ['runtime'], confidence: 0.95 }
    ]);
    const oaIr = makeIr(oa.baseUrl, [
      { id: 'oa_list_employees', method: 'GET', pathTemplate: '/oa/employees', resolvedPathTemplate: '/oa/employees', safety: 'READ', queryParams: {}, bodyParams: {}, pathParams: {}, evidence: ['runtime'], confidence: 0.95 },
      { id: 'oa_delete_employee', method: 'DELETE', pathTemplate: '/oa/delete-emp', resolvedPathTemplate: '/oa/delete-emp', safety: 'DANGEROUS_WRITE', queryParams: {}, bodyParams: {}, pathParams: {}, evidence: ['runtime'], confidence: 0.95 }
    ]);

    await saveRegisteredApp({
      homeDir: tmpHome,
      appId: 'erp',
      name: 'ERP',
      baseUrl: erp.baseUrl,
      ir: erpIr,
      session: {
        origin: erp.baseUrl,
        cookies: [{ name: 'erp_sid', value: 'ERP_SECRET_111', domain: '127.0.0.1', path: '/', origin: erp.baseUrl }]
      }
    });
    await saveRegisteredApp({
      homeDir: tmpHome,
      appId: 'oa',
      name: 'OA',
      baseUrl: oa.baseUrl,
      ir: oaIr,
      session: {
        origin: oa.baseUrl,
        cookies: [{ name: 'oa_sid', value: 'OA_SECRET_222', domain: '127.0.0.1', path: '/', origin: oa.baseUrl }]
      }
    });

    const mcp = createMcpHandler({ homeDir: tmpHome, auditLogPath });
    const callRead = async (args) => {
      const reply = await mcp.handleRequest({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'run_read', arguments: args }
      });
      return JSON.parse(reply.result.content[0].text);
    };

    // 1. Happy-path PERF-07: 1 list + 24 concurrent fanOut details + 1 cross-app OA hash join + filter + project + aggregate
    const t0 = performance.now();
    const res = await callRead({
      appId: 'erp',
      capabilityId: 'erp_list_orders',
      pipeline: {
        itemsPath: 'data.items',
        filter: { field: 'status', op: 'eq', value: 'pending' },
        fanOut: {
          capabilityId: 'erp_order_detail',
          argMap: { orderId: '$item.orderId' },
          as: 'detail',
          concurrency: 8
        },
        join: {
          appId: 'oa',
          capabilityId: 'oa_list_employees',
          itemsPath: 'data.rows',
          leftKey: 'empNo',
          rightKey: 'empNo',
          as: 'owner'
        },
        postFilter: { field: 'detail.data.riskScore', op: 'gte', value: 90 },
        sort: { field: 'amount', order: 'desc' },
        project: {
          orderId: 'orderId',
          amount: 'amount',
          dept: 'owner.dept',
          warehouse: 'detail.data.warehouse'
        },
        aggregate: {
          count: true,
          sum: ['amount'],
          avg: ['amount'],
          groupBy: 'owner.dept'
        }
      }
    });
    const elapsedMs = performance.now() - t0;

    assert.equal(res.ok, true);
    assert.equal(res.pipelineExecuted, true);
    assert.equal(res.pipelineStats.initialItemCount, 40);
    assert.equal(res.pipelineStats.afterFilterCount, 24);
    assert.equal(res.pipelineStats.totalHttpCalls, 26); // 1 list + 24 fanOut + 1 OA join
    assert.equal(res.pipelineStats.fanOutSucceeded, 24);
    assert.equal(res.pipelineStats.joinMatches, 24);
    // Out of indices 0..23, i % 3 === 0 => 8 high-risk orders (0,3,6,9,12,15,18,21)
    assert.equal(res.data.items.length, 8);
    assert.equal(res.data.aggregate.count, 8);
    // Amounts: (1+4+7+10+13+16+19+22)*100 = 92*100 = 9200, avg = 1150
    assert.equal(res.data.aggregate.sum.amount, 9200);
    assert.equal(res.data.aggregate.avg.amount, 1150);
    assert.ok(res.data.aggregate.groups.FIN && res.data.aggregate.groups.ENG, 'groupBy must populate department groups');
    // Whitelist projection check
    assert.deepEqual(Object.keys(res.data.items[0]).sort(), ['amount', 'dept', 'orderId', 'warehouse']);
    // Speed check: 24 x 15ms serial = 360ms+; concurrent(8) finishes well under 250ms
    assert.ok(elapsedMs < 300, `26-call pipeline should finish in < 300ms via bounded concurrency, got ${elapsedMs.toFixed(1)}ms`);

    // Cross-origin cookie isolation check!
    assert.ok(erpCookiesSeen.every((c) => !c.includes('OA_SECRET_222')), 'OA cookie MUST NEVER leak to ERP server');
    assert.ok(oaCookiesSeen.every((c) => !c.includes('ERP_SECRET_111')), 'ERP cookie MUST NEVER leak to OA server');

    // Audit log check
    const auditLines = (await fs.readFile(auditLogPath, 'utf8')).trim().split('\n').filter(Boolean);
    assert.ok(auditLines.length >= 26, `Expected >= 26 audited HTTP calls, got ${auditLines.length}`);

    // 2. PIPE-SEC-01: fanOut to WRITE/DANGEROUS_WRITE blocked upfront (0 HTTP calls)
    const beforeHits = erpCookiesSeen.length;
    const sec1 = await callRead({
      appId: 'erp',
      capabilityId: 'erp_list_orders',
      pipeline: {
        fanOut: { capabilityId: 'erp_cancel_order', argMap: { orderId: '$item.orderId' } }
      }
    });
    assert.equal(sec1.ok, false);
    assert.equal(sec1.error, 'READ_ONLY_TOOL_VIOLATION');
    assert.equal(erpWriteHits, 0);
    assert.equal(erpCookiesSeen.length, beforeHits, 'Must fail closed BEFORE making even the primary read call');

    // 3. PIPE-SEC-02: join to WRITE/DANGEROUS_WRITE blocked upfront
    const sec2 = await callRead({
      appId: 'erp',
      capabilityId: 'erp_list_orders',
      pipeline: {
        join: { appId: 'oa', capabilityId: 'oa_delete_employee', leftKey: 'empNo', rightKey: 'empNo', as: 'x' }
      }
    });
    assert.equal(sec2.ok, false);
    assert.equal(sec2.error, 'READ_ONLY_TOOL_VIOLATION');
    assert.equal(erpWriteHits, 0);

    // 4. PIPE-SEC-03: Quota exceeded (maxItems > 200 AND unfiltered list > maxItems)
    const sec3a = await callRead({
      appId: 'erp',
      capabilityId: 'erp_list_orders',
      pipeline: {
        fanOut: { capabilityId: 'erp_order_detail', argMap: { orderId: '$item.orderId' }, maxItems: 500 }
      }
    });
    assert.equal(sec3a.ok, false);
    assert.equal(sec3a.error, 'PIPELINE_QUOTA_EXCEEDED');

    const sec3b = await callRead({
      appId: 'erp',
      capabilityId: 'erp_list_orders',
      pipeline: {
        itemsPath: 'data.items',
        fanOut: { capabilityId: 'erp_order_detail', argMap: { orderId: '$item.orderId' }, maxItems: 10 }
      }
    });
    assert.equal(sec3b.ok, false);
    assert.equal(sec3b.error, 'PIPELINE_QUOTA_EXCEEDED');

    // 5. PIPE-SEC-04: Prototype pollution path guards
    for (const badPipeline of [
      { itemsPath: '__proto__.polluted' },
      { project: ['constructor.prototype'] },
      { filter: { field: 'prototype.x', op: 'eq', value: 1 } },
      { fanOut: { capabilityId: 'erp_order_detail', argMap: { orderId: '$item.__proto__.id' } } }
    ]) {
      const sec4 = await callRead({ appId: 'erp', capabilityId: 'erp_list_orders', pipeline: badPipeline });
      assert.equal(sec4.ok, false);
      assert.equal(sec4.error, 'PIPELINE_UNSAFE_PATH');
    }

    // 6. PIPE-SEC-05: Non-object / code-string pipeline rejected fail-closed
    const sec5 = await callRead({ appId: 'erp', capabilityId: 'erp_list_orders', pipeline: 'process.exit(1)' });
    assert.equal(sec5.ok, false);
    assert.equal(sec5.error, 'PIPELINE_INVALID');
  } finally {
    await closeServer(erp.server);
    await closeServer(oa.server);
    await fs.rm(tmpHome, { recursive: true, force: true });
  }
});

test('L7-07 (Audit Fix): Minified export{...} & multi-line import ESM linking (local + live cache) + AccessorProperty AST walk', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'wg-l7-esm-'));
  const cacheDir = await fs.mkdtemp(path.join(os.tmpdir(), 'wg-l7-esm-cache-'));
  const clientCode = `import axios from "axios";const c=axios.create({baseURL:"/gateway/v2"});export{c as apiClient};`;
  const ordersCode = `import {\n  apiClient\n} from "./client.a1b2c3d4.js";\nexport function listOrders(){return apiClient.get("/orders/list");}`;

  let server;
  try {
    // 1. Local directory partitioning must keep minified export{...} & multi-line import in module graph
    await fs.writeFile(path.join(tmpDir, 'client.a1b2c3d4.js'), clientCode);
    await fs.writeFile(path.join(tmpDir, 'orders.e5f6a7b8.js'), ordersCode);
    const localRes = await analyzeLocalDirectory(tmpDir, { evidenceTag: 'bundle' });
    const orderCap = localRes.capabilities.find((c) => c.url === '/orders/list');
    assert.ok(orderCap, 'Must extract /orders/list from multi-line importing chunk');
    assert.equal(orderCap.baseUrl, '/gateway/v2', 'Must link minified export{c as apiClient} baseURL');

    // 2. Live URL chunk cache must NOT cache minified exporter chunks as standalone
    const srv = await startMockServer((req, res) => {
      const u = new URL(req.url || '/', 'http://127.0.0.1');
      if (u.pathname === '/') {
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end('<script type="module" src="/assets/orders.e5f6a7b8.js"></script>');
      } else if (u.pathname === '/assets/orders.e5f6a7b8.js') {
        res.writeHead(200, { 'content-type': 'application/javascript' });
        res.end(ordersCode);
      } else if (u.pathname === '/assets/client.a1b2c3d4.js') {
        res.writeHead(200, { 'content-type': 'application/javascript' });
        res.end(clientCode);
      } else {
        res.writeHead(404);
        res.end('not found');
      }
    });
    server = srv.server;

    const run1 = await analyzeLiveUrl(srv.baseUrl, { cacheDir, useChunkCache: true });
    assert.equal(run1.capabilities.find((c) => c.url === '/orders/list')?.baseUrl, '/gateway/v2');
    const run2 = await analyzeLiveUrl(srv.baseUrl, {
      cacheDir,
      useChunkCache: true,
      knownChunkHashes: run1.chunkHashes
    });
    assert.equal(
      run2.capabilities.find((c) => c.url === '/orders/list')?.baseUrl,
      '/gateway/v2',
      'Warm run with knownChunkHashes must preserve cross-chunk minified export{...} linking'
    );

    // 3. AST walker must traverse .value child AST nodes (e.g. ES decorator AccessorProperty)
    const accRes = extractFromCode('class A { accessor x = fetch("/api/acc/items"); }', 'acc.ts');
    assert.equal(accRes.capabilities.length, 1, 'AccessorProperty.value must be walked by VISITOR_KEYS');
    assert.equal(accRes.capabilities[0].url, '/api/acc/items');
  } finally {
    if (server) await closeServer(server);
    await fs.rm(tmpDir, { recursive: true, force: true });
    await fs.rm(cacheDir, { recursive: true, force: true });
  }
});

test('L7-08 (Audit Fix): compileWorkflowFromHar preserves distinct dict endpoints sharing common "data" wrapper path', () => {
  const har = {
    log: {
      entries: [
        {
          startedDateTime: '2026-01-01T00:00:01.000Z',
          request: { method: 'GET', url: 'https://oa.corp.test/api/dict?dictType=leave_type', headers: [] },
          response: {
            status: 200,
            content: {
              mimeType: 'application/json',
              text: JSON.stringify({
                code: 0,
                data: [
                  { dictValue: '1', dictLabel: 'Annual Leave' },
                  { dictValue: '2', dictLabel: 'Sick Leave' }
                ]
              })
            }
          }
        },
        {
          startedDateTime: '2026-01-01T00:00:02.000Z',
          request: { method: 'GET', url: 'https://oa.corp.test/api/dict?dictType=priority_level', headers: [] },
          response: {
            status: 200,
            content: {
              mimeType: 'application/json',
              text: JSON.stringify({
                code: 0,
                data: [
                  { dictValue: '1', dictLabel: 'High' },
                  { dictValue: '2', dictLabel: 'Low' }
                ]
              })
            }
          }
        },
        {
          startedDateTime: '2026-01-01T00:00:03.000Z',
          request: {
            method: 'POST',
            url: 'https://oa.corp.test/api/leave/submit',
            headers: [{ name: 'content-type', value: 'application/json' }],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({ leaveType: '1', priorityLevel: '1', days: 2 })
            }
          },
          response: {
            status: 200,
            content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { id: 'LV-9' } }) }
          }
        }
      ]
    }
  };
  const wf = compileWorkflowFromHar(har, { baseUrl: 'https://oa.corp.test' });
  assert.ok(wf, 'Must compile workflow');
  const leaveInput = (wf.inputs || []).find((i) => i.name === 'leaveType');
  const prioInput = (wf.inputs || []).find((i) => i.name === 'priorityLevel');
  assert.ok(leaveInput?.enumLabels?.['1'] === 'Annual Leave', 'leaveType must keep Annual Leave dict labels without clobbering');
  assert.ok(prioInput?.enumLabels?.['1'] === 'High', 'priorityLevel must keep High dict labels without clobbering');
});

test('L7-09 (Audit Fix): Intent router principal-switch cache invalidation & exact surviving-score Top-K pruning', () => {
  // 1. Principal switch on same IR object must invalidate WeakMap router index
  const ir = makeIr('https://portal.corp.test', [
    {
      id: 'crm.list',
      method: 'GET',
      pathTemplate: '/crm/api/list',
      resolvedPathTemplate: '/crm/api/list',
      systemKeyHint: 'crm',
      safety: 'READ',
      readiness: 'VERIFIED_READY',
      evidenceTier: 'verified',
      queryParams: {},
      bodyParams: {},
      pathParams: {},
      evidence: ['runtime'],
      confidence: 0.95
    },
    {
      id: 'erp.list',
      method: 'GET',
      pathTemplate: '/erp/api/list',
      resolvedPathTemplate: '/erp/api/list',
      systemKeyHint: 'erp',
      safety: 'READ',
      readiness: 'VERIFIED_READY',
      evidenceTier: 'verified',
      queryParams: {},
      bodyParams: {},
      pathParams: {},
      evidence: ['runtime'],
      confidence: 0.95
    }
  ]);

  const aliceRes = matchUserIntent(ir, '打开星辰销售台列表', {
    principal: { username: 'alice', systems: [{ code: 'crm', name: '星辰销售台' }] }
  });
  const bobRes = matchUserIntent(ir, '打开星辰销售台列表', {
    principal: { username: 'bob', systems: [{ code: 'erp', name: '星辰销售台' }] }
  });
  assert.equal(aliceRes.candidates[0]?.capabilityId, 'crm.list');
  assert.equal(bobRes.candidates[0]?.capabilityId, 'erp.list', 'Bob principal switch must NOT return Alice cached crm.list');

  // 2. Exact surviving-score Top-K pruning: 30 generic-only distractors must NOT prune a valid arg-matching doc
  const caps = [];
  for (let i = 0; i < 30; i++) {
    caps.push({
      id: `generic_list_${i}`,
      method: 'GET',
      pathTemplate: `/api/v1/generic${i}/list`,
      resolvedPathTemplate: `/api/v1/generic${i}/list`,
      safety: 'READ',
      description: 'Query list items',
      queryParams: {},
      bodyParams: {},
      pathParams: {},
      evidence: ['bundle'],
      confidence: 0.9
    });
  }
  caps.push({
    id: 'account.payCheck',
    method: 'GET',
    pathTemplate: '/api/v1/paycheck',
    resolvedPathTemplate: '/api/v1/paycheck',
    safety: 'READ',
    description: 'Fetch record',
    queryParams: { voucherNo: { type: 'string', required: true } },
    bodyParams: {},
    pathParams: {},
    evidence: ['bundle'],
    confidence: 0.9
  });
  const pruneIr = makeIr('https://prune.corp.test', caps);
  const top5 = matchUserIntent(pruneIr, '查询 voucherNo=VCH-9981', { limit: 5 });
  const top40 = matchUserIntent(pruneIr, '查询 voucherNo=VCH-9981', { limit: 40 });
  assert.equal(top5.candidates[0]?.capabilityId, 'account.payCheck', 'limit=5 must still find surviving arg-matching candidate');
  assert.equal(top5.candidates[0]?.capabilityId, top40.candidates[0]?.capabilityId, 'limit=5 and limit=40 top candidate must match');
});

test('L7-10 (Audit Fix): Mid-pass 429 throttle, read-pipeline timeout/httpStatus/appId/slice/empty-gt & DAG cycle/error handling', async () => {
  let activeProbeReqs = 0;
  let maxConcurrentAfter429 = 0;
  let saw429 = false;
  let pipeActiveReqs = 0;
  let pipeMaxAfter429 = 0;
  let pipeSaw429 = false;

  const srv = await startMockServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    if (u.pathname.startsWith('/probe/')) {
      const idx = Number(u.pathname.slice('/probe/'.length));
      activeProbeReqs += 1;
      if (saw429 && idx >= 8) {
        maxConcurrentAfter429 = Math.max(maxConcurrentAfter429, activeProbeReqs);
      }
      setTimeout(() => {
        activeProbeReqs -= 1;
        if (idx === 0) {
          saw429 = true;
          res.writeHead(429, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ code: 429, message: 'Rate limited' }));
        } else {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ code: 0, ok: true }));
        }
      }, 25);
      return;
    }
    if (u.pathname === '/pipe/list') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          code: 0,
          data: {
            items: [
              { id: '1', amount: '' },
              { id: '2', amount: 50 },
              { id: '3', amount: 100 },
              { id: '4', amount: 200 },
              { id: '5', amount: 300 },
              { id: '6', amount: 400 }
            ]
          }
        })
      );
      return;
    }
    if (u.pathname.startsWith('/pipe/detail/')) {
      const id = u.pathname.slice('/pipe/detail/'.length);
      if (u.searchParams.get('slow') === '1') {
        setTimeout(() => {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ code: 0, id }));
        }, 45);
        return;
      }
      if (id === '3') {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ code: 404, message: 'missing' }));
        return;
      }
      pipeActiveReqs += 1;
      if (pipeSaw429) pipeMaxAfter429 = Math.max(pipeMaxAfter429, pipeActiveReqs);
      setTimeout(() => {
        pipeActiveReqs -= 1;
        if (u.searchParams.get('rl') === '1' && id === '2') {
          pipeSaw429 = true;
          res.writeHead(429, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ code: 429, message: 'slow down' }));
        } else {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ code: 0, id, ok: true }));
        }
      }, 20);
      return;
    }
    if (u.pathname === '/dag/fail') {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 500, message: 'boom' }));
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });

  const tmpHome = await fs.mkdtemp(path.join(os.tmpdir(), 'wg-l7-10-'));
  try {
    // 1. verifyReadCapabilities mid-pass 429 MUST drop concurrency to 1 for remaining items
    const probeIr = makeIr(
      srv.baseUrl,
      Array.from({ length: 12 }, (_, i) => ({
        id: `p_${i}`,
        method: 'GET',
        pathTemplate: `/probe/${i}`,
        resolvedPathTemplate: `/probe/${i}`,
        safety: 'READ',
        queryParams: {},
        bodyParams: {},
        pathParams: {},
        evidence: ['runtime'],
        confidence: 0.9
      }))
    );
    const probeReport = await verifyReadCapabilities({ ir: probeIr, session: null, limit: 12, concurrency: 8 });
    assert.equal(probeReport.checked, 12);
    assert.equal(maxConcurrentAfter429, 1, `After mid-pass 429, remaining probes must serialize (got max=${maxConcurrentAfter429})`);

    // 2. read-pipeline: httpStatus, empty-string gt guard, onOverflow: "slice", nonexistent appId, timeout, 429 throttle
    const appIr = makeIr(srv.baseUrl, [
      { id: 'pipe_list', method: 'GET', pathTemplate: '/pipe/list', resolvedPathTemplate: '/pipe/list', safety: 'READ', queryParams: {}, bodyParams: {}, pathParams: {}, evidence: ['runtime'], confidence: 0.95 },
      { id: 'pipe_detail', method: 'GET', pathTemplate: '/pipe/detail/:id', resolvedPathTemplate: '/pipe/detail/:id', safety: 'READ', pathParams: { id: { type: 'string', required: true } }, queryParams: { slow: { type: 'string' }, rl: { type: 'string' } }, bodyParams: {}, evidence: ['runtime'], confidence: 0.95 }
    ]);
    await saveRegisteredApp({ homeDir: tmpHome, appId: 'erp', name: 'ERP', baseUrl: srv.baseUrl, ir: appIr });
    const mcp = createMcpHandler({ homeDir: tmpHome });
    const callRead = async (args) => {
      const reply = await mcp.handleRequest({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'run_read', arguments: args } });
      return JSON.parse(reply.result.content[0].text);
    };

    // 2a. Empty string "" MUST NOT match amount > -1; per-item 404 exposes httpStatus=404; primary exposes httpStatus=200; onOverflow="slice" works
    const sliceRes = await callRead({
      appId: 'erp',
      capabilityId: 'pipe_list',
      pipeline: {
        itemsPath: 'data.items',
        filter: { field: 'amount', op: 'gt', value: -1 },
        fanOut: { capabilityId: 'pipe_detail', argMap: { id: '$item.id' }, as: 'd', maxItems: 3, onOverflow: 'slice', concurrency: 4 }
      }
    });
    assert.equal(sliceRes.ok, true);
    assert.equal(sliceRes.httpStatus, 200);
    assert.equal(sliceRes.status, 200);
    assert.equal(sliceRes.pipelineStats.afterFilterCount, 5, 'Empty string amount="" must be excluded by numeric gt filter');
    assert.equal(sliceRes.pipelineStats.truncatedItems, 2, 'onOverflow="slice" must truncate 5 -> 3');
    const item3 = sliceRes.data.items.find((x) => x.id === '3');
    assert.equal(item3.d.httpStatus, 404, 'Failed fanOut item must surface real httpStatus');

    // 2b. Explicit nonexistent fanOut.appId / join.appId MUST fail closed with APP_NOT_FOUND
    const badAppFanOut = await callRead({
      appId: 'erp',
      capabilityId: 'pipe_list',
      pipeline: { fanOut: { appId: 'nonexistent-app', capabilityId: 'pipe_detail', argMap: { id: '$item.id' } } }
    });
    assert.equal(badAppFanOut.ok, false);
    assert.equal(badAppFanOut.error, 'APP_NOT_FOUND');

    const badAppJoin = await callRead({
      appId: 'erp',
      capabilityId: 'pipe_list',
      pipeline: { join: { appId: 'nonexistent-app', capabilityId: 'pipe_list', leftKey: 'id', rightKey: 'id', as: 'j' } }
    });
    assert.equal(badAppJoin.ok, false);
    assert.equal(badAppJoin.error, 'APP_NOT_FOUND');

    // 2c. fanOut timeout MUST fail closed with PIPELINE_TIMEOUT (never ok: true with partial data)
    const timeoutRes = await callRead({
      appId: 'erp',
      capabilityId: 'pipe_list',
      pipeline: {
        itemsPath: 'data.items',
        timeoutMs: 60,
        fanOut: { capabilityId: 'pipe_detail', argMap: { id: '$item.id', slow: '1' }, as: 'd', concurrency: 1 }
      }
    });
    assert.equal(timeoutRes.ok, false);
    assert.equal(timeoutRes.error, 'PIPELINE_TIMEOUT');

    // 2d. fanOut 429 throttle must serialize after backoff without bursting
    const rlPipeRes = await callRead({
      appId: 'erp',
      capabilityId: 'pipe_list',
      pipeline: {
        itemsPath: 'data.items',
        filter: { field: 'amount', op: 'gt', value: 0 },
        fanOut: { capabilityId: 'pipe_detail', argMap: { id: '$item.id', rl: '1' }, as: 'd', concurrency: 4 }
      }
    });
    assert.equal(rlPipeRes.ok, true);
    assert.ok(pipeSaw429, 'Mock server must have emitted HTTP 429 during fanOut');
    assert.ok(pipeMaxAfter429 <= 2, `After fanOut 429 + backoff, concurrency must drop cleanly (got ${pipeMaxAfter429})`);

    // 3. Workflow Phase-A DAG cycle & pre-flight error must fail closed without hanging
    const wfSession = {
      origin: srv.baseUrl,
      cookies: [{ name: 'sid', value: 'ok', domain: '127.0.0.1', path: '/', origin: srv.baseUrl }]
    };
    const cyclicIr = makeIr(srv.baseUrl, [
      { id: 'c_fail', method: 'GET', pathTemplate: '/dag/fail', resolvedPathTemplate: '/dag/fail', safety: 'READ', queryParams: {}, bodyParams: {}, pathParams: {}, evidence: ['runtime'], confidence: 0.9 }
    ]);
    cyclicIr.workflows = [
      {
        id: 'wf_cycle',
        goal: 'Cyclic preflight',
        inputs: [],
        steps: [
          { stepId: 's1', capabilityId: 'c_fail', method: 'GET', path: '/dag/fail', safety: 'READ', bindings: [{ fromStep: 's2', fromPath: 'data.x', target: 'query.x' }] },
          { stepId: 's2', capabilityId: 'c_fail', method: 'GET', path: '/dag/fail', safety: 'READ', bindings: [{ fromStep: 's1', fromPath: 'data.y', target: 'query.y' }] }
        ],
        approvalCollapse: { requiresApproval: false }
      },
      {
        id: 'wf_err',
        goal: 'Failing preflight',
        inputs: [],
        steps: [{ stepId: 's1', capabilityId: 'c_fail', method: 'GET', path: '/dag/fail', safety: 'READ', bindings: [] }],
        approvalCollapse: { requiresApproval: false }
      }
    ];
    const cycRes = await executeWorkflow({ ir: cyclicIr, workflowId: 'wf_cycle', args: {}, session: wfSession });
    assert.equal(cycRes.ok, false);
    const errRes = await executeWorkflow({ ir: cyclicIr, workflowId: 'wf_err', args: {}, session: wfSession });
    assert.equal(errRes.ok, false);
  } finally {
    await closeServer(srv.server);
    await fs.rm(tmpHome, { recursive: true, force: true });
  }
});
