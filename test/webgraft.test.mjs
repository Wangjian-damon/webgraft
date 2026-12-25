import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startEnterpriseErpFixture } from '../fixtures/enterprise-erp/server.mjs';
import { startHeterogeneousPortalFixture } from '../fixtures/heterogeneous-portal/server.mjs';
import { analyzeLiveUrl, analyzeLocalDirectory, analyzeSiteProfile } from '../src/extract/bundle-loader.mjs';
import {
  auditPermissionGates,
  buildAuthHints,
  classifySafetyDetailed,
  mergeCapabilities,
  resolveUnresolvedWithRuntimeTraffic
} from '../src/ir/schema.mjs';
import { importHarObject } from '../src/runtime/har-importer.mjs';
import {
  CdpConnection,
  captureSessionViaCdp,
  connectRawWebSocket,
  createPageFetchPool,
  discoverBrowserExecutable,
  extractLowcodeDataSourceCandidates,
  extractStorageTokens,
  isAllowedApiOrigin,
  isAuthTransitionUrl
} from '../src/cdp/browser.mjs';
import { executeCapability, findCompanionReadDetailCap, validatePreFlight, verifyReadCapabilities } from '../src/runtime/executor.mjs';
import { mergeSessions, redactSession } from '../src/runtime/session-store.mjs';
import { loadRegisteredApp, saveRegisteredApp } from '../src/runtime/registry.mjs';
import { createMcpHandler } from '../src/mcp/server.mjs';
import { extractFromCode } from '../src/extract/ast-extractor.mjs';
import { extractFromOpenApiSpec } from '../src/extract/openapi-loader.mjs';
import { diffCapabilityGraphs } from '../src/runtime/diff.mjs';
import { runInitSetup } from '../src/init/setup.mjs';
import { buildCompactCapabilityIndex, matchUserIntent } from '../src/runtime/intent-router.mjs';
import { applyPersonalScopeToIr, buildPersonalCapabilityGraph, extractPrincipalFromPayload } from '../src/runtime/capability-graph.mjs';
import { startApprovalConsoleServer } from '../src/runtime/approval-server.mjs';
import { renderCapabilitiesPlaybook } from '../src/runtime/playbook.mjs';
import { formatApprovalDialogText } from '../src/runtime/approval.mjs';
import { resolveLocale } from '../src/runtime/locale.mjs';
import { reconcileIrAgainstGroundTruth } from '../src/eval/reconcile.mjs';
import fs from 'node:fs/promises';
import os from 'node:os';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_SRC_DIR = path.resolve(__dirname, '../fixtures/enterprise-erp/repo-src');
const INTRANET_PORTAL_DIR = path.resolve(__dirname, '../fixtures/intranet-portal');

test('End-to-end PoC: Triple-source extraction, CDP RBAC capture, pure-HTTP execution, safety gates, MCP & Bundle-Diff self-heal', async () => {
  const erp = await startEnterpriseErpFixture({ version: 'v1' });

  try {
    // 1. Live bundle analysis (follows lazy chunks, skips vendor-charts.js)
    const bundleRes = await analyzeLiveUrl(erp.baseUrl);
    assert.equal(bundleRes.chunkCount, 3, 'Should analyze entry + 2 lazy business chunks');
    assert.equal(bundleRes.skippedVendor, 1, 'Should skip vendor-charts.js');

    const bundleOnlyIr = mergeCapabilities(bundleRes.capabilities, {
      baseUrl: erp.baseUrl,
      bundleHash: bundleRes.bundleHash,
      chunkCount: bundleRes.chunkCount
    });

    const ids = bundleOnlyIr.capabilities.map((c) => c.id);
    assert.ok(ids.includes('orders.listOrders'), `Missing orders.listOrders in ${ids}`);
    assert.ok(ids.includes('orders.searchOrders'), `Missing orders.searchOrders in ${ids}`);
    assert.ok(ids.includes('orders.approveOrder'), `Missing orders.approveOrder in ${ids}`);
    assert.ok(ids.includes('orders.refundOrder'), `Missing orders.refundOrder in ${ids}`);
    assert.ok(ids.includes('inventory.getInventorySummary'), `Missing hidden inventory.getInventorySummary in ${ids}`);
    assert.ok(ids.includes('graphql.GetCustomerOverview'), `Missing graphql.GetCustomerOverview in ${ids}`);
    assert.ok(ids.includes('graphql.UpdateCustomerTier'), `Missing graphql.UpdateCustomerTier in ${ids}`);
    assert.ok(!ids.some((id) => id.includes('echarts')), 'Vendor fake endpoint must not leak into IR');

    // Verify smart READ_POST vs WRITE classification
    const searchCap = bundleOnlyIr.capabilities.find((c) => c.id === 'orders.searchOrders');
    const approveCap = bundleOnlyIr.capabilities.find((c) => c.id === 'orders.approveOrder');
    const gqlRead = bundleOnlyIr.capabilities.find((c) => c.id === 'graphql.GetCustomerOverview');
    const gqlWrite = bundleOnlyIr.capabilities.find((c) => c.id === 'graphql.UpdateCustomerTier');
    assert.equal(searchCap.safety, 'READ_POST');
    assert.equal(approveCap.safety, 'WRITE');
    assert.equal(gqlRead.safety, 'READ');
    assert.equal(gqlWrite.safety, 'WRITE');

    // 2. Repo source fusion (--repo TS + Vue SFC)
    const repoRes = await analyzeLocalDirectory(REPO_SRC_DIR, { evidenceTag: 'repo' });
    const fusedIr = mergeCapabilities([...bundleRes.capabilities, ...repoRes.capabilities], {
      baseUrl: erp.baseUrl,
      bundleHash: bundleRes.bundleHash,
      chunkCount: bundleRes.chunkCount,
      repoPath: REPO_SRC_DIR
    });

    const fusedListCap = fusedIr.capabilities.find((c) => c.id === 'orders.listOrders');
    assert.equal(fusedListCap.confidence, 0.95, 'Bundle + Repo evidence should reach 0.95 confidence');
    assert.match(fusedListCap.description, /List ERP orders/i);
    assert.deepEqual(fusedListCap.queryParams.status.enum, ['pending', 'approved', 'refunded']);

    // 3. Real CDP session capture as "operator" (clicks ONLY login + load orders + load customers; does NOT click inventory!)
    const operatorCapture = await captureSessionViaCdp(erp.baseUrl, {
      async interact(browser) {
        await browser.evaluate(`(async () => {
          document.getElementById('username').value = 'operator';
          document.getElementById('btn-login').click();
          await new Promise(r => setTimeout(r, 150));
          document.getElementById('btn-load-orders').click();
          await new Promise(r => setTimeout(r, 150));
          document.getElementById('btn-load-customers').click();
          await new Promise(r => setTimeout(r, 150));
        })()`);
      }
    });

    assert.ok(operatorCapture.session.cookies.some((c) => c.name === 'erp_sid'), 'Should capture HttpOnly erp_sid cookie');
    assert.ok(operatorCapture.session.csrfToken.startsWith('csrf_'), 'Should capture dynamic CSRF token');

    // Merge all 3 evidence sources
    const ir = mergeCapabilities(
      [...bundleRes.capabilities, ...repoRes.capabilities, ...operatorCapture.runtimeCandidates],
      {
        baseUrl: erp.baseUrl,
        bundleHash: bundleRes.bundleHash,
        chunkCount: bundleRes.chunkCount,
        repoPath: REPO_SRC_DIR
      }
    );

    const tripleListCap = ir.capabilities.find((c) => c.id === 'orders.listOrders');
    assert.equal(tripleListCap.confidence, 0.99, 'Bundle + Repo + Runtime should reach 0.99 confidence');
    // Verify secrets NEVER appear inside IR JSON
    const irText = JSON.stringify(ir);
    assert.ok(!irText.includes(operatorCapture.session.csrfToken), 'CSRF token must never leak into capabilities.json');
    assert.ok(
      !irText.includes(operatorCapture.session.cookies[0].value),
      'Session cookie must never leak into capabilities.json'
    );

    // 4. Execute hidden/unclicked capability + READ_POST + GraphQL via pure HTTP (0 Chrome!)
    const invRes = await executeCapability({
      ir,
      capabilityId: 'inventory.getInventorySummary',
      args: { warehouse: 'US-WEST' },
      session: operatorCapture.session
    });
    assert.equal(invRes.ok, true);
    assert.equal(invRes.data.warehouse, 'US-WEST');
    assert.equal(invRes.data.skuCount, 412);

    const searchRes = await executeCapability({
      ir,
      capabilityId: 'orders.searchOrders',
      args: { minAmount: 10000 },
      session: operatorCapture.session
    });
    assert.equal(searchRes.ok, true, 'READ_POST should execute without write gate block');
    assert.equal(searchRes.data.total, 2);

    const gqlRes = await executeCapability({
      ir,
      capabilityId: 'graphql.GetCustomerOverview',
      args: { tier: 'enterprise' },
      session: operatorCapture.session
    });
    assert.equal(gqlRes.ok, true);
    assert.equal(gqlRes.data.data.customers.length, 1);
    assert.equal(gqlRes.data.data.customers[0].name, 'Acme Corp');

    // 5. Write Safety Gate (dry-run by default -> executes when confirm=true)
    const dryWrite = await executeCapability({
      ir,
      capabilityId: 'orders.approveOrder',
      args: { id: 'ORD-1001', note: 'Looks good' },
      session: operatorCapture.session,
      confirm: false
    });
    assert.equal(dryWrite.ok, false);
    assert.equal(dryWrite.dryRun, true);
    assert.equal(dryWrite.blockedBySafetyGate, true);

    const confirmedWrite = await executeCapability({
      ir,
      capabilityId: 'orders.approveOrder',
      args: { id: 'ORD-1001', note: 'Approved via compiled MCP' },
      session: operatorCapture.session,
      confirm: true
    });
    assert.equal(confirmedWrite.ok, true);
    assert.equal(confirmedWrite.data.item.status, 'approved');

    // 6. Inherited Enterprise RBAC: operator CANNOT call admin-only refund (HTTP 200 envelope code=403)
    const forbiddenRefund = await executeCapability({
      ir,
      capabilityId: 'orders.refundOrder',
      args: { id: 'ORD-1002', reason: 'Attempt by operator' },
      session: operatorCapture.session,
      confirm: true
    });
    assert.equal(forbiddenRefund.ok, false);
    assert.equal(forbiddenRefund.anomaly?.kind, 'FORBIDDEN');

    // Capture admin session -> refund succeeds!
    const adminCapture = await captureSessionViaCdp(erp.baseUrl, {
      async interact(browser) {
        await browser.evaluate(`(async () => {
          document.getElementById('username').value = 'admin';
          document.getElementById('btn-login').click();
          await new Promise(r => setTimeout(r, 150));
        })()`);
      }
    });
    const adminRefund = await executeCapability({
      ir,
      capabilityId: 'orders.refundOrder',
      args: { id: 'ORD-1002', reason: 'Approved admin refund' },
      session: adminCapture.session,
      confirm: true
    });
    assert.equal(adminRefund.ok, true);
    assert.equal(adminRefund.data.item.status, 'refunded');

    // 7. Bundle-Diff Self-Healing on live portal upgrade v1 -> v2 (/api/v1/orders -> /api/v2/orders, keyword -> searchTerm)
    erp.setVersion('v2');
    const healedRes = await executeCapability({
      ir,
      capabilityId: 'orders.listOrders',
      args: { keyword: 'Initech' }, // caller still passes OLD v1 parameter name!
      session: adminCapture.session,
      autoHeal: true
    });
    assert.equal(healedRes.ok, true, `Expected self-heal to succeed: ${JSON.stringify(healedRes)}`);
    assert.equal(healedRes.healed?.type, 'BUNDLE_DIFF_SELF_HEAL');
    assert.equal(healedRes.healed.diff.oldPath, '/api/v1/orders');
    assert.equal(healedRes.healed.diff.newPath, '/api/v2/orders');
    assert.equal(healedRes.healed.diff.paramRenames.keyword, 'searchTerm');
    assert.equal(healedRes.data.version, 'v2');
    assert.equal(healedRes.data.items.length, 1);
    assert.equal(healedRes.data.items[0].id, 'ORD-1003');

    // 8. Enterprise HTTP-200 { code: 401 } session expiry detection
    erp.expireSessions();
    const expiredRes = await executeCapability({
      ir,
      capabilityId: 'orders.listOrders',
      args: { keyword: 'Acme' },
      session: adminCapture.session,
      autoHeal: false
    });
    assert.equal(expiredRes.ok, false);
    assert.equal(expiredRes.httpStatus, 200, 'Enterprise endpoint returns HTTP 200 with envelope code=401');
    assert.equal(expiredRes.anomaly?.kind, 'AUTH_EXPIRED');

    // 9. Zero-UI Bridge 8-tool MCP protocol verification (connect_app, harvest_app, list_apps, match_intent, describe_capability, run_read, run_write, run_workflow)
    const mcp = createMcpHandler({ ir, session: adminCapture.session, portalName: 'acme-erp' });
    const toolsReply = await mcp.handleRequest({ id: 1, method: 'tools/list' });
    assert.equal(toolsReply.result.tools.length, 8);
    assert.ok(toolsReply.result.tools.some((t) => t.name === 'harvest_app'));
    assert.ok(toolsReply.result.tools.some((t) => t.name === 'run_workflow'));
    const toolsChars = JSON.stringify(toolsReply.result.tools).length;
    assert.ok(toolsChars < 4800, `Expected lean MCP tool schema (<1200 tokens), got ${toolsChars} chars`);

    const resourcesReply = await mcp.handleRequest({ id: 10, method: 'resources/read', params: { uri: 'webgraft://apps/acme-erp/playbook' } });
    assert.match(resourcesReply.result.contents[0].text, /acme-erp — Grafted Capability Playbook/);

    const promptReply = await mcp.handleRequest({ id: 11, method: 'prompts/get', params: { name: 'operate_portal', arguments: { goal: 'check stock' } } });
    assert.match(promptReply.result.messages[0].content.text, /inventory\.getInventorySummary/);

    const matchMcp = await mcp.handleRequest({
      id: 2,
      method: 'tools/call',
      params: { name: 'match_intent', arguments: { request: 'list orders' } }
    });
    const parsedMatch = JSON.parse(matchMcp.result.content[0].text);
    assert.ok(parsedMatch.candidates.length >= 2);
  } finally {
    await erp.close();
  }
});

test('Real-world minified patterns: Webpack (0, eF.request), param shadowing, Angular HttpClient', () => {
  const sample = `
    const e = "inline";
    const API_BASE = "/api/v1";
    async function getCity(e) {
      return (0, eF.request)(\`/api/geographic/city/\${e}\`);
    }
    class TaskService {
      createTask(payload) {
        return this.http.post(API_BASE + "/tasks", { title: payload.title, priority: 1 });
      }
    }
  `;
  const extracted = extractFromCode(sample, 'chunk.async.js', { evidenceTag: 'bundle' });
  const ir = mergeCapabilities(extracted.capabilities);
  const city = ir.capabilities.find((c) => c.pathTemplate.includes('/geographic/city'));
  const task = ir.capabilities.find((c) => c.pathTemplate === '/api/v1/tasks');

  assert.ok(city, 'Should extract Webpack indirect call (0, eF.request)');
  assert.equal(city.pathTemplate, '/api/geographic/city/:param0', 'Function parameter must shadow outer const e="inline"');
  assert.ok(task, 'Should extract Angular this.http.post with base constant concat');
  assert.equal(task.method, 'POST');
  assert.equal(task.safety, 'WRITE');
  assert.ok('title' in task.bodyParams);
});

test('Global protocol coverage: Webpack 4 chunk maps, Apollo gql tags, tRPC, OpenAPI fusion, and IR diff', () => {
  const wp4Inline = `
    function load(c) {
      return "static/js/" + ({"chunk-commons":"chunk-commons"}[c] || c) + "." + {"chunk-0b94":"9a9f8c25","chunk-107f":"bb729d73"}[c] + ".js";
    }
  `;
  const wp4Res = extractFromCode(wp4Inline, 'inline-script-0.js');
  assert.ok(wp4Res.chunkImports.includes('static/js/chunk-0b94.9a9f8c25.js'));
  assert.ok(wp4Res.chunkImports.includes('static/js/chunk-107f.bb729d73.js'));

  const globalCode = `
    const GET_ISSUES = gql\`query ListLinearIssues($teamId: ID!) { issues(teamId: $teamId) { id title } }\`;
    const listRes = trpc.billing.listInvoices.useQuery({ status: "paid" });
    const payRes = trpc.billing.refundInvoice.useMutation({ invoiceId: "inv_1" });
  `;
  const gRes = extractFromCode(globalCode, 'app.tsx');
  const openApi = extractFromOpenApiSpec({
    openapi: '3.0.3',
    paths: {
      '/api/v1/invoices/{invoiceId}': {
        get: {
          operationId: 'getInvoice',
          summary: 'Get one invoice by ID',
          parameters: [{ name: 'invoiceId', in: 'path', required: true, schema: { type: 'string' } }]
        }
      }
    }
  });
  const ir1 = mergeCapabilities([...gRes.capabilities, ...openApi.capabilities]);
  const ids = ir1.capabilities.map((c) => c.id);
  assert.ok(ids.includes('graphql.ListLinearIssues'), `Missing Apollo gql op in ${ids}`);
  assert.ok(ids.includes('trpc.listInvoices'), `Missing tRPC query in ${ids}`);
  assert.ok(ids.includes('trpc.refundInvoice'), `Missing tRPC mutation in ${ids}`);
  assert.ok(ids.includes('invoices.getInvoice'), `Missing OpenAPI capability in ${ids}`);
  assert.equal(ir1.capabilities.find((c) => c.id === 'trpc.listInvoices').safety, 'READ');
  assert.equal(ir1.capabilities.find((c) => c.id === 'trpc.refundInvoice').safety, 'DANGEROUS_WRITE');

  // Verify IR diff catches moved & added capabilities
  const ir2 = mergeCapabilities([
    ...gRes.capabilities,
    { method: 'GET', url: '/api/v2/invoices/:invoiceId', symbolName: 'getInvoice', evidence: ['bundle'] },
    { method: 'GET', url: '/api/v2/health', symbolName: 'healthCheck', evidence: ['bundle'] }
  ]);
  const diff = diffCapabilityGraphs(ir1, ir2);
  assert.equal(diff.summary.moved, 1);
  assert.equal(diff.moved[0].oldPath, '/api/v1/invoices/:invoiceId');
  assert.equal(diff.moved[0].newPath, '/api/v2/invoices/:invoiceId');
  assert.equal(diff.summary.added, 1);
});

test('Tier-2 page-fetch fallback and safe READ-only verify command', async () => {
  const erp = await startEnterpriseErpFixture({ version: 'v1' });
  try {
    const bundleRes = await analyzeLiveUrl(erp.baseUrl);
    const capture = await captureSessionViaCdp(erp.baseUrl, {
      async interact(browser) {
        await browser.evaluate(`(async () => {
          document.getElementById('username').value = 'operator';
          document.getElementById('btn-login').click();
          await new Promise(r => setTimeout(r, 120));
        })()`);
      }
    });
    const ir = mergeCapabilities([...bundleRes.capabilities, ...capture.runtimeCandidates], {
      baseUrl: erp.baseUrl,
      bundleHash: bundleRes.bundleHash,
      chunkCount: bundleRes.chunkCount
    });

    // Safe READ-only verify never touches WRITE endpoints
    const verifyReport = await verifyReadCapabilities({ ir, session: capture.session, limit: 10 });
    assert.ok(verifyReport.checked >= 3);
    assert.equal(verifyReport.passed, verifyReport.checked);

    // Tier-2 page-fetch executes inside authenticated browser context with 0 DOM clicks
    const invCap = ir.capabilities.find((c) => c.id === 'inventory.getInventorySummary');
    invCap.mode = 'page-fetch';
    const tier2Res = await executeCapability({
      ir,
      capabilityId: invCap.id,
      args: { warehouse: 'EU-CENTRAL' },
      session: capture.session
    });
    assert.equal(tier2Res.ok, true);
    assert.equal(tier2Res.mode, 'page-fetch');
    assert.equal(tier2Res.data.warehouse, 'EU-CENTRAL');
  } finally {
    await erp.close();
  }
});

test('Static noise filtering (.md / /_head / /_next) and init SKILL.md + MCP config generator', async () => {
  const noisy = `
    fetch('/auth.md');
    fetch('/_head');
    fetch('/_next/data/abc.json');
    fetch('/api/ai/chat/sessions');
  `;
  const extracted = extractFromCode(noisy, 'next-chunk.js');
  const ir = mergeCapabilities(extracted.capabilities);
  assert.equal(ir.capabilities.length, 1);
  assert.equal(ir.capabilities[0].pathTemplate, '/api/ai/chat/sessions');

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-init-'));
  try {
    await fs.writeFile(path.join(tmpDir, '.gitignore'), 'node_modules/\n', 'utf8');
    const res = await runInitSetup({
      targetDir: tmpDir,
      portalName: 'acme-erp',
      irPath: path.join(tmpDir, 'capabilities.json'),
      sessionPath: path.join(tmpDir, '.webgraft/session.json'),
      cliEntryPath: '/path/to/bin/cli.mjs'
    });
    assert.equal(res.ok, true);
    assert.equal(res.gitignoreUpdated, true);
    const skillText = await fs.readFile(res.skillPath, 'utf8');
    assert.match(skillText, /Strict Read vs Write/);
    assert.match(skillText, /run_workflow/);
    assert.match(res.claudeCodeCmd, /claude mcp add webgraft/);
    assert.deepEqual(res.recommendedHarnessPermissions.askEveryTime, ['run_write', 'run_workflow']);
    const gi = await fs.readFile(path.join(tmpDir, '.gitignore'), 'utf8');
    assert.match(gi, /\.webgraft\//);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Product Experience: Bilingual intent routing, full readiness verify, playbook, cryptographic human approval & local Web UI', async () => {
  const erp = await startEnterpriseErpFixture({ version: 'v1' });
  const approvalDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-appr-test-'));
  let consoleSrv = null;

  try {
    const [bundleRes, repoRes, adminCap] = await Promise.all([
      analyzeLiveUrl(erp.baseUrl),
      analyzeLocalDirectory(REPO_SRC_DIR, { evidenceTag: 'repo' }),
      captureSessionViaCdp(erp.baseUrl, {
        async interact(browser) {
          await browser.evaluate(`(async () => {
            document.getElementById('username').value = 'admin';
            document.getElementById('btn-login').click();
            await new Promise(r => setTimeout(r, 120));
          })()`);
        }
      })
    ]);

    const ir = mergeCapabilities([...bundleRes.capabilities, ...repoRes.capabilities, ...adminCap.runtimeCandidates], {
      baseUrl: erp.baseUrl,
      bundleHash: bundleRes.bundleHash,
      chunkCount: bundleRes.chunkCount
    });

    // Verify 3-tier risk classification: refundOrder is DANGEROUS_WRITE, approveOrder is WRITE
    assert.equal(ir.capabilities.find((c) => c.id === 'orders.refundOrder').safety, 'DANGEROUS_WRITE');
    assert.equal(ir.capabilities.find((c) => c.id === 'orders.approveOrder').safety, 'WRITE');

    // 1. Full Readiness Verification (auto-harvests ORD-1001 to verify GET /api/v1/orders/:id too!)
    const verifyRes = await verifyReadCapabilities({ ir, session: adminCap.session });
    assert.ok(verifyRes.readinessSummary.VERIFIED_READY >= 5, `Expected >=5 verified ready, got ${JSON.stringify(verifyRes.readinessSummary)}`);
    assert.equal(ir.capabilities.find((c) => c.id === 'orders.getOrderDetail').readiness, 'VERIFIED_READY');
    assert.equal(ir.capabilities.find((c) => c.id === 'orders.refundOrder').readiness, 'APPROVAL_REQUIRED');

    // Playbook renders clean Markdown guide
    const playbook = renderCapabilitiesPlaybook(ir, { portalName: 'acme-erp' });
    assert.match(playbook, /DANGEROUS_WRITE/);
    assert.match(playbook, /VERIFIED_READY/);

    // 2. Bilingual (ZH + EN) natural-language intent routing & inline arg extraction
    const zhOrders = matchUserIntent(ir, '帮我查一下 Acme 待审批的订单');
    assert.equal(zhOrders.recommended.capabilityId, 'orders.listOrders');
    assert.equal(zhOrders.recommended.suggestedArgs.keyword, 'Acme');
    assert.equal(zhOrders.recommended.suggestedArgs.status, 'pending');
    assert.equal(zhOrders.recommended.requiresHumanApproval, false);

    const enStock = matchUserIntent(ir, 'Check stock levels in US-WEST warehouse');
    assert.equal(enStock.recommended.capabilityId, 'inventory.getInventorySummary');
    assert.equal(enStock.recommended.suggestedArgs.warehouse, 'US-WEST');

    const zhRefund = matchUserIntent(ir, '帮我把 ORD-1002 退款');
    assert.equal(zhRefund.recommended.capabilityId, 'orders.refundOrder');
    assert.equal(zhRefund.recommended.suggestedArgs.id, 'ORD-1002');
    assert.equal(zhRefund.recommended.requiresHumanApproval, true);

    // 3. Adversarial MCP Human Approval Gate (strictTickets=true: cannot self-approve, cannot tamper, cannot replay!)
    const mcp = createMcpHandler({
      ir,
      session: adminCap.session,
      approvalStoreDir: approvalDir,
      portalName: 'acme-erp',
      strictTickets: true
    });

    // Attempt A: Rogue LLM tries sneaking confirm=true directly into run_write in strict-ticket mode -> MUST BE BLOCKED!
    const rogueCall = await mcp.handleRequest({
      id: 1,
      method: 'tools/call',
      params: {
        name: 'run_write',
        arguments: {
          capabilityId: 'orders.refundOrder',
          impactSummary: 'Refund ORD-1002',
          args: { id: 'ORD-1002', reason: 'Duplicate charge' },
          confirm: true
        }
      }
    });
    const roguePayload = JSON.parse(rogueCall.result.content[0].text);
    assert.equal(roguePayload.ok, false);
    assert.equal(roguePayload.status, 'APPROVAL_REQUIRED');
    assert.ok(roguePayload.ticketId.startsWith('wg_'));
    const ticketId = roguePayload.ticketId;

    // Attempt B: LLM tries executing BEFORE human approves -> MUST BE BLOCKED (APPROVAL_PENDING)
    const prematureCall = await mcp.handleRequest({
      id: 2,
      method: 'tools/call',
      params: {
        name: 'run_write',
        arguments: {
          capabilityId: 'orders.refundOrder',
          impactSummary: 'Refund ORD-1002',
          args: { id: 'ORD-1002', reason: 'Duplicate charge' },
          approvalTicketId: ticketId
        }
      }
    });
    assert.equal(JSON.parse(prematureCall.result.content[0].text).error, 'APPROVAL_PENDING');

    // Attempt C: Start local 127.0.0.1 Approval Console UI -> verify CSRF protection + real human approval
    consoleSrv = await startApprovalConsoleServer({ storeDir: approvalDir, port: 0 });
    const pageHtml = await (await fetch(consoleSrv.url)).text();
    assert.match(pageHtml, new RegExp(ticketId));

    // Invalid CSRF must return 403
    const badCsrf = await fetch(`${consoleSrv.url}/decide`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ csrf: 'forged', ticketId, decision: 'APPROVED' })
    });
    assert.equal(badCsrf.status, 403);

    // Legitimate human click with valid UI CSRF succeeds
    const goodApprove = await fetch(`${consoleSrv.url}/decide`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ csrf: consoleSrv.uiCsrfToken, ticketId, decision: 'APPROVED' })
    });
    assert.equal(goodApprove.status, 200);

    // Attempt D: Prompt-injected LLM tries TAMPERING ORD-1002 -> ORD-1003 using the approved ticket -> MUST BE BLOCKED!
    const tamperCall = await mcp.handleRequest({
      id: 3,
      method: 'tools/call',
      params: {
        name: 'run_write',
        arguments: {
          capabilityId: 'orders.refundOrder',
          impactSummary: 'Refund ORD-1003',
          args: { id: 'ORD-1003', reason: 'Duplicate charge' },
          approvalTicketId: ticketId
        }
      }
    });
    assert.equal(JSON.parse(tamperCall.result.content[0].text).error, 'APPROVAL_ARGS_MISMATCH');

    // Attempt E: Exact human-approved args succeed AND run Post-Write Read-Back Verification!
    const execCall = await mcp.handleRequest({
      id: 4,
      method: 'tools/call',
      params: {
        name: 'run_write',
        arguments: {
          capabilityId: 'orders.refundOrder',
          impactSummary: 'Refund ORD-1002',
          args: { id: 'ORD-1002', reason: 'Duplicate charge' },
          approvalTicketId: ticketId
        }
      }
    });
    const execPayload = JSON.parse(execCall.result.content[0].text);
    assert.equal(execPayload.ok, true);
    assert.equal(execPayload.data.item.status, 'refunded');
    assert.equal(execPayload.approvedBy.decidedBy, 'human-web-ui');
    assert.equal(execPayload.qualityGate.postWriteVerification.verified, true);
    assert.equal(execPayload.qualityGate.postWriteVerification.snapshot.status, 'refunded');

    // Attempt F: Replaying the consumed single-use ticket -> MUST BE BLOCKED!
    const replayCall = await mcp.handleRequest({
      id: 5,
      method: 'tools/call',
      params: {
        name: 'run_write',
        arguments: {
          capabilityId: 'orders.refundOrder',
          impactSummary: 'Refund ORD-1002 again',
          args: { id: 'ORD-1002', reason: 'Duplicate charge' },
          approvalTicketId: ticketId
        }
      }
    });
    assert.equal(JSON.parse(replayCall.result.content[0].text).error, 'APPROVAL_ALREADY_CONSUMED');
  } finally {
    if (consoleSrv) await consoleSrv.close();
    await erp.close();
    await fs.rm(approvalDir, { recursive: true, force: true }).catch(() => {});
  }
});

test('Zero-UI Global Multi-App Bridge: in-chat connect_app auto-auth, cross-app intent routing, run_read hard lock, Pre-Flight & Post-Write Quality Gates', async () => {
  const erp = await startEnterpriseErpFixture({ version: 'v1' });
  const homeDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-home-test-'));

  try {
    let autoAuthTriggered = false;
    let nextDialogDecision = { approved: true, decidedBy: 'human-os-dialog' };
    let lastDialogPayload = null;
    const mcp = createMcpHandler({
      homeDir,
      strictTickets: false, // Default fail-closed desktop OS approval modal mode
      nativeApprovalHandler: async (dialogInput) => {
        lastDialogPayload = dialogInput;
        return nextDialogDecision;
      },
      cdpCaptureHook: async (targetUrl, opts) => {
        autoAuthTriggered = Boolean(opts.autoDetectAuth);
        return captureSessionViaCdp(targetUrl, {
          autoDetectAuth: true,
          async interact(browser) {
            await browser.evaluate(`(async () => {
              document.getElementById('username').value = 'admin';
              document.getElementById('btn-login').click();
            })()`);
          }
        });
      }
    });

    // 1. Connect ERP right inside chat with login="auto" -> detects AUTH_REQUIRED -> triggers autoDetectAuth -> verifies ready!
    const conn1 = JSON.parse(
      (
        await mcp.handleRequest({
          id: 1,
          method: 'tools/call',
          params: {
            name: 'connect_app',
            arguments: { url: erp.baseUrl, name: 'acme-erp', repoPath: REPO_SRC_DIR, login: 'auto', verify: true }
          }
        })
      ).result.content[0].text
    );
    assert.equal(conn1.ok, true);
    assert.equal(conn1.appId, 'acme-erp');
    assert.equal(autoAuthTriggered, true, 'login=auto must auto-trigger login window when AUTH_REQUIRED');
    assert.ok(conn1.readiness.VERIFIED_READY >= 5);

    // 2. Connect a second local portal (repo-only CRM alias) -> verify multi-app list_apps & cross-app routing!
    const conn2 = JSON.parse(
      (
        await mcp.handleRequest({
          id: 2,
          method: 'tools/call',
          params: { name: 'connect_app', arguments: { url: REPO_SRC_DIR, name: 'sales-crm', verify: false } }
        })
      ).result.content[0].text
    );
    assert.equal(conn2.ok, true);
    const appsList = JSON.parse(
      (await mcp.handleRequest({ id: 3, method: 'tools/call', params: { name: 'list_apps', arguments: {} } })).result.content[0].text
    );
    assert.equal(appsList.total, 2);

    // Cross-app routing boosts explicitly mentioned app name ("在 acme-erp 里查 Acme 待审批订单")
    const routed = JSON.parse(
      (
        await mcp.handleRequest({
          id: 4,
          method: 'tools/call',
          params: { name: 'match_intent', arguments: { request: '在 acme-erp 里查 Acme 待审批订单' } }
        })
      ).result.content[0].text
    );
    assert.equal(routed.recommended.appId, 'acme-erp');
    assert.equal(routed.recommended.capabilityId, 'orders.listOrders');
    assert.equal(routed.recommended.recommendedTool, 'run_read');

    // 3. Gate 1 — Pre-Flight Quality Gate catches invalid enum BEFORE hitting network!
    const badEnum = JSON.parse(
      (
        await mcp.handleRequest({
          id: 5,
          method: 'tools/call',
          params: {
            name: 'run_read',
            arguments: { appId: 'acme-erp', capabilityId: 'orders.listOrders', args: { status: 'nonexistent_status' } }
          }
        })
      ).result.content[0].text
    );
    assert.equal(badEnum.ok, false);
    assert.equal(badEnum.error, 'PRE_FLIGHT_VALIDATION_FAILED');
    assert.equal(badEnum.qualityGate.preFlight.violations[0].code, 'INVALID_ENUM');

    // 4. Hard isolation — trying to invoke WRITE capability via run_read MUST BE BLOCKED!
    const sneakWrite = JSON.parse(
      (
        await mcp.handleRequest({
          id: 6,
          method: 'tools/call',
          params: {
            name: 'run_read',
            arguments: { appId: 'acme-erp', capabilityId: 'orders.approveOrder', args: { id: 'ORD-1001', note: 'Sneak' } }
          }
        })
      ).result.content[0].text
    );
    assert.equal(sneakWrite.ok, false);
    assert.equal(sneakWrite.error, 'READ_ONLY_TOOL_VIOLATION');

    // 5a. Gate 2 (Fail-Closed Native OS Dialog — Human DENIES): blocks write, leaves ERP untouched, isError=false so LLM does not retry!
    nextDialogDecision = { approved: false, code: 'APPROVAL_DENIED_BY_HUMAN', message: 'User clicked Deny' };
    const denyReply = await mcp.handleRequest({
      id: 7,
      method: 'tools/call',
      params: {
        name: 'run_write',
        arguments: {
          appId: 'acme-erp',
          capabilityId: 'orders.approveOrder',
          impactSummary: 'Approve pending order ORD-1001 for Acme Corp',
          args: { id: 'ORD-1001', note: 'Should NOT be applied' }
        }
      }
    });
    assert.equal(denyReply.result.isError, false, 'Human denial must return isError=false so harnesses do not retry');
    const denyRes = JSON.parse(denyReply.result.content[0].text);
    assert.equal(denyRes.ok, false);
    assert.equal(denyRes.deniedByHuman, true);
    assert.equal(denyRes.error, 'APPROVAL_DENIED_BY_HUMAN');
    assert.equal(denyRes.outcomeReceipt.kind, 'WRITE_CANCELLED_BY_HUMAN');
    assert.equal(lastDialogPayload.beforeSnapshot.status, 'pending', 'Approval dialog must show live beforeSnapshot');

    // Confirm ERP order was genuinely untouched after human denial
    const checkStillPending = JSON.parse(
      (
        await mcp.handleRequest({
          id: 8,
          method: 'tools/call',
          params: { name: 'run_read', arguments: { appId: 'acme-erp', capabilityId: 'orders.getOrderDetail', args: { id: 'ORD-1001' } } }
        })
      ).result.content[0].text
    );
    assert.equal(checkStillPending.data.item.status, 'pending');
    assert.equal(checkStillPending.outcomeReceipt.kind, 'READ_COMPLETED');

    // 5b. Gate 2 (Headless Fail-Closed Fallback): if OS dialog is unavailable, MUST fall back to cryptographic ticket!
    nextDialogDecision = { approved: false, unavailable: true, code: 'OS_DIALOG_UNAVAILABLE' };
    const fallbackRes = JSON.parse(
      (
        await mcp.handleRequest({
          id: 9,
          method: 'tools/call',
          params: {
            name: 'run_write',
            arguments: {
              appId: 'acme-erp',
              capabilityId: 'orders.approveOrder',
              impactSummary: 'Approve ORD-1001 in headless env',
              args: { id: 'ORD-1001', note: 'Headless test' }
            }
          }
        })
      ).result.content[0].text
    );
    assert.equal(fallbackRes.ok, false);
    assert.equal(fallbackRes.status, 'APPROVAL_REQUIRED');
    assert.ok(fallbackRes.ticketId.startsWith('wg_'), 'Unavailable OS dialog must fail closed to strict ticket');

    // 5c. Gate 2 + Gate 3 (Human APPROVES in native OS dialog): executes, verifies via read-back, and delivers before->after outcomeReceipt!
    nextDialogDecision = { approved: true, decidedBy: 'human-os-dialog' };
    const writeRes = JSON.parse(
      (
        await mcp.handleRequest({
          id: 10,
          method: 'tools/call',
          params: {
            name: 'run_write',
            arguments: {
              appId: 'acme-erp',
              capabilityId: 'orders.approveOrder',
              impactSummary: 'Approve pending order ORD-1001 for Acme Corp',
              args: { id: 'ORD-1001', note: 'Approved in Zero-UI chat' }
            }
          }
        })
      ).result.content[0].text
    );
    assert.equal(writeRes.ok, true);
    assert.equal(writeRes.approvedBy.channel, 'human-os-dialog');
    assert.equal(writeRes.qualityGate.preFlight.passed, true);
    assert.equal(writeRes.qualityGate.postWriteVerification.verified, true);
    assert.equal(writeRes.qualityGate.postWriteVerification.verifiedVia, 'orders.getOrderDetail');
    assert.equal(writeRes.qualityGate.postWriteVerification.snapshot.status, 'approved');
    const statusChange = writeRes.qualityGate.postWriteVerification.changes.find((ch) => ch.field === 'status');
    assert.deepEqual(statusChange, { field: 'status', before: 'pending', after: 'approved' });
    assert.equal(writeRes.outcomeReceipt.kind, 'WRITE_COMPLETED');
    assert.match(writeRes.outcomeReceipt.verifiedEffect, /pending.*approved/);
    assert.match(writeRes.outcomeReceipt.whereToSee, new RegExp(erp.baseUrl.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
    assert.equal(writeRes.outcomeReceipt.locale, 'en');
    assert.match(writeRes.outcomeReceipt.summaryMarkdown, /Before.*After/);
  } finally {
    await erp.close();
    await fs.rm(homeDir, { recursive: true, force: true }).catch(() => {});
  }
});

test('Personal Capability Graph: role-scoped boundaries (operator vs admin), optimal resolution plan, pre-approval auth guard, 403 self-pruning & companion detail precision', async () => {
  const erp = await startEnterpriseErpFixture({ version: 'v1' });
  const homeDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-pcg-test-'));

  try {
    let loginRole = 'operator';
    let dialogPoppedCount = 0;
    let reauthCount = 0;

    const mcp = createMcpHandler({
      homeDir,
      nativeApprovalHandler: async () => {
        dialogPoppedCount += 1;
        return { approved: true, decidedBy: 'human-os-dialog' };
      },
      cdpCaptureHook: async (targetUrl) => {
        reauthCount += 1;
        return captureSessionViaCdp(targetUrl, {
          autoDetectAuth: true,
          async interact(browser) {
            await browser.evaluate(`(async () => {
              document.getElementById('username').value = '${loginRole}';
              document.getElementById('btn-login').click();
            })()`);
          }
        });
      }
    });

    // 1. Connect as "operator": Personal Capability Graph must place refundOrder in outOfScope and hide login/session plumbing!
    const opConnect = JSON.parse(
      (
        await mcp.handleRequest({
          id: 1,
          method: 'tools/call',
          params: {
            name: 'connect_app',
            arguments: { url: erp.baseUrl, name: 'acme-erp', repoPath: REPO_SRC_DIR, login: 'auto', verify: true }
          }
        })
      ).result.content[0].text
    );
    assert.equal(opConnect.ok, true);
    assert.deepEqual(opConnect.session.principal.roles, ['operator']);
    const opGraph = opConnect.personalCapabilityGraph;
    assert.ok(opGraph.canQuery.some((c) => c.capabilityId === 'orders.listOrders'));
    assert.ok(opGraph.canAct.some((c) => c.capabilityId === 'orders.approveOrder'));
    assert.ok(!opGraph.canAct.some((c) => c.capabilityId === 'orders.refundOrder'), 'operator must not see admin refund in canAct');
    assert.ok(opGraph.outOfScope.some((c) => c.capabilityId === 'orders.refundOrder'), 'operator graph must explicitly isolate refundOrder in outOfScope');
    assert.ok(!opGraph.canQuery.some((c) => /login|session/i.test(c.capabilityId)), 'Auth plumbing must stay hidden from Personal Capability Graph');
    assert.match(opGraph.graphMarkdown, /我的个人能力图谱/);

    // 2. list_apps surfaces unified Personal Capability Graph
    const listed = JSON.parse(
      (await mcp.handleRequest({ id: 2, method: 'tools/call', params: { name: 'list_apps', arguments: {} } })).result.content[0].text
    );
    assert.equal(listed.personalCapabilityGraph.summary.outOfScope, 1);

    // 3. Permission-aware intent routing: operator asking to refund immediately sees BLOCKED_PERMISSION + concrete unblockOptions (with prepAction to pull order details for handover)!
    const refundIntent = JSON.parse(
      (
        await mcp.handleRequest({
          id: 3,
          method: 'tools/call',
          params: { name: 'match_intent', arguments: { request: '帮我把 ORD-1002 退款' } }
        })
      ).result.content[0].text
    );
    assert.equal(refundIntent.recommended.capabilityId, 'orders.refundOrder');
    assert.equal(refundIntent.recommended.outOfScope, true);
    assert.equal(refundIntent.recommended.recommendedTool, null);
    assert.equal(refundIntent.feasibility.verdict, 'BLOCKED_PERMISSION');
    assert.equal(refundIntent.feasibility.canComplete, false);
    assert.equal(refundIntent.feasibility.unblockOptions.prepAction.capabilityId, 'orders.getOrderDetail');
    assert.equal(refundIntent.feasibility.unblockOptions.prepAction.args.id, 'ORD-1002');
    assert.ok(refundIntent.feasibility.unblockOptions.nextMoves.length >= 2);

    // 3b. Unsupported task ("给客户发一封催款邮件") returns BLOCKED_NO_CAPABILITY with actionable nextMoves instead of a dead end!
    const unsupportedIntent = JSON.parse(
      (
        await mcp.handleRequest({
          id: 31,
          method: 'tools/call',
          params: { name: 'match_intent', arguments: { request: '帮我安排明天的航班接机' } }
        })
      ).result.content[0].text
    );
    assert.equal(unsupportedIntent.feasibility.verdict, 'BLOCKED_NO_CAPABILITY');
    assert.equal(unsupportedIntent.feasibility.canComplete, false);
    assert.ok(unsupportedIntent.feasibility.unblockOptions.nextMoves.length >= 1);

    // 4. Permission-boundary pre-check on run_write: blocks BEFORE popping any OS approval dialog AND returns unblockOptions!
    const blockedRefundReply = await mcp.handleRequest({
      id: 4,
      method: 'tools/call',
      params: {
        name: 'run_write',
        arguments: {
          appId: 'acme-erp',
          capabilityId: 'orders.refundOrder',
          impactSummary: '退款 ORD-1002',
          args: { id: 'ORD-1002', reason: 'operator attempt' }
        }
      }
    });
    assert.equal(blockedRefundReply.result.isError, false, 'Permission boundary block must return isError=false');
    const blockedRefund = JSON.parse(blockedRefundReply.result.content[0].text);
    assert.equal(blockedRefund.error, 'PERMISSION_OUT_OF_SCOPE');
    assert.equal(blockedRefund.blockedByPermissionBoundary, true);
    assert.equal(blockedRefund.unblockOptions.prepAction.capabilityId, 'orders.getOrderDetail');
    assert.equal(dialogPoppedCount, 0, 'Must NEVER pop an approval dialog for an out-of-scope action');

    // 5. Optimal resolution plan: when user omits order ID ("帮我审批通过 Acme 的订单"), router links lookup -> approve with logicalSteps!
    const planIntent = JSON.parse(
      (
        await mcp.handleRequest({
          id: 5,
          method: 'tools/call',
          params: { name: 'match_intent', arguments: { request: '帮我审批通过 Acme 的订单' } }
        })
      ).result.content[0].text
    );
    assert.equal(planIntent.recommended.capabilityId, 'orders.approveOrder');
    assert.deepEqual(planIntent.recommended.resolutionPlan.steps, ['orders.listOrders', 'orders.approveOrder']);
    assert.equal(planIntent.feasibility.verdict, 'AUTO_RESOLVE_THEN_ACT');
    assert.ok(planIntent.feasibility.logicalSteps.length >= 2);

    // 6. Pre-approval session expiry auto-refresh: expire ERP sessions -> run_write refreshes session BEFORE dialog and succeeds!
    const beforeReauths = reauthCount;
    erp.expireSessions();
    const autoRefreshedWrite = JSON.parse(
      (
        await mcp.handleRequest({
          id: 6,
          method: 'tools/call',
          params: {
            name: 'run_write',
            arguments: {
              appId: 'acme-erp',
              capabilityId: 'orders.approveOrder',
              impactSummary: '批准订单 ORD-1001',
              args: { id: 'ORD-1001', note: 'Auto re-authed cleanly' }
            }
          }
        })
      ).result.content[0].text
    );
    assert.equal(autoRefreshedWrite.ok, true);
    assert.equal(reauthCount, beforeReauths + 1, 'Expired session must trigger auto-refresh cleanly');
    assert.equal(dialogPoppedCount, 1);

    // 7. Reconnect as "admin" -> refundOrder immediately becomes AVAILABLE in Personal Capability Graph!
    loginRole = 'admin';
    const adminConnect = JSON.parse(
      (
        await mcp.handleRequest({
          id: 7,
          method: 'tools/call',
          params: {
            name: 'connect_app',
            arguments: { url: erp.baseUrl, name: 'acme-erp', repoPath: REPO_SRC_DIR, login: 'headed', verify: true }
          }
        })
      ).result.content[0].text
    );
    assert.equal(adminConnect.ok, true);
    assert.deepEqual(adminConnect.session.principal.roles, ['admin']);
    assert.equal(adminConnect.personalCapabilityGraph.summary.outOfScope, 0);
    assert.ok(adminConnect.personalCapabilityGraph.canAct.some((c) => c.capabilityId === 'orders.refundOrder'));

    // 8. Companion read-back precision: never grab /orders/:id/logs or /orders/:id/invoice instead of /orders/:id!
    const fakeIr = {
      capabilities: [
        { id: 'orders.getOrderLogs', method: 'GET', pathTemplate: '/api/v1/orders/:id/logs', safety: 'READ', pathParams: { id: { required: true } } },
        { id: 'orders.getOrderInvoice', method: 'GET', pathTemplate: '/api/v1/orders/:id/invoice', safety: 'READ', pathParams: { id: { required: true } } },
        { id: 'orders.getOrderDetail', method: 'GET', pathTemplate: '/api/v1/orders/:id', safety: 'READ', pathParams: { id: { required: true } } },
        { id: 'orders.approveOrder', method: 'POST', pathTemplate: '/api/v1/orders/:id/approve', safety: 'WRITE', pathParams: { id: { required: true } } }
      ]
    };
    const picked = findCompanionReadDetailCap(fakeIr, fakeIr.capabilities[3], { id: 'ORD-1001' });
    assert.equal(picked?.detailCap?.id, 'orders.getOrderDetail', 'Must pick exact parent detail endpoint, not /logs or /invoice');
  } finally {
    await erp.close();
    await fs.rm(homeDir, { recursive: true, force: true }).catch(() => {});
  }
});

test('v0.2 Ground-Truth Manual Adapter Reconciliation: dynamic prefixes/unresolved, safety conflict fail-closed, confidence tiers, Gate 1 schema warnings, explicit authHints & multi-gateway apiBaseUrls', async () => {
  const distDir = path.join(INTRANET_PORTAL_DIR, 'dist');
  const groundTruth = JSON.parse(await fs.readFile(path.join(INTRANET_PORTAL_DIR, 'ground-truth.json'), 'utf8'));

  const bundleRes = await analyzeLocalDirectory(distDir, { evidenceTag: 'bundle' });
  const ir = mergeCapabilities(bundleRes.capabilities, {
    baseUrl: 'http://internal-portal.example',
    apiBaseUrls: bundleRes.baseUrls,
    unresolved: bundleRes.unresolved,
    prefixHints: bundleRes.prefixHints,
    staticAuthHints: bundleRes.staticAuthHints,
    bundleHash: bundleRes.bundleHash,
    chunkCount: bundleRes.chunkCount
  });

  // 1. Objective reconciliation against manual adapter ground truth (recall, precision, safety accuracy, conflicts, baseUrls)
  const report = reconcileIrAgainstGroundTruth(ir, groundTruth);
  assert.equal(
    report.passed,
    true,
    `Ground-truth reconciliation failed: ${JSON.stringify(report, null, 2)}`
  );
  assert.equal(report.metrics.recall, 1);
  assert.equal(report.metrics.precision, 1);
  assert.equal(report.metrics.safetyAccuracy, 1);
  assert.equal(report.metrics.falsePositiveCount, 0);

  // 2. P0-1: Static baseURL join + unresolved dynamic-prefix queue (never silently dropped!)
  const healthCap = ir.capabilities.find((c) => c.pathTemplate === '/api/v1/system/health');
  assert.ok(healthCap, 'axios.create({ baseURL: "/api/v1" }) + "/system/health" must join to /api/v1/system/health');

  const resourceQl = ir.unresolved.find((u) => u.rawPath === '/resource-ql');
  assert.ok(resourceQl, 'Dynamic-prefix object literal { path: `/resource-ql?name=i18n_${locale}`, data } must land in ir.unresolved');
  assert.equal(resourceQl.unresolvedPrefix, true);
  assert.match(resourceQl.pathTemplate, /\/resource-ql$/);
  assert.ok('name' in resourceQl.queryParams);
  assert.ok('actions' in resourceQl.bodyParams);
  assert.equal(ir.stats.unresolved, 2);

  // 3. P0-2: Safety evidence & fail-closed GET + write-verb conflict enforcement
  const jwtCap = ir.capabilities.find((c) => c.pathTemplate === '/aiCall/jwtToken');
  assert.equal(jwtCap.safety, 'READ_POST');
  assert.equal(jwtCap.safetyConflict, false);
  assert.equal(jwtCap.safetyEvidence.rule, 'post_token_acquisition');

  const conflictCap = ir.capabilities.find((c) => c.pathTemplate === '/gateway/callingSetAgentInfo');
  assert.equal(conflictCap.method, 'GET', 'Must preserve original HTTP method');
  assert.equal(conflictCap.safety, 'WRITE', 'GET + Set verb must escalate fail-closed to WRITE');
  assert.equal(conflictCap.safetyConflict, true);
  assert.equal(conflictCap.safetyEvidence.rule, 'http_method_verb_conflict');
  assert.ok(conflictCap.safetyEvidence.matchedTokens.includes('set'));

  // Hard code-level block: run_read MUST refuse callingSetAgentInfo!
  const readBlocked = await executeCapability({
    ir,
    capabilityId: conflictCap.id,
    args: { agentId: 'A1', status: 'ready' },
    allowedSafety: 'read'
  });
  assert.equal(readBlocked.ok, false);
  assert.equal(readBlocked.error, 'READ_ONLY_TOOL_VIOLATION');
  assert.equal(readBlocked.blockedBySafetyGate, true);

  // 4. P1-1: Differentiated confidence scores with transparent evidence (NOT constant 0.72!)
  const distinctConfidences = new Set([...ir.capabilities.map((c) => c.confidence), ...ir.unresolved.map((u) => u.confidence)]);
  assert.ok(distinctConfidences.size >= 4, `Expected >=4 distinct confidence levels, got ${[...distinctConfidences]}`);
  const directCallCap = ir.capabilities.find((c) => c.pathTemplate === '/schedule/gateway/tasks/start');
  const wrapperCallCap = ir.capabilities.find((c) => c.pathTemplate === '/common/initial-data');
  const constCap = ir.capabilities.find((c) => c.pathTemplate === '/api/v1/audit/summary');
  assert.ok(directCallCap.confidence > wrapperCallCap.confidence, 'direct-call with params must outrank wrapper-call without params');
  assert.ok(wrapperCallCap.confidence > resourceQl.confidence, 'resolved wrapper-call must outrank unresolved object-literal');
  assert.ok(wrapperCallCap.confidence > constCap.confidence, 'wrapper-call must outrank unused string-constant');
  assert.ok(Array.isArray(directCallCap.confidenceEvidence.factors) && directCallCap.confidenceEvidence.factors.length > 0);

  // 5. P1-2: Schema completeness + Gate 1 warning + Gate 2 human approval notice for body-less write
  const opaqueCap = ir.capabilities.find((c) => c.pathTemplate === '/api/v1/custom/opaqueAction');
  assert.equal(opaqueCap.safetyEvidence.rule, 'unknown_post_default_write');
  assert.equal(opaqueCap.safetyNeedsReview, true);
  assert.equal(opaqueCap.schemaCompleteness, 'none');
  const pf = validatePreFlight(opaqueCap, { rawPayload: 1 });
  assert.equal(pf.passed, true, 'Gate 1 passes with explicit warning per design');
  assert.equal(pf.schemaCompleteness, 'none');
  assert.ok(pf.warnings.some((w) => w.code === 'MISSING_BODY_SCHEMA'));

  // Gate 2 dry-run and OS dialog both surface the MISSING_BODY_SCHEMA warning
  const dryWrite = await executeCapability({
    ir,
    capabilityId: opaqueCap.id,
    args: { rawPayload: 1 },
    confirm: false
  });
  assert.equal(dryWrite.dryRun, true);
  assert.equal(dryWrite.schemaCompleteness, 'none');
  assert.ok(dryWrite.warnings.some((w) => w.code === 'MISSING_BODY_SCHEMA'));

  let dialogWarnings = null;
  const dialogDenied = await executeCapability({
    ir,
    capabilityId: opaqueCap.id,
    args: { rawPayload: 1 },
    approvalMode: 'os-dialog',
    nativeApprovalHandler: async (payload) => {
      dialogWarnings = payload.preFlightWarnings;
      return { approved: false, code: 'APPROVAL_DENIED_BY_HUMAN' };
    }
  });
  assert.equal(dialogDenied.deniedByHuman, true);
  assert.ok(dialogWarnings.some((w) => w.code === 'MISSING_BODY_SCHEMA'));

  // 6. P1-3: Explicit non-empty authHints explaining uncaptured cold scan + static hints + nextSteps
  assert.equal(ir.target.authHints.authCaptured, false);
  assert.ok(ir.target.authHints.reason.length > 10);
  assert.ok(ir.target.authHints.detectedStaticSchemes.includes('cookie'));
  assert.ok(ir.target.authHints.detectedStaticSchemes.includes('x-access-token'));
  assert.ok(ir.target.authHints.detectedTokenKeys.includes('portal_access_token'));
  assert.ok(ir.target.authHints.nextSteps.some((s) => s.includes('--headed')));
  assert.ok(ir.target.authHints.nextSteps.some((s) => s.includes('--attach 9222')));

  // 7. P1-4: Multi-gateway apiBaseUrls aggregation
  assert.ok(ir.target.apiBaseUrls.includes('/api/v1'));
  assert.ok(ir.target.apiBaseUrls.includes('/schedule/gateway'));
  assert.ok(ir.target.apiBaseUrls.includes('/gateway'));

  // 8. Playbook surfaces cold-extraction notice, safetyConflict badge, and unresolved table
  const playbook = renderCapabilitiesPlaybook(ir, { portalName: 'intranet-portal' });
  assert.match(playbook, /Cold Static Extraction Notice/);
  assert.match(playbook, /CONFLICT/);
  assert.match(playbook, /Unresolved Dynamic-Prefix Paths/);
  assert.match(playbook, /\/resource-ql/);
});

test('v0.2 Prefix resolution & authHints edge cases: static wrapper concat, cross-chunk dynamic prefix, and captured authHints secret isolation', () => {
  // Static wrapper prefix resolves { path: `/resource-ql?name=i18n_${locale}`, data } directly into capabilities!
  const staticWrapperCode = `
    function gatewayPost(cfg) {
      return axios({ url: '/portal/api/v1' + cfg.path, method: cfg.method || 'POST', data: cfg.data });
    }
    export function loadI18n(locale) {
      return gatewayPost({ path: \`/resource-ql?name=i18n_\${locale}\`, data: { actions: ['read'] } });
    }
  `;
  const res1 = extractFromCode(staticWrapperCode, 'static-wrapper.js', { evidenceTag: 'bundle' });
  const ir1 = mergeCapabilities(res1.capabilities, {
    apiBaseUrls: res1.baseUrls,
    unresolved: res1.unresolved,
    prefixHints: res1.prefixHints
  });
  const resolvedQl = ir1.capabilities.find((c) => c.pathTemplate === '/portal/api/v1/resource-ql');
  assert.ok(resolvedQl, 'Static wrapper prefix must be prepended to object-literal path');
  assert.equal(resolvedQl.method, 'POST');
  assert.ok('name' in resolvedQl.queryParams);
  assert.ok('actions' in resolvedQl.bodyParams);
  assert.equal(ir1.unresolved.length, 0);

  // Cross-chunk dynamic prefix: chunk A defines wrapper, chunk B only has { path, data }
  const chunkA = `export function callApi(cfg) { return axios({ url: \`/\${window.__PROXY__}/api/v1\${cfg.path}\`, method: 'POST', data: cfg.data }); }`;
  const chunkB = `import { callApi } from './a.js'; export const fetchQl = (loc) => callApi({ path: \`/resource-ql?name=i18n_\${loc}\`, data: { actions: ['x'] } });`;
  const extA = extractFromCode(chunkA, 'a.js', { evidenceTag: 'bundle' });
  const extB = extractFromCode(chunkB, 'b.js', { evidenceTag: 'bundle' });
  const irCross = mergeCapabilities([...extA.capabilities, ...extB.capabilities], {
    apiBaseUrls: [...extA.baseUrls, ...extB.baseUrls],
    unresolved: [...extA.unresolved, ...extB.unresolved],
    prefixHints: [...extA.prefixHints, ...extB.prefixHints]
  });
  assert.equal(irCross.unresolved.length, 1);
  assert.equal(irCross.unresolved[0].rawPath, '/resource-ql');
  assert.equal(irCross.unresolved[0].unresolvedPrefix, true);
  assert.match(irCross.unresolved[0].pathTemplate, /\/api\/v1\/resource-ql$/);

  // Captured authHints exposes schemes & names only, NEVER secret values
  const authHints = buildAuthHints({
    session: {
      cookies: [{ name: 'sid', value: 'SUPER_SECRET_COOKIE_VALUE' }],
      bearerToken: 'SUPER_SECRET_JWT_TOKEN',
      csrfToken: 'SUPER_SECRET_CSRF',
      csrfHeaderName: 'x-csrf-token',
      extraHeaders: { 'x-access-token': 'SUPER_SECRET_HEADER_VALUE' }
    }
  });
  assert.equal(authHints.authCaptured, true);
  assert.ok(authHints.schemes.includes('cookie'));
  assert.ok(authHints.schemes.includes('bearer'));
  assert.ok(authHints.schemes.includes('x-access-token'));
  const serialized = JSON.stringify(authHints);
  assert.ok(!serialized.includes('SUPER_SECRET'));

  // Safety classifier edge cases (incl. RESTful CRUD nouns & upload-token GET)
  assert.equal(classifySafetyDetailed({ method: 'POST', pathTemplate: '/auth/revokeToken' }).safety, 'DANGEROUS_WRITE');
  assert.equal(classifySafetyDetailed({ method: 'POST', pathTemplate: '/users/assignRoles' }).safety, 'DANGEROUS_WRITE');
  assert.equal(classifySafetyDetailed({ method: 'POST', pathTemplate: '/users/roles/query' }).safety, 'READ_POST');
  assert.equal(classifySafetyDetailed({ method: 'POST', pathTemplate: '/system/menu' }).safety, 'WRITE');
  assert.equal(classifySafetyDetailed({ method: 'POST', pathTemplate: '/system/dict/data' }).safety, 'WRITE');
  const uploadTok = classifySafetyDetailed({ method: 'GET', pathTemplate: '/qiniu/upload/token' });
  assert.equal(uploadTok.safety, 'READ');
  assert.equal(uploadTok.safetyConflict, false);
  const getDel = classifySafetyDetailed({ method: 'GET', pathTemplate: '/orders/deleteById' });
  assert.equal(getDel.safety, 'DANGEROUS_WRITE');
  assert.equal(getDel.safetyConflict, true);
});

test('v0.2 EN/ZH auto-locale for native approval dialogs and outcome receipts', () => {
  assert.equal(resolveLocale({ text: 'Approve pending order ORD-1001' }), 'en');
  assert.equal(resolveLocale({ text: '批准待审批订单 ORD-1001' }), 'zh');
  assert.equal(resolveLocale({ locale: 'en', text: '批准订单' }), 'en');
  assert.equal(resolveLocale({ locale: 'zh', text: 'Approve order' }), 'zh');

  const cap = {
    id: 'orders.approveOrder',
    method: 'POST',
    pathTemplate: '/api/v1/orders/:id/approve',
    safety: 'WRITE',
    description: 'Approve pending order'
  };

  const enDialog = formatApprovalDialogText({
    appName: 'acme-erp',
    capability: cap,
    impactSummary: 'Approve order ORD-1001 for Acme Corp',
    beforeSnapshot: { id: 'ORD-1001', status: 'pending', amount: 12400 },
    args: { id: 'ORD-1001', note: 'Verified' },
    preFlightWarnings: [{ code: 'MISSING_BODY_SCHEMA', message: 'Missing schema' }]
  });
  assert.equal(enDialog.locale, 'en');
  assert.equal(enDialog.cancelLabel, 'Cancel');
  assert.equal(enDialog.approveLabel, 'Approve');
  assert.match(enDialog.body, /Action: Approve order ORD-1001/);
  assert.match(enDialog.body, /Schema Notice:/);

  const zhDialog = formatApprovalDialogText({
    appName: 'acme-erp',
    capability: cap,
    impactSummary: '审批通过订单 ORD-1001',
    beforeSnapshot: { id: 'ORD-1001', status: 'pending', amount: 12400 },
    args: { id: 'ORD-1001', note: '已核对' }
  });
  assert.equal(zhDialog.locale, 'zh');
  assert.equal(zhDialog.cancelLabel, '取消');
  assert.equal(zhDialog.approveLabel, '确认办理');
  assert.match(zhDialog.body, /准备办理：审批通过订单 ORD-1001/);
  assert.match(zhDialog.body, /待审批/);
});

test('v0.3 Auth & Prefix Hardening unit checks: SSO transition guard, cross-origin allowlist, storage token extraction, and incremental unresolved closure', () => {
  // 1. SSO / IdP / OAuth / MFA transition guard must never prematurely close login windows
  assert.equal(isAuthTransitionUrl('https://sso.okta.com/oauth/authorize', 'https://erp.corp.com'), true);
  assert.equal(isAuthTransitionUrl('https://erp.corp.com/login', 'https://erp.corp.com'), true);
  assert.equal(isAuthTransitionUrl('https://erp.corp.com/oauth/callback?code=123', 'https://erp.corp.com'), true);
  assert.equal(isAuthTransitionUrl('https://erp.corp.com/#/mfa', 'https://erp.corp.com'), true);
  assert.equal(isAuthTransitionUrl('https://erp.corp.com/dashboard', 'https://erp.corp.com'), false);
  assert.equal(isAuthTransitionUrl('http://127.0.0.1:4180/', 'http://127.0.0.1:4180'), false);

  // 2. Cross-origin sibling gateway allowlist (allows api.corp.com, blocks analytics/CDN telemetry)
  assert.equal(isAllowedApiOrigin('https://api.corp.example', 'https://admin.corp.example'), true);
  assert.equal(isAllowedApiOrigin('https://gateway.corp.com.cn', 'https://portal.corp.com.cn'), true);
  assert.equal(isAllowedApiOrigin('https://www.google-analytics.com', 'https://admin.corp.example'), false);
  assert.equal(isAllowedApiOrigin('https://sentry.io', 'https://admin.corp.example', { allowCrossOrigin: true }), false);
  assert.equal(isAllowedApiOrigin('http://127.0.0.1:9999', 'http://127.0.0.1:4180', { allowedApiOrigins: ['http://127.0.0.1:9999'] }), true);

  // 3. Storage token extraction (JWT, Pinia/Vuex JSON store, custom staticAuthHints token key)
  const sampleJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.abcdef123456';
  const tokRes = extractStorageTokens(
    [
      { storage: 'localStorage', key: 'vben_auth_store', value: JSON.stringify({ accessToken: sampleJwt, theme: 'dark' }) },
      { storage: 'sessionStorage', key: 'portal_custom_tok', value: 'custom_secret_token_9999' }
    ],
    ['portal_custom_tok']
  );
  assert.equal(tokRes.bearerToken, sampleJwt);
  assert.equal(tokRes.extraTokens.portal_custom_tok, 'custom_secret_token_9999');
  assert.ok(tokRes.tokenKeys.includes('localStorage:vben_auth_store'));
  assert.ok(tokRes.tokenKeys.includes('sessionStorage:portal_custom_tok'));

  // 4. Incremental unresolved dynamic-prefix resolution + sibling cascade
  const coldIr = mergeCapabilities(
    [
      {
        method: 'POST',
        rawPath: '/resource-ql',
        pathTemplate: '/:gw/api/v1/resource-ql',
        prefixTemplate: '/:gw/api/v1',
        unresolvedPrefix: true,
        queryParams: { name: { type: 'string', required: false } },
        bodyParams: { actions: { type: 'array', required: false } },
        evidence: ['bundle']
      },
      {
        method: 'POST',
        rawPath: '/standalone-ql',
        pathTemplate: '/:gw/api/v1/standalone-ql',
        prefixTemplate: '/:gw/api/v1',
        unresolvedPrefix: true,
        queryParams: { scope: { type: 'string', required: false } },
        bodyParams: { query: { type: 'string', required: false } },
        evidence: ['bundle']
      }
    ],
    { baseUrl: 'https://portal.corp.example' }
  );
  assert.equal(coldIr.unresolved.length, 2);

  // One runtime capture of /prod-gw/api/v1/resource-ql resolves BOTH direct + sibling cascade!
  const healedIr = resolveUnresolvedWithRuntimeTraffic(coldIr, [
    { method: 'POST', url: '/prod-gw/api/v1/resource-ql', evidence: ['runtime'] }
  ]);
  assert.equal(healedIr.unresolved.length, 0);
  assert.equal(healedIr.stats.resolvedFromUnresolved, 2);
  assert.equal(healedIr.target.resolvedPrefixes['/:gw/api/v1'], '/prod-gw/api/v1');
  const directCap = healedIr.capabilities.find((c) => c.pathTemplate === '/prod-gw/api/v1/resource-ql');
  const cascadeCap = healedIr.capabilities.find((c) => c.pathTemplate === '/prod-gw/api/v1/standalone-ql');
  assert.ok(directCap && 'actions' in directCap.bodyParams && 'name' in directCap.queryParams);
  assert.equal(directCap.resolvedFromUnresolved.source, 'runtime-direct');
  assert.ok(cascadeCap && 'query' in cascadeCap.bodyParams && 'scope' in cascadeCap.queryParams);
  assert.equal(cascadeCap.resolvedFromUnresolved.source, 'runtime-prefix-cascade');

  // RuoYi real-world catch: GET /monitor/logininfor/unlock/:id must escalate fail-closed!
  const unlockSafety = classifySafetyDetailed({ method: 'GET', pathTemplate: '/monitor/logininfor/unlock/:id' });
  assert.equal(unlockSafety.safety, 'WRITE');
  assert.equal(unlockSafety.safetyConflict, true);
});

test('v0.3 End-to-End Heterogeneous Enterprise Portal: multi-hop SSO+MFA, localStorage JWT, cross-origin API gateway, runtime unresolved closure, form-urlencoded, multipart upload, CSV export, Tier-2 pooled auto-fallback & domain-agnostic BM25 routing', async () => {
  const portal = await startHeterogeneousPortalFixture();
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-v03-'));
  const pool = createPageFetchPool({ idleTtlMs: 30000 });

  try {
    // 1. Cold static bundle analysis discovers dynamic-prefix unresolved paths + form-urlencoded + multipart contentType + API origin
    const bundleRes = await analyzeLiveUrl(portal.appOrigin, { allowCrossOrigin: true });
    const coldIr = mergeCapabilities(bundleRes.capabilities, {
      baseUrl: portal.appOrigin,
      apiBaseUrls: bundleRes.baseUrls,
      unresolved: bundleRes.unresolved,
      prefixHints: bundleRes.prefixHints,
      staticAuthHints: bundleRes.staticAuthHints,
      bundleHash: bundleRes.bundleHash,
      chunkCount: bundleRes.chunkCount
    });
    assert.ok(coldIr.unresolved.length >= 2, `Expected >=2 unresolved dynamic-prefix paths, got ${coldIr.unresolved.length}`);
    const escalateCold = coldIr.capabilities.find((c) => c.pathTemplate === '/legacy/tickets/escalate');
    const uploadCold = coldIr.capabilities.find((c) => c.pathTemplate === '/api/v1/attachments/upload');
    assert.equal(escalateCold?.contentType, 'application/x-www-form-urlencoded');
    assert.equal(uploadCold?.contentType, 'multipart/form-data');

    // 2. Multi-hop SSO + MFA CDP capture: app(/login) -> idp(/oauth/authorize + intermediate cookie) -> idp(/mfa) -> app(/oauth/callback sets localStorage JWT) -> app(/dashboard fires cross-origin API)
    const captured = await captureSessionViaCdp(`${portal.appOrigin}/login`, {
      autoDetectAuth: true,
      apiBaseUrls: [portal.apiOrigin],
      tokenKeys: bundleRes.staticAuthHints?.detectedTokenKeys || [],
      settleMs: 500,
      async interact(browser) {
        // Step 1: Click SSO button -> navigates to separate IdP origin
        await browser.evaluate(`document.getElementById('btn-sso').click()`);
        await new Promise((r) => setTimeout(r, 450));
        // Step 2: Confirm we are on IdP origin and click MFA link (despite intermediate sso_state cookie!)
        await browser.evaluate(`document.getElementById('go-mfa')?.click()`);
        await new Promise((r) => setTimeout(r, 450));
        // Step 3: Verify OTP on IdP -> redirects back to /oauth/callback -> /dashboard
        await browser.evaluate(`document.getElementById('btn-mfa-ok')?.click()`);
      }
    });

    assert.equal(captured.session.bearerToken, portal.validJwt, 'Must extract JWT from localStorage/runtime after full SSO+MFA chain');
    assert.ok(captured.session.apiOrigins?.includes(portal.apiOrigin), 'Must record cross-origin API gateway origin');
    assert.ok(captured.session.storageTokenKeys?.some((k) => k.includes('portal_access_token')));

    // 3. Runtime capture automatically resolves BOTH unresolved dynamic-prefix paths (/resource-ql direct + /standalone-ql cascade)!
    const ir = mergeCapabilities([...bundleRes.capabilities, ...captured.runtimeCandidates], {
      baseUrl: portal.appOrigin,
      apiBaseUrls: [...new Set([...bundleRes.baseUrls, portal.apiOrigin])],
      unresolved: bundleRes.unresolved,
      prefixHints: bundleRes.prefixHints,
      staticAuthHints: bundleRes.staticAuthHints,
      session: captured.session,
      bundleHash: bundleRes.bundleHash,
      chunkCount: bundleRes.chunkCount
    });
    assert.equal(ir.unresolved.length, 0, 'Runtime traffic must close unresolved dynamic-prefix paths via direct + cascade');
    const standaloneCap = ir.capabilities.find((c) => c.pathTemplate === '/prod-gw/api/v1/standalone-ql');
    assert.ok(standaloneCap, 'Sibling unresolved path /standalone-ql must cascade-resolve automatically');

    // Execute cascade-resolved capability over pure HTTP against cross-origin API gateway!
    const qlRes = await executeCapability({
      ir,
      capabilityId: standaloneCap.id,
      args: { scope: 'billing', query: 'status=open' },
      session: captured.session,
      confirm: true
    });
    assert.equal(qlRes.ok, true);
    assert.equal(qlRes.data.scope, 'billing');
    assert.equal(qlRes.data.matched, 4);

    // 4. Legacy application/x-www-form-urlencoded execution
    const escalateCap = ir.capabilities.find((c) => c.pathTemplate === '/legacy/tickets/escalate');
    const escRes = await executeCapability({
      ir,
      capabilityId: escalateCap.id,
      args: { ticketId: 'TKT-801', level: 'P0' },
      session: captured.session,
      confirm: true
    });
    assert.equal(escRes.ok, true);
    assert.equal(escRes.data.ticket.ticketId, 'TKT-801');
    assert.equal(escRes.data.ticket.level, 'P0');
    assert.equal(portal.escalatedTickets.length, 1);

    // 5. Multipart/form-data file upload from disk
    const attachFile = path.join(tmpDir, 'evidence.txt');
    await fs.writeFile(attachFile, 'ATTACHMENT_HELLO_WORLD', 'utf8');
    const uploadCap = ir.capabilities.find((c) => c.pathTemplate === '/api/v1/attachments/upload');
    const upRes = await executeCapability({
      ir,
      capabilityId: uploadCap.id,
      args: { ticketId: 'TKT-801', file: { filePath: attachFile, mimeType: 'text/plain' } },
      session: captured.session,
      confirm: true
    });
    assert.equal(upRes.ok, true);
    assert.equal(upRes.data.uploaded, true);
    assert.equal(upRes.data.filename, 'evidence.txt');
    assert.equal(upRes.data.containsPayload, true);

    // 6. Binary / CSV attachment export with safe metadata + disk save (no raw binary dump!)
    const csvCap = ir.capabilities.find((c) => c.pathTemplate === '/api/v1/reports/compliance.csv');
    const savedCsv = path.join(tmpDir, 'out.csv');
    const csvRes = await executeCapability({
      ir,
      capabilityId: csvCap.id,
      args: { __saveToPath: savedCsv },
      session: captured.session
    });
    assert.equal(csvRes.ok, true);
    assert.equal(csvRes.data.binary, true);
    assert.equal(csvRes.data.filename, 'compliance-q3.csv');
    assert.match(csvRes.data.textPreview, /TKT-801,alice,open/);
    assert.equal(await fs.readFile(savedCsv, 'utf8'), 'ticketId,owner,status\nTKT-801,alice,open\nTKT-802,bob,closed\n');

    // 7. Frontend-signed endpoint: pure-HTTP hits 403 x-sign -> auto-falls back to pooled Tier-2 page-fetch via window.__WEBGRAFT_REQUEST__!
    const dispatchCap = ir.capabilities.find((c) => c.pathTemplate === '/api/v1/secure/dispatch');
    assert.equal(dispatchCap.mode, 'pure-http');
    const signedRes1 = await executeCapability({
      ir,
      capabilityId: dispatchCap.id,
      args: { callee: '13800138000', templateId: 'TPL-9' },
      session: captured.session,
      confirm: true,
      autoFallbackToPageFetch: true,
      pageFetchPool: pool
    });
    assert.equal(signedRes1.ok, true, `Signed Tier-2 auto-fallback failed: ${JSON.stringify(signedRes1)}`);
    assert.equal(signedRes1.healed?.type, 'TIER2_PAGE_FETCH_FALLBACK');
    assert.equal(signedRes1.healed?.usedPageHook, true);
    assert.equal(signedRes1.data.signed, true);
    assert.equal(dispatchCap.mode, 'page-fetch', 'Successful Tier-2 fallback should promote capability mode');

    // Second call reuses the warm pooled browser context without cold-launching Chrome!
    const signedRes2 = await executeCapability({
      ir,
      capabilityId: dispatchCap.id,
      args: { callee: '13900139000', templateId: 'TPL-10' },
      session: captured.session,
      confirm: true,
      pageFetchPool: pool
    });
    assert.equal(signedRes2.ok, true);
    assert.equal(portal.dispatches.length, 2);
    assert.equal(pool.size(), 1);

    // 8. Domain-agnostic BM25 intent routing + generic param extraction + compact LLM index fallback
    const mDispatch = matchUserIntent(ir, '给 13800138000 发起一条外呼 templateId=TPL-9');
    assert.equal(mDispatch.recommended?.capabilityId, dispatchCap.id);
    assert.equal(mDispatch.recommended?.suggestedArgs?.callee, '13800138000');
    assert.equal(mDispatch.recommended?.suggestedArgs?.templateId, 'TPL-9');

    const mEscalate = matchUserIntent(ir, 'Escalate incident ticket TKT-801 level=P0');
    assert.equal(mEscalate.recommended?.capabilityId, escalateCap.id);
    assert.equal(mEscalate.recommended?.suggestedArgs?.ticketId, 'TKT-801');
    assert.equal(mEscalate.recommended?.suggestedArgs?.level, 'P0');

    const mObscure = matchUserIntent(ir, '把风控异常单推给外部引擎');
    assert.ok(Array.isArray(mObscure.compactIndex) && mObscure.compactIndex.length === 1, 'Low-confidence/unknown phrasing must surface compactIndex for host LLM');
    const compactIdx = buildCompactCapabilityIndex(ir);
    assert.ok(Object.keys(compactIdx[0].domains).length >= 3);
  } finally {
    await pool.closeAll();
    await portal.close();
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
});

test('v0.4 Portal-A Intranet Field Regressions: P0 write-intent isolation, BM25=0 ambiguity guard, ACF /home principal, anchored unresolved cascade, safe BLOCKED_PERMISSION alternatives & runtime protocol metadata', () => {
  // 1. Build an IR modeling Portal-A (lowcode shell + account.envs + common.auth_support-envs + merchants.get + home.get + svcX capabilities)
  const portalAIr = mergeCapabilities(
    [
      { method: 'GET', url: '/api/v1/account/envs', evidence: ['bundle'] },
      { method: 'GET', url: '/api/v1/common/auth/support-envs', evidence: ['bundle'] },
      { method: 'GET', url: '/api/v1/home', evidence: ['bundle', 'runtime'], responseContentType: 'application/json' },
      { method: 'GET', url: '/api/v1/merchants', evidence: ['bundle'] },
      { method: 'GET', url: '/svcx/task', evidence: ['bundle'] },
      { method: 'GET', url: '/svcx/task/detail/:id', evidence: ['bundle'] },
      { method: 'DELETE', url: '/svcx/call/:id', evidence: ['bundle'] },
      { method: 'POST', url: '/svcx/task/pause', evidence: ['bundle'] },
      {
        method: 'POST',
        url: '/api/v1/svcz/sign',
        contentType: 'application/json',
        requiresCsrf: true,
        signingHeaders: ['x-sign', 'x-nonce'],
        requiresBrowserContext: true,
        evidence: ['bundle', 'runtime']
      },
      {
        method: 'POST',
        rawPath: '/api/v1/account/token',
        pathTemplate: '/:param0/api/v1/account/token',
        prefixTemplate: '/:param0',
        unresolvedPrefix: true,
        evidence: ['bundle']
      }
    ],
    { baseUrl: 'https://portal-a.internal' }
  );

  // Mark svcx.task.get as FORBIDDEN (mirroring Portal-A verify output)
  const svcXTask = portalAIr.capabilities.find((c) => c.pathTemplate === '/svcx/task');
  svcXTask.readiness = 'FORBIDDEN';

  // P1-3: ACF GET /api/v1/home principal extraction (data.user + data.system + authorized_menu)
  const principal = extractPrincipalFromPayload('/api/v1/home', {
    code: 0,
    data: {
      user: {
        userName: 'ops_user_a',
        merchantCode: 'M001',
        isSuper: false,
        permissionLevel: 2
      },
      system: [
        { code: 'svcx', name: '智能外呼任务中心' },
        { code: 'crm', name: '客户管理后台' }
      ],
      authorized_menu: ['商户机构树', '环境配置', '智能外呼']
    }
  });
  assert.equal(principal.username, 'ops_user_a');
  assert.equal(principal.merchantCode, 'M001');
  assert.equal(principal.permissionLevel, 2);
  assert.equal(principal.systems.length, 2);
  assert.ok(principal.menus.includes('商户机构树'));
  applyPersonalScopeToIr(portalAIr, principal);
  assert.equal(portalAIr.personalProfile.username, 'ops_user_a');
  assert.ok(portalAIr.businessGlossary.includes('智能外呼任务中心'));

  // P0 CRITICAL: "重置用户密码" when NO password write endpoint exists MUST NEVER route to READ (account.envs) or return CAN_COMPLETE_NOW!
  const resetPwd = matchUserIntent(portalAIr, '重置用户密码');
  assert.equal(resetPwd.writeIntentDetected, true);
  assert.equal(resetPwd.recommended, null, 'Write intent with no matching write capability must NEVER fall back to READ');
  assert.equal(resetPwd.feasibility.verdict, 'AMBIGUOUS_WRITE_INTENT');
  assert.equal(resetPwd.feasibility.canComplete, false);
  assert.ok(Array.isArray(resetPwd.compactIndex) && resetPwd.compactIndex.length === 1);

  // P0b: When common.pwd (WRITE) DOES exist on an authenticated IR, "修改 common 密码" and "重置用户密码" MUST route to WRITE with NEEDS_CONFIRMATION!
  const withPwdIr = mergeCapabilities(
    [...portalAIr.capabilities.map((c) => ({ ...c, url: c.pathTemplate })), { method: 'POST', url: '/api/v1/common/pwd', evidence: ['bundle'] }],
    { baseUrl: 'https://portal-a.internal', session: { cookies: [{ name: 'sid', value: 'ok' }], principal: portalAIr.personalProfile } }
  );
  const modPwd = matchUserIntent(withPwdIr, '修改 common 密码');
  assert.equal(modPwd.recommended?.pathTemplate, '/api/v1/common/pwd');
  assert.equal(modPwd.feasibility.verdict, 'NEEDS_CONFIRMATION');
  const resetPwdWithCap = matchUserIntent(withPwdIr, '重置用户密码');
  assert.equal(resetPwdWithCap.recommended?.pathTemplate, '/api/v1/common/pwd');
  assert.equal(resetPwdWithCap.feasibility.verdict, 'NEEDS_CONFIRMATION');

  // P1-1: Business vocabulary routing accuracy on Portal-A queries
  const envsMatch = matchUserIntent(portalAIr, '查一下测试和预发布环境');
  assert.equal(envsMatch.recommended?.pathTemplate, '/api/v1/common/auth/support-envs', 'Must hit support-envs, not account.envs');

  const orgTreeMatch = matchUserIntent(portalAIr, '查询机构树');
  assert.equal(orgTreeMatch.recommended?.pathTemplate, '/api/v1/merchants', 'Must hit merchants, not home.get');

  const portalsMatch = matchUserIntent(portalAIr, '看一下当前账号能进哪些后台');
  assert.equal(portalsMatch.recommended?.pathTemplate, '/api/v1/home', 'Must hit home.get for accessible portals');

  // P1-2: Zero-specificity / BM25=0 unknown query MUST NOT award +16 READ bonus to random GET endpoints!
  const unknownQuery = matchUserIntent(portalAIr, '查一下量子纠缠系数');
  assert.equal(unknownQuery.recommended, null, 'BM25=0 generic query must never return a random GET as CAN_COMPLETE_NOW');
  assert.notEqual(unknownQuery.feasibility.verdict, 'CAN_COMPLETE_NOW');
  assert.ok(Array.isArray(unknownQuery.compactIndex));

  // P2-5: BLOCKED_PERMISSION unblockOptions.nextMoves MUST NEVER suggest DANGEROUS_WRITE (delete) as "可以直接办理"!
  const blockedSvcX = matchUserIntent(portalAIr, '把 svcx 的任务列表拉出来');
  assert.equal(blockedSvcX.feasibility.verdict, 'BLOCKED_PERMISSION');
  const movesText = (blockedSvcX.feasibility.unblockOptions?.nextMoves || []).join('\n');
  assert.ok(!/直接办理.*删除/.test(movesText), `BLOCKED_PERMISSION must never tell user to "直接办理 删除": ${movesText}`);
  assert.ok(
    !(blockedSvcX.feasibility.unblockOptions?.alternativesInScope || []).some((a) => /delete/i.test(a.capabilityId)),
    'DANGEROUS_WRITE must be excluded from alternativesInScope'
  );

  // P1-4: Anchored unresolved cascade: POST /:param0/api/v1/account/token resolves cleanly once runtime observes /sys-a-proxy/api/v1/acf/public/config!
  assert.equal(portalAIr.unresolved.length, 1);
  const cascaded = resolveUnresolvedWithRuntimeTraffic(portalAIr, [
    { method: 'GET', url: '/sys-a-proxy/api/v1/acf/public/config', evidence: ['runtime'] },
    { method: 'GET', url: '/api/v1/home', evidence: ['runtime'] },
    { method: 'GET', url: '/schedule/gateway/gw-svc/api/v1/b/three/areacode', evidence: ['runtime'] }
  ]);
  assert.equal(cascaded.unresolved.length, 0, 'Anchored /:param0/api/v1 template must resolve unambiguously from /sys-a-proxy/api/v1/...');
  const resolvedAccTok = cascaded.capabilities.find((c) => c.pathTemplate === '/sys-a-proxy/api/v1/account/token');
  assert.ok(resolvedAccTok, 'Must promote POST /sys-a-proxy/api/v1/account/token');
  assert.equal(resolvedAccTok.resolvedFromUnresolved.source, 'runtime-prefix-cascade');

  // P2-6: Protocol metadata preserved cleanly in IR (contentType, responseContentType, requiresCsrf, signingHeaders, requiresBrowserContext)
  const signCap = portalAIr.capabilities.find((c) => c.pathTemplate === '/api/v1/svcz/sign');
  assert.equal(signCap.contentType, 'application/json');
  assert.equal(signCap.requiresCsrf, true);
  assert.deepEqual(signCap.signingHeaders, ['x-sign', 'x-nonce']);
  assert.equal(signCap.requiresBrowserContext, true);

  // Static AST recall polish: minified 1-char API constant map + object literal with headers/actions
  const minifiedLowcode = `
    const e = { login: '/api/v1/user/login', health: '/api/v1/system/ping' };
    export function loadI18n() { return n({ path: '/resource-ql?name=i18n_zh', actions: ['read'], headers: { 'x-app': '1' } }); }
  `;
  const astRes = extractFromCode(minifiedLowcode, 'lowcode-chunk.js', { evidenceTag: 'bundle' });
  assert.ok(astRes.capabilities.some((c) => c.url === '/api/v1/user/login'), 'Minified 1-char API map must extract /api/v1/user/login');
  assert.ok(
    astRes.capabilities.some((c) => c.url.startsWith('/resource-ql')) || astRes.unresolved.some((u) => u.rawPath.startsWith('/resource-ql')),
    'Lowcode { path: "/resource-ql?...", actions, headers } must not be dropped'
  );
});

test('v0.5 Zero-race iframe capture, runtime dynamic Script AST harvesting (lowcode-assets), multi-entry extraUrls, anchored cascade closure & verify_pay_pwd vs common.pwd semantic precision', async () => {
  const http = await import('node:http');
  const listen = (srv) =>
    new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${srv.address().port}`)));

  // Separate OSS login origin (models {oss-login} hosting /api/v1/user/login outside portal shell chunks)
  const ossServer = http.createServer((req, res) => {
    if (req.url === '/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<!doctype html><html><head><script src="/oss-login.js"></script></head><body>OSS Login</body></html>');
      return;
    }
    if (req.url === '/oss-login.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`export function ossLogin(username, password) { return fetch('/api/v1/user/login', { method: 'POST', body: JSON.stringify({ username, password }) }); }`);
      return;
    }
    res.writeHead(404);
    res.end();
  });

  // Lowcode shell portal with child iframe firing immediate /space-proxy XHR + lazy lowcode-assets script
  const shellServer = http.createServer((req, res) => {
    if (req.url === '/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<!doctype html><html><head><script src="/shell.js"></script></head><body>
        <h1>Lowcode Portal Shell</h1>
        <iframe id="subapp" src="/subapp/space"></iframe>
      </body></html>`);
      return;
    }
    if (req.url === '/shell.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`
        export function fetchHome() { return fetch('/api/v1/home'); }
        export function fetchAccountToken(sys) { return fetch('/' + sys + '/api/v1/account/token', { method: 'POST', body: JSON.stringify({ scope: 'default' }) }); }
      `);
      return;
    }
    if (req.url === '/subapp/space') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<!doctype html><html><body>
        <script>
          // Fire immediately on iframe mount (tests zero-race waitForDebuggerOnStart capture!)
          fetch('/space-proxy/api/v1/acf/public/config').catch(() => {});
          // Dynamically inject lowcode sub-app bundle NOT referenced in shell HTML
          const s = document.createElement('script');
          s.src = '/lowcode-assets/space-subapp.js';
          document.body.appendChild(s);
        </script>
      </body></html>`);
      return;
    }
    if (req.url === '/lowcode-assets/space-subapp.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`
        export function loadSpaceResources(locale) {
          return fetch('/space-proxy/api/v1/resource-ql?name=i18n_' + locale, { method: 'POST', body: JSON.stringify({ actions: ['read'] }) });
        }
        export function saveAreacode(code, region) {
          return fetch('/space-proxy/api/v1/areacode/save', { method: 'POST', body: JSON.stringify({ code, region }) });
        }
      `);
      return;
    }
    if (req.url === '/space-proxy/api/v1/acf/public/config') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, system: 'space', env: 'test' }));
      return;
    }
    if (req.url === '/api/v1/home') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, data: { user: { userName: 'tester_v05', permissionLevel: 3 }, system: [{ code: 'space', name: '空间地址码' }] } }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  const [ossOrigin, shellOrigin] = await Promise.all([listen(ossServer), listen(shellServer)]);
  const homeDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-v05-'));

  try {
    // 1. Cold static scan of shell only sees /api/v1/home + unresolved /:sys/api/v1/account/token (NOT /lowcode-assets/space-subapp.js!)
    const coldBundle = await analyzeLiveUrl(shellOrigin);
    assert.ok(!coldBundle.capabilities.some((c) => c.url.includes('areacode/save')), 'Lazy lowcode-assets chunk is invisible to cold shell scan');

    // 2. Live CDP capture catches BOTH immediate iframe XHR (/space-proxy/api/v1/acf/public/config) AND dynamically loaded lowcode-assets/space-subapp.js AST!
    const cap = await captureSessionViaCdp(shellOrigin, {
      settleMs: 700,
      async interact() {
        await new Promise((r) => setTimeout(r, 700));
      }
    });
    assert.ok(
      cap.runtimeCandidates.some((c) => c.url === '/space-proxy/api/v1/acf/public/config'),
      'Zero-race iframe attach must capture immediate /space-proxy XHR from child iframe'
    );
    assert.ok(cap.runtimeScriptCount >= 1, `Expected >=1 harvested runtime scripts, got ${cap.runtimeScriptCount}`);
    assert.ok(
      cap.runtimeScriptCandidates.some((c) => c.url.includes('/space-proxy/api/v1/resource-ql')),
      'Runtime Script AST harvesting must recover /resource-ql from lazy lowcode-assets chunk'
    );
    assert.ok(
      cap.runtimeScriptCandidates.some((c) => c.url === '/space-proxy/api/v1/areacode/save'),
      'Runtime Script AST harvesting must recover unclicked write APIs from lazy lowcode-assets chunk'
    );

    // 3. Merging runtime + script candidates triggers anchored cascade on /:sys/api/v1/account/token -> /space-proxy/api/v1/account/token!
    const mergedIr = mergeCapabilities(
      [...coldBundle.capabilities, ...cap.runtimeCandidates, ...cap.runtimeScriptCandidates],
      {
        baseUrl: shellOrigin,
        apiBaseUrls: [...coldBundle.baseUrls, ...cap.runtimeScriptBaseUrls],
        unresolved: [...coldBundle.unresolved, ...cap.runtimeScriptUnresolved],
        prefixHints: [...coldBundle.prefixHints, ...cap.runtimeScriptPrefixHints],
        session: cap.session
      }
    );
    assert.equal(mergedIr.unresolved.length, 0, 'Iframe /space-proxy/api/v1/... traffic must cascade-resolve account/token');
    assert.ok(
      mergedIr.capabilities.some((c) => c.pathTemplate === '/space-proxy/api/v1/account/token'),
      'Promoted /space-proxy/api/v1/account/token must appear in capabilities'
    );

    // 4. MCP connect_app with extraUrls scans separate OSS origin (/api/v1/user/login) alongside shell!
    const mcp = createMcpHandler({ homeDir });
    const conn = JSON.parse(
      (
        await mcp.handleRequest({
          id: 1,
          method: 'tools/call',
          params: {
            name: 'connect_app',
            arguments: { url: shellOrigin, extraUrls: [ossOrigin], name: 'portal-a-v05', login: 'none', verify: false }
          }
        })
      ).result.content[0].text
    );
    assert.equal(conn.ok, true);
    const descLogin = JSON.parse(
      (
        await mcp.handleRequest({
          id: 2,
          method: 'tools/call',
          params: { name: 'describe_capability', arguments: { appId: 'portal-a-v05', capabilityId: 'user.ossLogin' } }
        })
      ).result.content[0].text
    );
    assert.equal(descLogin.pathTemplate, '/api/v1/user/login');
    assert.equal(descLogin.origin, ossOrigin);
    await mcp.close();

    // 5. Semantic precision: "重置用户密码" MUST rank common.pwd ABOVE gateway.ums_ums_user_verify_pay_pwd, while "校验支付密码" ranks verify_pay_pwd #1!
    const pwdIr = mergeCapabilities(
      [
        { method: 'POST', url: '/gateway/ums/ums/user/verify_pay_pwd', evidence: ['bundle'] },
        { method: 'POST', url: '/api/v1/common/pwd', evidence: ['bundle'] },
        { method: 'GET', url: '/api/v1/account/envs', evidence: ['bundle'] }
      ],
      { baseUrl: 'https://portal-a.internal', session: { cookies: [{ name: 'sid', value: 'ok' }] } }
    );
    const resetMatch = matchUserIntent(pwdIr, '重置用户密码');
    assert.equal(resetMatch.recommended?.pathTemplate, '/api/v1/common/pwd', 'Reset user password must rank common.pwd #1 above verify_pay_pwd');
    assert.equal(resetMatch.feasibility.verdict, 'NEEDS_CONFIRMATION');

    const verifyPayMatch = matchUserIntent(pwdIr, '校验支付密码');
    assert.equal(verifyPayMatch.recommended?.pathTemplate, '/gateway/ums/ums/user/verify_pay_pwd', 'Verify payment password must rank verify_pay_pwd #1');
  } finally {
    await Promise.all([
      new Promise((r) => shellServer.close(r)),
      new Promise((r) => ossServer.close(r)),
      fs.rm(homeDir, { recursive: true, force: true }).catch(() => {})
    ]);
  }
});

test('v0.5.1 Regressions: uncompressed >5MB CDP WS + abrupt 1006 rejection, qiankun Fetch umi.js AST harvesting, lowcode page-schema dataSource & Rsbuild ternary/single-entry chunk discovery', async () => {
  const crypto = await import('node:crypto');
  const http = await import('node:http');
  const listen = (srv) =>
    new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${srv.address().port}`)));

  // 1. Raw WS server verifying NO permessage-deflate header, >5MB frame delivery, and immediate pending rejection on abrupt 1006 TCP drop
  let sawExtensionsHeader = null;
  let serverSocket = null;
  const encodeServerTextFrame = (text) => {
    const payload = Buffer.from(text, 'utf8');
    let header;
    if (payload.length < 126) {
      header = Buffer.from([0x81, payload.length]);
    } else if (payload.length <= 0xffff) {
      header = Buffer.alloc(4);
      header[0] = 0x81;
      header[1] = 126;
      header.writeUInt16BE(payload.length, 2);
    } else {
      header = Buffer.alloc(10);
      header[0] = 0x81;
      header[1] = 127;
      header.writeBigUInt64BE(BigInt(payload.length), 2);
    }
    return Buffer.concat([header, payload]);
  };

  const wsServer = http.createServer();
  wsServer.on('upgrade', (req, socket) => {
    serverSocket = socket;
    sawExtensionsHeader = req.headers['sec-websocket-extensions'] || '';
    const key = req.headers['sec-websocket-key'];
    const accept = crypto
      .createHash('sha1')
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64');
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`
    );

    let msgCount = 0;
    let buf = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 6) {
        const masked = (buf[1] & 0x80) !== 0;
        let len = buf[1] & 0x7f;
        let pos = 2;
        if (len === 126) {
          if (buf.length < 4) break;
          len = buf.readUInt16BE(2);
          pos = 4;
        }
        const maskLen = masked ? 4 : 0;
        if (buf.length < pos + maskLen + len) break;
        const maskKey = masked ? buf.subarray(pos, pos + 4) : null;
        pos += maskLen;
        const out = Buffer.alloc(len);
        for (let i = 0; i < len; i++) out[i] = maskKey ? buf[pos + i] ^ maskKey[i & 3] : buf[pos + i];
        buf = buf.subarray(pos + len);
        const reqMsg = JSON.parse(out.toString('utf8'));
        msgCount += 1;
        if (msgCount === 1) {
          // Respond with a >5MB JSON payload (would blow Node 24/25/26 Undici 4MB permessage-deflate cap)
          const bigBody = 'x'.repeat(5_400_000);
          socket.write(encodeServerTextFrame(JSON.stringify({ id: reqMsg.id, result: { body: bigBody } })));
        } else {
          // Simulate abrupt Chrome crash / TCP drop -> 1006 Abnormal Closure
          socket.destroy();
        }
      }
    });
  });

  const wsHttpUrl = await listen(wsServer);
  const wsUrl = wsHttpUrl.replace(/^http:/, 'ws:');

  try {
    const rawWs = await connectRawWebSocket(wsUrl);
    assert.equal(sawExtensionsHeader, '', 'Local CDP WS must not negotiate permessage-deflate');
    const cdp = new CdpConnection(rawWs);
    const bigRes = await cdp.send('Network.getResponseBody', { requestId: 'big-1' });
    assert.equal(bigRes.body.length, 5_400_000, 'Uncompressed local CDP WS must handle >5MB frames cleanly');

    // Second request triggers abrupt TCP destroy (1006): pending promise MUST reject immediately, never hang!
    await assert.rejects(
      () => cdp.send('Runtime.evaluate', { expression: '1+1' }),
      /CDP WebSocket closed \(code=1006/,
      'Abrupt WS 1006 must reject pending CDP promises instead of hanging/silent exit 0'
    );
    assert.equal(cdp.closed, true);
    assert.equal(cdp.closeInfo.code, 1006);
    await assert.rejects(
      () => cdp.send('Network.getCookies'),
      /CDP WebSocket closed/,
      'Subsequent CDP sends on a closed connection must fail fast'
    );
  } finally {
    serverSocket?.destroy();
    await new Promise((r) => wsServer.close(r));
  }

  // 2. Real Chrome E2E: qiankun Fetch-loaded >5MB umi.js + umi.css + /space-proxy/ HTML shell + lowcode page-schema dataSource.list
  const bigUmiPadding = `/*${'u'.repeat(5_300_000)}*/\n`;
  const bigUmiBundle = `${bigUmiPadding}
    export function listSpaceAddresses(city) { return fetch('/space-proxy/api/v1/address/list?city=' + city); }
    export function saveSpaceAddress(code, name) { return fetch('/space-proxy/api/v1/address/save', { method: 'POST', body: JSON.stringify({ code, name }) }); }
  `;

  const qiankunServer = http.createServer((req, res) => {
    if (req.url === '/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<!doctype html><html><body>
        <h1>Qiankun + Lowcode Portal</h1>
        <script>
          (async () => {
            // Simulate qiankun import-html-entry fetching HTML shell, CSS, and >5MB umi.js via fetch()
            await fetch('/space-proxy/').then(r => r.text());
            await fetch('/space-oss-proxy/v1/umi.css').then(r => r.text());
            await fetch('/space-oss-proxy/v1/umi.js').then(r => r.text());
            await fetch('/api/v1/common/page-schema').then(r => r.json());
          })();
        </script>
      </body></html>`);
      return;
    }
    if (req.url === '/space-proxy/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<!doctype html><html><body>Space SubApp Shell</body></html>');
      return;
    }
    if (req.url === '/space-oss-proxy/v1/umi.css') {
      res.writeHead(200, { 'content-type': 'text/css' });
      res.end('body { color: #333; }');
      return;
    }
    if (req.url === '/space-oss-proxy/v1/umi.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(bigUmiBundle);
      return;
    }
    if (req.url === '/api/v1/common/page-schema') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          code: 0,
          data: {
            schema: JSON.stringify({
              dataSource: {
                list: [
                  {
                    id: 'loadI18nResource',
                    type: 'fetch',
                    isInit: true,
                    options: {
                      uri: '/api/v1/resource-ql',
                      method: 'POST',
                      params: { name: 'i18n_zh', locale: 'zh-CN' }
                    }
                  },
                  {
                    id: 'loadDynamicQl',
                    type: 'fetch',
                    options: {
                      uri: '{{state.proxy}}/api/v1/custom-ql',
                      method: 'POST'
                    }
                  }
                ]
              }
            })
          }
        })
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  const qiankunOrigin = await listen(qiankunServer);
  try {
    const cap = await captureSessionViaCdp(qiankunOrigin, {
      settleMs: 700,
      async interact() {
        await new Promise((r) => setTimeout(r, 900));
      }
    });

    // HTML shell (/space-proxy/), umi.css, and umi.js MUST NOT pollute runtimeCandidates!
    assert.ok(!cap.runtimeCandidates.some((c) => c.url === '/space-proxy/'), 'HTML sub-app shell must not enter API runtimeCandidates');
    assert.ok(!cap.runtimeCandidates.some((c) => c.url.endsWith('.css')), 'Fetch-loaded CSS must not enter API runtimeCandidates');
    assert.ok(!cap.runtimeCandidates.some((c) => c.url.endsWith('.js')), 'Fetch-loaded JS must route to runtimeScripts, not API runtimeCandidates');
    assert.ok(cap.runtimeCandidates.some((c) => c.url === '/api/v1/common/page-schema'), 'JSON page-schema API must be captured');

    // >5MB Fetch-loaded umi.js MUST be harvested cleanly via direct Node fetch + AST extraction!
    assert.ok(
      cap.runtimeScriptCandidates.some((c) => c.url.startsWith('/space-proxy/api/v1/address/list')),
      'Fetch-loaded >5MB umi.js must be AST-harvested for /space-proxy/api/v1/address/list'
    );
    assert.ok(
      cap.runtimeScriptCandidates.some((c) => c.url === '/space-proxy/api/v1/address/save'),
      'Fetch-loaded >5MB umi.js must be AST-harvested for /space-proxy/api/v1/address/save'
    );
    assert.ok(cap.runtimeScriptStats.discovered >= 1 && cap.runtimeScriptStats.parsed >= 1, 'runtimeScriptStats must be populated');
    assert.equal(cap.runtimeScriptStats.skippedSize, 0, '5.1MB umi.js must fit under 8MB micro-frontend cap');

    // Lowcode page-schema dataSource.list MUST recover /api/v1/resource-ql and unresolved /api/v1/custom-ql!
    const qlCap = cap.runtimeScriptCandidates.find((c) => c.url === '/api/v1/resource-ql');
    assert.ok(qlCap, 'Lowcode page-schema dataSource.list must extract POST /api/v1/resource-ql');
    assert.equal(qlCap.method, 'POST');
    assert.ok('name' in (qlCap.bodyParams || {}), 'Lowcode dataSource params must propagate to bodyParams on POST');
    assert.ok(
      cap.runtimeScriptUnresolved.some((u) => u.rawPath === '/api/v1/custom-ql'),
      'Dynamic-prefix lowcode dataSource URI must enter unresolved queue cleanly'
    );
  } finally {
    await new Promise((r) => qiankunServer.close(r));
  }

  // 3. Direct unit check on extractLowcodeDataSourceCandidates
  const directLc = extractLowcodeDataSourceCandidates(
    { dataSource: { list: [{ id: 'fetchMenu', type: 'fetch', options: { uri: '/api/v1/menu/tree', method: 'GET' } }] } },
    '/api/v1/page-schema'
  );
  assert.equal(directLc.candidates.length, 1);
  assert.equal(directLc.candidates[0].url, '/api/v1/menu/tree');

  // 4. Rsbuild / Webpack 5 ternary + single-entry template chunk map discovery + lowcode `uri` AST key
  const rsbuildServer = http.createServer((req, res) => {
    if (req.url === '/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<!doctype html><html><head><script src="/static/js/main.11223344.js"></script></head><body>OSS Login</body></html>');
      return;
    }
    if (req.url === '/static/js/main.11223344.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`
        const chunkUrlA = (e) => \`static/js/async/\${e}.\${483 === e ? "a1b2c3d4" : "00000000"}.js\`;
        const chunkUrlB = (e) => "static/js/async/" + e + "." + ({ 91: "deadbeef" })[e] + ".js";
        export function getBizName() { return fetch('/api/v1/user/merchant_business_name'); }
      `);
      return;
    }
    if (req.url === '/static/js/async/483.a1b2c3d4.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`
        export function userLogin() { return fetch('/api/v1/user/login'); }
        const ds = { uri: '/api/v1/lowcode/save', method: 'POST', data: { code: 'A1' } };
      `);
      return;
    }
    if (req.url === '/static/js/async/91.deadbeef.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`export function fetchSsoConfig() { return fetch('/api/v1/sso/config'); }`);
      return;
    }
    res.writeHead(404);
    res.end();
  });

  const rsbuildOrigin = await listen(rsbuildServer);
  try {
    const res = await analyzeLiveUrl(rsbuildOrigin);
    assert.equal(res.chunkCount, 3, `Expected entry + 2 Rsbuild async chunks, got ${res.chunkCount}`);
    assert.ok(res.capabilities.some((c) => c.url === '/api/v1/user/merchant_business_name'));
    assert.ok(res.capabilities.some((c) => c.url === '/api/v1/user/login'), 'Rsbuild ternary chunk map must recover /api/v1/user/login');
    assert.ok(res.capabilities.some((c) => c.url === '/api/v1/sso/config'), 'Single-entry Webpack 5 chunk map must recover /api/v1/sso/config');
    assert.ok(res.capabilities.some((c) => c.url === '/api/v1/lowcode/save'), 'Lowcode object literal with `uri` key must be extracted');
  } finally {
    await new Promise((r) => rsbuildServer.close(r));
  }
});

test('D3 Hardening + Portrait & MCP harvest_app: CDP command timeout, detached-session rejection, non-pausing srcdoc attach without duplicate traffic, full principal preservation & enriched Personal Capability Portrait', async () => {
  const crypto = await import('node:crypto');
  const http = await import('node:http');
  const { spawn } = await import('node:child_process');
  const listen = (srv) =>
    new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${srv.address().port}`)));

  // 1. CdpConnection per-command timeout & rejectPendingForSession (prevents D3 getCookies/getResponseBody permanent hang)
  const silentWsServer = http.createServer();
  const openSockets = new Set();
  silentWsServer.on('upgrade', (req, socket) => {
    openSockets.add(socket);
    const key = req.headers['sec-websocket-key'];
    const accept = crypto
      .createHash('sha1')
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64');
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    // Intentionally never reply to simulate a stalled CDP target!
  });
  const silentWsHttp = await listen(silentWsServer);
  const silentWsUrl = silentWsHttp.replace(/^http:/, 'ws:');
  try {
    const rawWs = await connectRawWebSocket(silentWsUrl);
    const cdp = new CdpConnection(rawWs);

    // Command with short timeout MUST reject promptly instead of hanging forever
    const t0 = Date.now();
    await assert.rejects(
      () => cdp.send('Network.getCookies', {}, 'sid-stall', { timeoutMs: 120 }),
      /CDP command timed out after 120ms: Network\.getCookies/
    );
    assert.ok(Date.now() - t0 < 1000, 'Timeout rejection must fire promptly');

    // Pending command on detached session MUST reject immediately while leaving sibling session pending
    const pDetached = cdp.send('Network.getResponseBody', { requestId: 'r1' }, 'sid-a', { timeoutMs: 5000 });
    const pSibling = cdp.send('Network.getResponseBody', { requestId: 'r2' }, 'sid-b', { timeoutMs: 150 });
    const rejectedCount = cdp.rejectPendingForSession('sid-a', 'target-detached');
    assert.equal(rejectedCount, 1);
    await assert.rejects(() => pDetached, /CDP session sid-a closed before Network\.getResponseBody replied/);
    await assert.rejects(() => pSibling, /CDP command timed out after 150ms/);
    cdp.close();
  } finally {
    for (const s of openSockets) s.destroy();
    await new Promise((r) => silentWsServer.close(r));
  }

  // 2. Real Chrome --attach D3 repro: about:srcdoc sandbox iframes + attach/detach churn MUST NOT stall post-srcdoc XHRs or duplicate traffic!
  const portalServer = http.createServer((req, res) => {
    if (req.url === '/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<!doctype html><html><head><script src="/shell.js"></script></head><body><h1>Lowcode Portal Shell</h1></body></html>`);
      return;
    }
    if (req.url === '/conf/timeout-new') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<!doctype html><html><head><script src="/shell.js"></script></head><body>
        <h1>Lowcode Portal D3 Repro</h1>
        <script>
          (async () => {
            await fetch('/api/v1/common/auth/support-envs');
            await fetch('/api/v1/acf/public/config');
            await fetch('/api/v1/common/auth/env-token');
            // Spawn both same-origin and sandboxed about:srcdoc iframes with attach/detach churn
            for (let i = 0; i < 3; i++) {
              const f = document.createElement('iframe');
              f.sandbox = 'allow-scripts';
              f.srcdoc = '<!doctype html><html><body><script>window.__sb=' + i + ';</' + 'script></body></html>';
              document.body.appendChild(f);
              setTimeout(() => f.remove(), 40 + i * 20);
            }
            const fSame = document.createElement('iframe');
            fSame.srcdoc = '<!doctype html><html><body><script>fetch("/space-proxy/api/v1/address/list?city=shanghai").catch(()=>{});</' + 'script></body></html>';
            document.body.appendChild(fSame);

            // Business XHRs AFTER about:srcdoc startup — MUST ALL BE CAPTURED!
            setTimeout(async () => {
              await fetch('/api/v1/home');
              await fetch('/api/v1/common/trAgent');
              await fetch('/api/v1/common/page-schema');
              await fetch('/schedule/gateway/audit-task/break_point/config');
              await fetch('/api/v1/common/initial-data', {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ pageCode: 'timeout-new', env: 'test' })
              });
              const s = document.createElement('script');
              s.src = '/lowcode-assets/timeout-subapp.js';
              document.body.appendChild(s);
            }, 120);
          })();
        </script>
      </body></html>`);
      return;
    }
    if (req.url === '/shell.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`export function getSupportEnvs() { return fetch('/api/v1/common/auth/support-envs'); }`);
      return;
    }
    if (req.url === '/lowcode-assets/timeout-subapp.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`export function updateTimeoutRule(ruleId, timeoutMs) { return fetch('/space-proxy/api/v1/timeout/save', { method: 'POST', body: JSON.stringify({ ruleId, timeoutMs }) }); }`);
      return;
    }
    if (req.url === '/api/v1/home') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          code: 0,
          data: {
            user: {
              userName: 'ops_lead',
              displayName: '运营负责人',
              merchantCode: 'MCH_8899',
              permissionLevel: 4,
              isSuper: false,
              roles: ['ops_manager'],
              permissions: ['timeout:read', 'space:read'],
              menus: ['空间地址码', '超时配置', '短信流水']
            },
            system: [
              { code: 'space', name: '空间中心' },
              { code: 'schedule', name: '调度中心' }
            ]
          }
        })
      );
      return;
    }
    if (req.url.startsWith('/space-proxy/api/v1/address/list')) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, data: { total: 1, list: [{ addressCode: 'SH-01', city: 'shanghai' }] } }));
      return;
    }
    if (req.url === '/api/v1/common/initial-data') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, data: { items: [{ id: 'rule-1', timeoutSec: 30 }] } }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ code: 0, ok: true, path: req.url }));
  });

  const portalOrigin = await listen(portalServer);
  const chromeExe = await discoverBrowserExecutable();
  const chromeProfile = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-d3-chrome-'));
  const homeDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-d3-home-'));
  const chromeArgs = [
    '--headless=new',
    '--disable-gpu',
    '--no-first-run',
    '--remote-debugging-port=0',
    `--user-data-dir=${chromeProfile}`,
    ...(process.platform === 'linux' && process.env.CI === 'true'
      ? ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage']
      : []),
    'about:blank'
  ];
  const chromeProc = spawn(chromeExe, chromeArgs, {
    stdio: ['ignore', 'ignore', 'pipe'],
    detached: process.platform !== 'win32'
  });

  try {
    const debugPort = await new Promise((resolve, reject) => {
      let buf = '';
      let settled = false;
      const cleanup = () => {
        clearTimeout(timer);
        chromeProc.stderr?.off('data', onData);
        chromeProc.off('error', onError);
        chromeProc.off('exit', onExit);
        chromeProc.on('error', () => {});
        chromeProc.stderr?.resume();
      };
      const onData = (chunk) => {
        buf += chunk.toString('utf8');
        const m = buf.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
        if (m && !settled) {
          settled = true;
          cleanup();
          resolve(Number(m[1]));
        }
      };
      const onError = (err) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      };
      const onExit = (code, sig) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(new Error(`Chrome exited early (${code ?? sig})`));
      };
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(new Error('Chrome debug port timeout'));
      }, process.env.CI === 'true' ? 20000 : 12000);
      if (typeof timer.unref === 'function') timer.unref();
      chromeProc.stderr?.on('data', onData);
      chromeProc.on('error', onError);
      chromeProc.on('exit', onExit);
    });

    const cap = await captureSessionViaCdp(portalOrigin, {
      attachPort: debugPort,
      navigateUrl: `${portalOrigin}/conf/timeout-new`,
      waitMs: 1200,
      settleMs: 300
    });

    const capturedUrls = cap.runtimeCandidates.map((c) => c.url);
    assert.ok(capturedUrls.includes('/api/v1/common/auth/env-token'), 'Must capture pre-srcdoc env-token');
    assert.ok(capturedUrls.includes('/api/v1/home'), 'Must capture /api/v1/home AFTER about:srcdoc startup');
    assert.ok(capturedUrls.includes('/api/v1/common/page-schema'), 'Must capture page-schema AFTER about:srcdoc');
    assert.ok(capturedUrls.includes('/schedule/gateway/audit-task/break_point/config'), 'Must capture audit-task AFTER about:srcdoc');
    assert.ok(capturedUrls.includes('/api/v1/common/initial-data'), 'Must capture POST initial-data AFTER about:srcdoc');
    assert.ok(capturedUrls.includes('/space-proxy/api/v1/address/list'), 'Must capture /space-proxy XHR from same-origin srcdoc iframe');

    // Verify ZERO 2x session duplication!
    const homeCount = capturedUrls.filter((u) => u === '/api/v1/home').length;
    assert.equal(homeCount, 1, `Expected /api/v1/home once (no duplicate session traffic), got ${homeCount}`);

    // Verify post-capture script AST harvesting worked without flooding live CDP with script bodies
    assert.ok(
      cap.runtimeScriptCandidates.some((c) => c.url === '/space-proxy/api/v1/timeout/save'),
      'Lazy sub-app script must be harvested via post-capture fetch'
    );

    // Verify richer sampleResponse shape (dataKeys + isList)
    const spaceCand = cap.runtimeCandidates.find((c) => c.url === '/space-proxy/api/v1/address/list');
    assert.equal(spaceCand?.sampleResponse?.isList, true);
    assert.ok(spaceCand?.sampleResponse?.dataKeys?.includes('addressCode'));

    // Verify full principal is preserved by redactSession AND mergeSessions!
    const redacted = redactSession(cap.session);
    assert.equal(redacted.principal?.username, 'ops_lead');
    assert.equal(redacted.principal?.merchantCode, 'MCH_8899');
    assert.equal(redacted.principal?.permissionLevel, 4);
    assert.equal(redacted.principal?.detectedFrom, '/api/v1/home');
    assert.equal(redacted.principal?.menus?.length, 3);
    assert.equal(redacted.principal?.systems?.length, 2);

    // Merging a subsequent thinner harvest for the SAME user MUST preserve menus/systems/merchantCode!
    const mergedSameUser = mergeSessions(cap.session, {
      origin: portalOrigin,
      cookies: cap.session.cookies,
      principal: { username: 'ops_lead', roles: ['ops_manager'], permissions: ['extra:perm'] }
    });
    assert.equal(mergedSameUser.principal.systems.length, 2, 'Same-user harvest must preserve rich systems portrait');
    assert.equal(mergedSameUser.principal.menus.length, 3, 'Same-user harvest must preserve menus portrait');
    assert.equal(mergedSameUser.principal.merchantCode, 'MCH_8899');
    assert.ok(mergedSameUser.principal.permissions.includes('extra:perm'));

    // Merging a DIFFERENT user MUST cleanly replace principal (zero role bleed!)
    const switchedUser = mergeSessions(cap.session, {
      origin: portalOrigin,
      cookies: [],
      principal: { username: 'viewer_only', roles: ['viewer'], permissions: [] }
    });
    assert.equal(switchedUser.principal.username, 'viewer_only');
    assert.equal(switchedUser.principal.systems, undefined);
    assert.equal(switchedUser.principal.merchantCode, undefined);

    // 3. MCP harvest_app tool + enriched Personal Capability Portrait
    const mcp = createMcpHandler({
      homeDir,
      cdpCaptureHook: async () => cap
    });
    const conn = JSON.parse(
      (
        await mcp.handleRequest({
          id: 1,
          method: 'tools/call',
          params: { name: 'connect_app', arguments: { url: portalOrigin, name: 'portal-d3', login: 'none', verify: false } }
        })
      ).result.content[0].text
    );
    assert.equal(conn.ok, true);
    assert.equal(conn.stats.total, 1, 'Cold scan only sees shell.js support-envs');

    const harvested = JSON.parse(
      (
        await mcp.handleRequest({
          id: 2,
          method: 'tools/call',
          params: {
            name: 'harvest_app',
            arguments: { appId: 'portal-d3', mode: 'attach', attachPort: debugPort, navigateUrl: `${portalOrigin}/conf/timeout-new`, waitMs: 1200 }
          }
        })
      ).result.content[0].text
    );
    assert.equal(harvested.ok, true);
    assert.ok(harvested.delta.addedCapabilities >= 5, `Expected >=5 newly harvested capabilities, got ${harvested.delta.addedCapabilities}`);
    assert.equal(harvested.personalCapabilityGraph.identity[0].username, 'ops_lead');
    assert.equal(harvested.personalCapabilityGraph.identity[0].merchantCode, 'MCH_8899');
    assert.equal(harvested.personalCapabilityGraph.identity[0].systems.length, 2);
    assert.equal(harvested.personalCapabilityGraph.identity[0].menuCount, 3);
    assert.equal(harvested.personalCapabilityGraph.summary.reachableSystems, 2);
    assert.ok(harvested.personalCapabilityGraph.summary.schemaCovered >= 2);
    assert.match(harvested.personalCapabilityGraph.graphMarkdown, /可触达 2 个子系统/);

    // Verify describe_capability returns captured sampleResponse shape for the host Agent
    const spaceCapId = harvested.personalCapabilityGraph.canQuery.find((c) => c.capabilityId.includes('address'))?.capabilityId;
    assert.ok(spaceCapId, 'Harvested /space-proxy address capability should appear in canQuery');
    const desc = JSON.parse(
      (
        await mcp.handleRequest({
          id: 3,
          method: 'tools/call',
          params: { name: 'describe_capability', arguments: { appId: 'portal-d3', capabilityId: spaceCapId } }
        })
      ).result.content[0].text
    );
    assert.equal(desc.sampleResponse?.isList, true);
    assert.ok(desc.sampleResponse?.dataKeys?.includes('addressCode'));
    await mcp.close();
  } finally {
    const killChrome = (sig) => {
      if (chromeProc.exitCode !== null || chromeProc.signalCode !== null) return;
      if (process.platform !== 'win32' && chromeProc.pid) {
        try {
          process.kill(-chromeProc.pid, sig);
          return;
        } catch {
          // fallback
        }
      }
      try {
        chromeProc.kill(sig);
      } catch {
        // ignore
      }
    };
    killChrome('SIGTERM');
    await new Promise((r) => {
      if (chromeProc.exitCode !== null || chromeProc.signalCode !== null) return r(undefined);
      const t = setTimeout(r, 800);
      if (typeof t.unref === 'function') t.unref();
      chromeProc.once('exit', () => {
        clearTimeout(t);
        r(undefined);
      });
    });
    killChrome('SIGKILL');
    try {
      chromeProc.stderr?.destroy();
      chromeProc.unref();
    } catch {
      // ignore
    }
    await Promise.all([
      new Promise((r) => portalServer.close(r)),
      fs.rm(chromeProfile, { recursive: true, force: true }).catch(() => {}),
      fs.rm(homeDir, { recursive: true, force: true }).catch(() => {})
    ]);
  }
});

test('v0.6.0 Hub-Ready Discovery Contracts: AST permissionGates + audit, join keys + ${systemKey}-proxy unresolved span, 4-tier evidenceTier & cold-scan non-overclaiming, 3-axis safetyAxes, HAR import & multi-host site profile + manifest diff', async () => {
  const http = await import('node:http');
  const listen = (srv) =>
    new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${srv.address().port}`)));

  // 1. AST permissionGates extraction + ${systemKey}-proxy unresolved preservation with expr/chunk/span
  const spaceBundle = `
    const SPACE_PERMS = {
      PROD_EDIT: 'BUSINESS_PRODUCTION_EDIT',
      MERCHANT_ADD: 'orgMerchant_add',
      ADDR_DELETE: 'space:address:delete'
    };
    const routes = [
      { path: '/space/production', meta: { auth: 'SPACE_PROD_VIEW', menuCode: 'menu_space_prod' }, component: () => null }
    ];
    export function SpacePage(user) {
      const canEdit = hasPermission(SPACE_PERMS.PROD_EDIT);
      const canAdd = user.permissions.includes('orgMerchant_add');
      const vnode = withDirectives(h('button'), [[resolveDirective('hasPermi'), ['SPACE_BTN_EXPORT']]]);
      const el = jsx(Access, { code: 'SPACE_ACCESS_PANEL' });
      return { canEdit, canAdd, vnode, el };
    }
    export function queryAcfQl(systemKey, payload) {
      return fetch(\`/\${systemKey}-proxy/api/v1/acf-ql\`, { method: 'POST', body: JSON.stringify(payload) });
    }
    export function deleteXbot(id) {
      return fetch('/api/v1/xbot/' + id, { method: 'DELETE' });
    }
    export function resetPwd(newPwd) {
      return fetch('/api/v1/common/pwd', { method: 'POST', body: JSON.stringify({ newPwd }) });
    }
    export function verifyPayPwd(payPwd) {
      return fetch('/gateway/ums/ums/user/verify_pay_pwd', { method: 'POST', body: JSON.stringify({ payPwd }) });
    }
  `;

  const ext = extractFromCode(spaceBundle, 'static/js/space.chunk.js');
  const gateCodes = new Set(ext.permissionGates.map((g) => g.code));
  assert.ok(gateCodes.has('BUSINESS_PRODUCTION_EDIT'), 'Must extract constant-resolved hasPermission gate');
  assert.ok(gateCodes.has('orgMerchant_add'), 'Must extract permissions.includes gate');
  assert.ok(gateCodes.has('space:address:delete'), 'Must extract permission constant table key');
  assert.ok(gateCodes.has('SPACE_PROD_VIEW'), 'Must extract route meta.auth gate');
  assert.ok(gateCodes.has('SPACE_BTN_EXPORT'), 'Must extract Vue withDirectives gate');
  assert.ok(gateCodes.has('SPACE_ACCESS_PANEL'), 'Must extract React jsx(Access, { code }) gate');
  for (const g of ext.permissionGates) {
    assert.equal(g.evidence.chunk, 'static/js/space.chunk.js');
    assert.ok(g.evidence.span?.line >= 1, 'Every permissionGate must include line/col span');
  }

  // Verify ${systemKey}-proxy is preserved cleanly (NOT stripped!) with expr + chunk + span
  const acfQlUnres = ext.unresolved.find((u) => u.rawPath === '/api/v1/acf-ql');
  assert.ok(acfQlUnres, 'Dynamic /${systemKey}-proxy/api/v1/acf-ql must enter unresolved with preserved tail');
  assert.equal(acfQlUnres.prefixTemplate, '/:systemKey-proxy', 'Must preserve -proxy suffix in prefixTemplate');
  assert.match(acfQlUnres.expr, /\$\{systemKey\}-proxy\/api\/v1\/acf-ql/);
  assert.equal(acfQlUnres.chunk, 'static/js/space.chunk.js');
  assert.ok(acfQlUnres.span?.line >= 1);

  // 2. Cold unauthenticated scan: evidenceTier='discovered', MUST NOT overclaim "可办", DANGEROUS_WRITE marked "未验证，不可执行"
  const coldIr = mergeCapabilities(ext.capabilities, {
    baseUrl: 'https://portal-a.internal',
    unresolved: ext.unresolved,
    permissionGates: ext.permissionGates,
    expectedPermissionCodes: ['BUSINESS_PRODUCTION_EDIT', 'orgMerchant_add', 'UNSEEN_PERMISSION_KEY_48']
  });
  assert.equal(coldIr.schemaVersion, '0.8.0');
  assert.equal(coldIr.runManifest.mode, 'cold-static');
  assert.equal(coldIr.runManifest.authCaptured, false);
  assert.equal(coldIr.stats.evidenceTiers.discovered, coldIr.capabilities.length);
  assert.equal(coldIr.permissionAudit.expectedCount, 3);
  assert.equal(coldIr.permissionAudit.matchedCount, 2);
  assert.deepEqual(coldIr.permissionAudit.missed, ['UNSEEN_PERMISSION_KEY_48']);

  const coldGraph = buildPersonalCapabilityGraph([{ meta: { appId: 'portal-a', name: 'portal-a' }, ir: coldIr }]);
  assert.equal(coldGraph.graphTier, 'discovered');
  assert.equal(coldGraph.canAct.length, 0, 'Cold unauthenticated scan must NEVER report executable canAct items');
  assert.ok(coldGraph.discoveredOnly.length >= 3);
  assert.ok(!coldGraph.graphMarkdown.includes('我能直接办'), 'Cold scan summary must NEVER claim 我能直接办');
  assert.ok(!coldGraph.graphMarkdown.includes('可办'), 'Cold scan summary must NEVER contain 可办');
  assert.match(coldGraph.graphMarkdown, /未验证，不可执行/);
  const coldPlaybook = renderCapabilitiesPlaybook(coldIr, { portalName: 'portal-a' });
  assert.match(coldPlaybook, /Discovered Frontend Permission Gates/);
  assert.match(coldPlaybook, /未验证，不可执行/);

  // 3. 3-axis auditable safetyAxes: common.pwd requiresHuman + high blastRadius; verify_pay_pwd NOT DANGEROUS_WRITE!
  const pwdCap = coldIr.capabilities.find((c) => c.pathTemplate === '/api/v1/common/pwd');
  const verifyPayCap = coldIr.capabilities.find((c) => c.pathTemplate === '/gateway/ums/ums/user/verify_pay_pwd');
  const delCap = coldIr.capabilities.find((c) => c.pathTemplate === '/api/v1/xbot/:id');

  assert.equal(pwdCap.safetyAxes.dataSensitivity, 'credential');
  assert.equal(pwdCap.safetyAxes.blastRadius, 'high');
  assert.equal(pwdCap.safetyAxes.requiresHuman, true);
  assert.ok(pwdCap.safetyAxes.rules.some((r) => r.token === 'pwd' && r.axis === 'dataSensitivity'));

  assert.notEqual(verifyPayCap.safety, 'DANGEROUS_WRITE', 'verify_pay_pwd MUST NOT be classified as DANGEROUS_WRITE');
  assert.equal(verifyPayCap.safety, 'READ_POST');
  assert.equal(verifyPayCap.safetyAxes.dataSensitivity, 'credential');
  assert.equal(verifyPayCap.safetyAxes.blastRadius, 'none');
  assert.equal(verifyPayCap.safetyAxes.requiresHuman, false);
  assert.equal(verifyPayCap.systemKeyHint, 'ums');
  assert.ok(verifyPayCap.safetyAxes.rules.some((r) => r.token === 'verify'));

  assert.equal(delCap.safety, 'DANGEROUS_WRITE');
  assert.equal(delCap.safetyAxes.httpSemantics, 'delete');
  assert.equal(delCap.safetyAxes.blastRadius, 'high');
  assert.equal(delCap.safetyAxes.requiresHuman, true);

  // 4. HAR 1.2 import channel -> runtime_verified + pruned_403 + full principal + prefixCandidates expansion + unharvestedSystems portrait!
  const harPayload = {
    log: {
      version: '1.2',
      entries: [
        {
          _resourceType: 'xhr',
          request: {
            method: 'GET',
            url: 'https://portal-a.internal/api/v1/home',
            headers: [{ name: 'cookie', value: 'sid=har-cookie-123' }, { name: 'x-csrf-token', value: 'csrf-har-99' }],
            cookies: [{ name: 'sid', value: 'har-cookie-123' }]
          },
          response: {
            status: 200,
            headers: [{ name: 'content-type', value: 'application/json' }],
            content: {
              mimeType: 'application/json',
              text: JSON.stringify({
                code: 0,
                data: {
                  user: { userName: 'alice_ops', merchantCode: 'MCH_01', permissionLevel: 3, roles: ['operator'], menus: ['空间地址码', '超时配置'] },
                  system: [
                    { code: 'space', name: '空间中心' },
                    { code: 'schedule', name: '调度中心' },
                    { code: 'sms', name: '短信中心' }
                  ]
                }
              })
            }
          }
        },
        {
          _resourceType: 'xhr',
          request: { method: 'GET', url: 'https://portal-a.internal/space-proxy/api/v1/address/list?city=bj', headers: [] },
          response: {
            status: 200,
            headers: [{ name: 'content-type', value: 'application/json' }],
            content: {
              mimeType: 'application/json',
              text: JSON.stringify({ code: 0, data: { list: [{ id: 1, code: 'BJ-01' }] } })
            }
          }
        },
        {
          _resourceType: 'xhr',
          request: { method: 'POST', url: 'https://portal-a.internal/api/v1/common/initial-data', headers: [{ name: 'content-type', value: 'application/json' }], postData: { mimeType: 'application/json', text: JSON.stringify({ pageCode: 'timeout-new' }) } },
          response: {
            status: 200,
            headers: [{ name: 'content-type', value: 'application/json' }],
            content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { ok: true } }) }
          }
        },
        {
          _resourceType: 'xhr',
          request: { method: 'DELETE', url: 'https://portal-a.internal/api/v1/xbot/99', headers: [] },
          response: {
            status: 403,
            headers: [{ name: 'content-type', value: 'application/json' }],
            content: { mimeType: 'application/json', text: JSON.stringify({ code: 403, message: 'Forbidden' }) }
          }
        },
        {
          _resourceType: 'script',
          request: { method: 'GET', url: 'https://portal-a.internal/static/js/har-sub.js', headers: [] },
          response: {
            status: 200,
            headers: [{ name: 'content-type', value: 'application/javascript' }],
            content: {
              mimeType: 'application/javascript',
              text: `export function checkSub(){ return hasPermission('HAR_SUB_PERM'); } export function fetchSub(){ return fetch('/space-proxy/api/v1/config/detail'); }`
            }
          }
        }
      ]
    }
  };

  const harRes = importHarObject(harPayload, { baseUrl: 'https://portal-a.internal' });
  assert.equal(harRes.trafficCount, 4);
  assert.equal(harRes.session.principal.username, 'alice_ops');
  assert.equal(harRes.session.principal.systems.length, 3);
  assert.equal(harRes.session.csrfToken, 'csrf-har-99');
  assert.ok(harRes.runtimeScriptPermissionGates.some((g) => g.code === 'HAR_SUB_PERM'));

  const enrichedIr = mergeCapabilities(
    [...ext.capabilities, ...harRes.runtimeCandidates, ...harRes.runtimeScriptCandidates],
    {
      baseUrl: 'https://portal-a.internal',
      captureMode: 'har-import',
      unresolved: [...ext.unresolved, ...harRes.runtimeScriptUnresolved],
      permissionGates: [...ext.permissionGates, ...harRes.runtimeScriptPermissionGates],
      session: harRes.session
    }
  );
  // 403 entry from HAR -> pruned_403! 200 entries from HAR -> runtime_verified!
  const xbotAfter = enrichedIr.capabilities.find((c) => c.pathTemplate === '/api/v1/xbot/:id');
  const spaceAfter = enrichedIr.capabilities.find((c) => c.pathTemplate === '/space-proxy/api/v1/address/list');
  assert.equal(xbotAfter.evidenceTier, 'pruned_403', 'HAR 403 response must promote capability to pruned_403');
  assert.equal(spaceAfter.evidenceTier, 'runtime_verified', 'HAR 200 traffic must promote capability to runtime_verified');
  assert.equal(spaceAfter.systemKeyHint, 'space');
  assert.equal(spaceAfter.resolvedPathTemplate, '/space-proxy/api/v1/address/list');

  // Verify unresolved /acf-ql expanded or cascaded cleanly via space-proxy!
  const resolvedAcfQl = enrichedIr.capabilities.find((c) => c.pathTemplate === '/space-proxy/api/v1/acf-ql');
  assert.ok(resolvedAcfQl, 'Observed /space-proxy prefix in HAR must cascade-resolve /:systemKey-proxy/api/v1/acf-ql');
  assert.equal(resolvedAcfQl.systemKeyHint, 'space');

  // Verify domains + unharvestedSystems portrait (space is harvested; schedule & sms are unharvested!)
  const authGraph = buildPersonalCapabilityGraph([{ meta: { appId: 'portal-a', name: 'portal-a' }, ir: enrichedIr, session: harRes.session }]);
  assert.equal(authGraph.graphTier, 'runtime_verified');
  assert.ok(authGraph.domains.length >= 2, 'Portrait must aggregate capabilities into domains');
  const unharvCodes = authGraph.unharvestedSystems.map((s) => s.code);
  assert.ok(!unharvCodes.includes('space'), 'space has captured APIs and must not be marked unharvested');
  assert.ok(unharvCodes.includes('schedule') && unharvCodes.includes('sms'), 'Authorized systems with 0 APIs must surface in unharvestedSystems');

  // Verify manifest-aware diff explains coldIr -> enrichedIr cleanly!
  const diff = diffCapabilityGraphs(coldIr, enrichedIr);
  assert.ok(diff.summary.added >= 3);
  assert.ok(diff.evidenceTierChanged.some((e) => e.path === '/api/v1/xbot/:id' && e.from === 'discovered' && e.to === 'pruned_403'));
  assert.ok(diff.permissionGatesDelta.addedCodes.includes('HAR_SUB_PERM'));
  assert.ok(diff.added.some((a) => a.path === '/space-proxy/api/v1/acf-ql' && a.reason === 'resolved-from-unresolved'));

  // 5. Multi-host --site profile (3 reachable local hosts + 1 unreachable host gracefully isolated in runManifest.hosts[])
  const makeHostServer = (jsBody) =>
    http.createServer((req, res) => {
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
      res.writeHead(404);
      res.end();
    });

  const s1 = makeHostServer(`export function getHome(){ return fetch('/api/v1/home'); }`);
  const s2 = makeHostServer(`export function listSpace(){ hasPermission('SPACE_LIST'); return fetch('/space-proxy/api/v1/list'); }`);
  const s3 = makeHostServer(`export function listTasks(){ hasPermission('TASK_LIST'); return fetch('/schedule/gateway/tasks'); }`);
  const [o1, o2, o3] = await Promise.all([listen(s1), listen(s2), listen(s3)]);
  try {
    const siteRes = await analyzeSiteProfile({
      name: 'acf-multi-host',
      hosts: [
        { url: o1, role: 'portal' },
        { url: o2, role: 'subsystem', systemKey: 'space' },
        { url: o3, role: 'subsystem', systemKey: 'schedule' },
        { url: 'http://127.0.0.1:1', role: 'subsystem', systemKey: 'offline-sub' }
      ]
    });
    assert.equal(siteRes.hosts.filter((h) => h.status === 'ok').length, 3, 'Must scan all 3 reachable hosts');
    assert.equal(siteRes.hosts.filter((h) => h.status === 'unreachable').length, 1, 'Must isolate unreachable host gracefully');
    const siteIr = mergeCapabilities(siteRes.capabilities, {
      baseUrl: siteRes.baseUrl,
      apiBaseUrls: siteRes.baseUrls,
      permissionGates: siteRes.permissionGates,
      hosts: siteRes.hosts,
      chunkHashes: siteRes.chunkHashes,
      bundleHash: siteRes.bundleHash,
      chunkCount: siteRes.chunkCount,
      session: harRes.session
    });
    assert.equal(siteIr.runManifest.hosts.length, 4);
    assert.equal(siteIr.runManifest.principalUsername, 'alice_ops');
    assert.ok(siteIr.capabilities.some((c) => c.pathTemplate === '/api/v1/home'));
    assert.ok(siteIr.capabilities.some((c) => c.pathTemplate === '/space-proxy/api/v1/list' && c.systemKeyHint === 'space'));
    assert.ok(siteIr.capabilities.some((c) => c.pathTemplate === '/schedule/gateway/tasks' && c.systemKeyHint === 'schedule'));
    assert.ok(siteIr.permissionGates.some((g) => g.code === 'SPACE_LIST'));
    assert.ok(siteIr.permissionGates.some((g) => g.code === 'TASK_LIST'));

    // Also test MCP harvest_app mode="har" end-to-end with a real temp .har file!
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-v06-mcp-'));
    try {
      const harFile = path.join(tmpDir, 'session.har');
      await fs.writeFile(harFile, JSON.stringify(harPayload), 'utf8');
      const mcp = createMcpHandler({ homeDir: tmpDir });
      const hRes = JSON.parse(
        (
          await mcp.handleRequest({
            id: 1,
            method: 'tools/call',
            params: {
              name: 'harvest_app',
              arguments: { appId: 'portal-har', url: 'https://portal-a.internal', mode: 'har', harPath: harFile }
            }
          })
        ).result.content[0].text
      );
      assert.equal(hRes.ok, true);
      assert.ok(hRes.harvested.trafficCount >= 4);
      assert.equal(hRes.personalCapabilityGraph.graphTier, 'runtime_verified');
      await mcp.close();
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
    }
  } finally {
    await Promise.all([
      new Promise((r) => s1.close(r)),
      new Promise((r) => s2.close(r)),
      new Promise((r) => s3.close(r))
    ]);
  }
});

test('v0.6.0 Two-Axis Review Hardening Regressions: minified permissionGates, payOrder fail-closed, cold-scan loopholes, multi-host collision, account-switch isolation, HAR hygiene & probeBreakdown', async () => {
  const http = await import('node:http');
  const listen = (srv) =>
    new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${srv.address().port}`)));

  // 1. Minified Webpack/Babel/Vue3 permissionGates + relative route meta + zero false positives + 1-segment *-proxy unresolved
  const minifiedPermBundle = `
    export function runMinified(a, r, m, v, h, systemKey) {
      if ((0, a.hasPermission)('PERM_MIN_CALL')) {
        fetch(\`/\${systemKey}-proxy/acf-ql\`, { method: 'POST', body: JSON.stringify({ q: 1 }) });
      }
      const el = (0, r.jsx)(m.Auth, { code: 'PERM_MIN_JSX' });
      const btn = (0, v.withDirectives)(h('button'), [[(0, v.resolveDirective)('permission'), 'PERM_MIN_VDIR']]);
      // Noise that MUST NOT produce false positives:
      isButton('primary');
      hasAction('edit');
      const cfg = { auth: { token: 'abc', loading: true } };
      const t = cfg.auth['token'];
      return { el, btn, t };
    }
    export const childRoutes = [
      { path: 'detail/:id', meta: { auth: 'PERM_REL_ROUTE' }, component: () => null }
    ];
  `;
  const minExt = extractFromCode(minifiedPermBundle, 'minified.js', { evidenceTag: 'bundle' });
  const minCodes = new Set(minExt.permissionGates.map((g) => g.code));
  assert.ok(minCodes.has('PERM_MIN_CALL'), 'Minified (0, a.hasPermission) call must extract permission gate');
  assert.ok(minCodes.has('PERM_MIN_JSX'), 'Minified (0, r.jsx)(m.Auth, { code }) must extract permission gate');
  assert.ok(minCodes.has('PERM_MIN_VDIR'), 'Minified Vue3 withDirectives/resolveDirective must extract permission gate');
  assert.ok(minCodes.has('PERM_REL_ROUTE'), 'Relative nested route meta.auth must extract permission gate');
  const relGate = minExt.permissionGates.find((g) => g.code === 'PERM_REL_ROUTE');
  assert.equal(relGate.route, 'detail/:id');
  assert.ok(!minCodes.has('primary'), 'isButton("primary") must not false-positive as permissionGate');
  assert.ok(!minCodes.has('edit'), 'hasAction("edit") must not false-positive as permissionGate');
  assert.ok(!minCodes.has('token'), 'cfg.auth["token"] must not false-positive as permissionGate');
  assert.ok(
    minExt.unresolved.some((u) => /\$\{systemKey\}-proxy\/acf-ql/.test(u.expr || '') && u.chunk === 'minified.js' && u.span?.line >= 1),
    '1-segment /${systemKey}-proxy/acf-ql must be preserved in unresolved queue with expr, chunk & span'
  );

  // Lowcode schema with compound dynamic prefix {{systemKey}}-proxy/api/v1/acf-ql
  const lcRes = extractLowcodeDataSourceCandidates(
    {
      dataSource: {
        list: [
          {
            id: 'ds_acf_ql',
            options: { method: 'POST', uri: '{{systemKey}}-proxy/api/v1/acf-ql', params: { query: 'menus' } }
          }
        ]
      }
    },
    'https://portal-a.internal/page-schema.json'
  );
  assert.ok(
    lcRes.unresolved.some((u) => u.rawPath.includes('/acf-ql') && /-proxy/.test(u.prefixTemplate || '')),
    'Lowcode {{systemKey}}-proxy/api/v1/acf-ql must be preserved in unresolved with -proxy prefixTemplate'
  );

  // 2. Safety classifier: payOrder fail-closed + compound-word dataSensitivity + rule span/completeness
  const payOrderSafety = classifySafetyDetailed({
    method: 'POST',
    pathTemplate: '/api/v1/order/info/payOrder',
    span: { line: 42, col: 8 }
  });
  assert.equal(payOrderSafety.safety, 'DANGEROUS_WRITE', 'POST /order/info/payOrder must be DANGEROUS_WRITE, never READ_POST');
  assert.equal(payOrderSafety.safetyAxes.requiresHuman, true);
  assert.equal(payOrderSafety.safetyAxes.dataSensitivity, 'financial');
  assert.ok(payOrderSafety.safetyAxes.rules.some((r) => r.axis === 'requiresHuman'));
  assert.ok(payOrderSafety.safetyAxes.rules.every((r) => r.span?.line === 42), 'All safetyAxes rules must carry source span');

  const otpSafety = classifySafetyDetailed({ method: 'POST', pathTemplate: '/api/v1/user/verify_code' });
  assert.equal(otpSafety.safetyAxes.dataSensitivity, 'credential', 'verify_code must match credential via bigram expansion');
  const piiSafety = classifySafetyDetailed({ method: 'POST', pathTemplate: '/api/v1/user/id_card' });
  assert.equal(piiSafety.safetyAxes.dataSensitivity, 'identity', 'id_card must match identity via bigram expansion');
  const credSafety = classifySafetyDetailed({ method: 'POST', pathTemplate: '/api/v1/admin/api_key' });
  assert.equal(credSafety.safetyAxes.dataSensitivity, 'credential', 'api_key must match credential via bigram expansion');
  const readSafety = classifySafetyDetailed({ method: 'GET', pathTemplate: '/api/v1/items/list' });
  assert.ok(readSafety.safetyAxes.rules.some((r) => r.axis === 'dataSensitivity' && r.id === 'data_sensitivity_none'));
  assert.ok(readSafety.safetyAxes.rules.some((r) => r.axis === 'blastRadius' && r.id === 'blast_radius_none_read'));

  // 3. Cold-scan public-200 loophole closure + sticky authCaptured=false fix + cold-scan intent routing
  const coldIr = mergeCapabilities(
    [
      { method: 'GET', url: '/api/v1/public/config', readiness: 'VERIFIED_READY', evidence: ['bundle'] },
      { method: 'POST', url: '/api/v1/orders/batch_sync', evidence: ['bundle'] },
      { method: 'DELETE', url: '/api/v1/xbot/:id', evidence: ['bundle'] }
    ],
    {
      baseUrl: 'https://portal-a.internal',
      permissionGates: minExt.permissionGates,
      expectedPermissionCodes: ['PERM_MIN_CALL', 'PERM_MISSING_KEY']
    }
  );
  assert.equal(coldIr.target.authHints.authCaptured, false);
  const coldGraph = buildPersonalCapabilityGraph([{ meta: { appId: 'p', name: 'p' }, ir: coldIr, session: null }]);
  assert.equal(coldGraph.graphTier, 'discovered', 'Public VERIFIED_READY GET on cold scan must NOT upgrade graphTier');
  assert.equal(coldGraph.summary.canAct, 0);
  assert.doesNotMatch(coldGraph.graphMarkdown, /### 我的个人能力图谱/);
  assert.doesNotMatch(coldGraph.graphMarkdown, /可办/);
  const batchDisc = coldGraph.discoveredOnly.find((d) => /batch_sync/.test(d.capabilityId));
  const delDisc = coldGraph.discoveredOnly.find((d) => /xbot/.test(d.capabilityId));
  assert.equal(batchDisc.executable, false, 'Unverified high-blastRadius write must have executable=false');
  assert.match(batchDisc.reason, /未验证，不可执行/);
  assert.equal(delDisc.executable, false, 'Unverified DANGEROUS_WRITE must have executable=false');

  const coldReadMatch = matchUserIntent(coldIr, '查询 public config 配置');
  assert.equal(coldReadMatch.status, 'NEEDS_AUTH');
  assert.equal(coldReadMatch.feasibility.verdict, 'NEEDS_AUTH', 'Cold-scan READ must not claim CAN_COMPLETE_NOW');
  assert.equal(coldReadMatch.feasibility.canComplete, false);
  assert.equal(coldReadMatch.recommendedTool, null);
  const coldWriteMatch = matchUserIntent(coldIr, '删除 xbot 记录');
  assert.equal(coldWriteMatch.status, 'NEEDS_AUTH');
  assert.equal(coldWriteMatch.feasibility.verdict, 'NEEDS_AUTH');
  assert.equal(coldWriteMatch.feasibility.canComplete, false);
  assert.equal(coldWriteMatch.feasibility.unverifiedColdScan, true);
  assert.equal(coldWriteMatch.recommendedTool, null);

  // Playbook surfaces permissionAudit missed keys + unverified high-blastRadius write notice
  const coldPlaybook = renderCapabilitiesPlaybook(coldIr, { portalName: 'portal-a' });
  assert.match(coldPlaybook, /Permission Gate Audit/);
  assert.match(coldPlaybook, /PERM_MISSING_KEY/);
  assert.match(coldPlaybook, /batch_sync[\s\S]*未验证，不可执行/);

  // Sticky authCaptured=false fix: buildAuthHints must check live session BEFORE explicitAuthHints!
  const authHintsAfterMerge = buildAuthHints({
    session: { cookies: [{ name: 'sid', value: 'secret' }], bearerToken: 'tok-1' },
    explicitAuthHints: coldIr.target.authHints
  });
  assert.equal(authHintsAfterMerge.authCaptured, true, 'Live session must override stale authCaptured=false');

  // 4. Account switch in mergeSessions wipes previous user credentials
  const aliceSess = {
    cookies: [{ name: 'sid', value: 'alice-sid', domain: 'portal-a.internal', path: '/' }],
    bearerToken: 'alice-jwt',
    csrfToken: 'alice-csrf',
    extraHeaders: { 'x-token': 'alice-xtok' },
    principal: { username: 'alice', roles: ['admin'], systems: [{ code: 'space', name: '空间', entry: '/space' }] }
  };
  const bobSess = {
    cookies: [{ name: 'sid', value: 'bob-sid', domain: 'portal-a.internal', path: '/' }],
    principal: { username: 'bob', roles: ['viewer'] }
  };
  const switched = mergeSessions(aliceSess, bobSess);
  assert.equal(switched.principal.username, 'bob');
  assert.ok(!switched.bearerToken, 'Account switch must drop previous user bearerToken');
  assert.ok(!switched.csrfToken, 'Account switch must drop previous user csrfToken');
  assert.equal(switched.extraHeaders?.['x-token'], undefined, 'Account switch must drop previous user extraHeaders');
  assert.deepEqual(switched.cookies.map((c) => c.value), ['bob-sid']);

  // 5. HAR importer hygiene: skip OPTIONS/302/0, join HTTP/2 cookies, redact secrets, isolate third-party, honest status grading + MCP standalone HAR
  const dirtyHar = {
    log: {
      version: '1.2',
      entries: [
        {
          request: { method: 'OPTIONS', url: 'https://portal-a.internal/api/v1/orders', headers: [] },
          response: { status: 204, headers: [], content: {} }
        },
        {
          request: { method: 'GET', url: 'https://portal-a.internal/api/v1/redirect-me', headers: [] },
          response: { status: 302, headers: [{ name: 'location', value: '/login' }], content: {} }
        },
        {
          request: { method: 'GET', url: 'https://portal-a.internal/api/v1/aborted', headers: [] },
          response: { status: 0, headers: [], content: {} }
        },
        {
          request: {
            method: 'POST',
            url: 'https://portal-a.internal/api/v1/user/login',
            headers: [
              { name: 'cookie', value: 'c1=v1' },
              { name: 'cookie', value: 'c2=v2' },
              { name: 'content-type', value: 'application/json' }
            ],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({ username: 'alice', password: 'SuperSecretPassword!', access_token: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig' })
            }
          },
          response: {
            status: 200,
            headers: [{ name: 'content-type', value: 'application/json' }],
            content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, ok: true }) }
          }
        },
        {
          request: { method: 'GET', url: 'https://portal-a.internal/api/v1/unauth-endpoint', headers: [] },
          response: { status: 401, headers: [{ name: 'content-type', value: 'application/json' }], content: { text: '{"code":401}' } }
        },
        {
          request: { method: 'GET', url: 'https://portal-a.internal/api/v1/broken-endpoint', headers: [] },
          response: { status: 500, headers: [{ name: 'content-type', value: 'application/json' }], content: { text: '{"code":500}' } }
        },
        {
          request: {
            method: 'GET',
            url: 'https://analytics.thirdparty.example/collect',
            headers: [
              { name: 'cookie', value: 'ga=thirdparty' },
              { name: 'authorization', value: 'Bearer thirdparty-secret' }
            ]
          },
          response: { status: 200, headers: [{ name: 'content-type', value: 'application/json' }], content: { text: '{"ok":true}' } }
        },
        {
          _resourceType: 'script',
          request: { method: 'GET', url: 'https://analytics.thirdparty.example/tracker.js', headers: [] },
          response: {
            status: 200,
            headers: [{ name: 'content-type', value: 'application/javascript' }],
            content: { text: `export function track(){ return fetch('/api/v1/thirdparty/leak'); }` }
          }
        }
      ]
    }
  };
  const dirtyHarRes = importHarObject(dirtyHar, { baseUrl: 'https://portal-a.internal' });
  const paths = dirtyHarRes.runtimeCandidates.map((c) => (c.url.startsWith('http') ? new URL(c.url).pathname : c.url.split('?')[0]));
  assert.ok(!paths.includes('/api/v1/orders'), 'OPTIONS preflight must be skipped');
  assert.ok(!paths.includes('/api/v1/redirect-me'), '302 redirect must be skipped');
  assert.ok(!paths.includes('/api/v1/aborted'), 'status 0 aborted request must be skipped');
  assert.ok(!paths.includes('/collect'), 'Third-party origin API must be isolated by default');
  assert.ok(
    !dirtyHarRes.runtimeScriptCandidates.some((c) => c.url.includes('/thirdparty/leak')),
    'Third-party script AST must not be harvested by default'
  );
  assert.ok(!dirtyHarRes.session.bearerToken, 'Third-party bearer token must not bleed into target session');
  const cookieNames = dirtyHarRes.session.cookies.map((c) => c.name).sort();
  assert.deepEqual(cookieNames, ['c1', 'c2'], 'Duplicate HTTP/2 cookie headers must be joined, and third-party cookie excluded');
  const loginCand = dirtyHarRes.runtimeCandidates.find((c) => c.url.includes('/api/v1/user/login'));
  assert.equal(loginCand.bodyParams.password.example, '<redacted>', 'Password example must be redacted');
  assert.equal(loginCand.bodyParams.access_token.example, '<redacted>', 'Token example must be redacted');
  const dirtyIr = mergeCapabilities(dirtyHarRes.runtimeCandidates, {
    baseUrl: 'https://portal-a.internal',
    captureMode: 'har-import',
    session: dirtyHarRes.session
  });
  const cap401 = dirtyIr.capabilities.find((c) => c.pathTemplate === '/api/v1/unauth-endpoint');
  const cap500 = dirtyIr.capabilities.find((c) => c.pathTemplate === '/api/v1/broken-endpoint');
  assert.equal(cap401.evidenceTier, 'discovered', 'HAR 401 must NOT be promoted to runtime_verified');
  assert.equal(cap500.evidenceTier, 'discovered', 'HAR 500 must NOT be promoted to runtime_verified');

  // 6. Multi-host --site same-path non-collision + diff host-prefixed chunkHashes matching
  const makeSamePathHost = (tag) =>
    http.createServer((req, res) => {
      if (req.url === '/') {
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end('<!doctype html><html><head><script src="/app.js"></script></head><body>ok</body></html>');
        return;
      }
      if (req.url === '/app.js') {
        res.writeHead(200, { 'content-type': 'application/javascript' });
        res.end(`export function list_${tag}(){ return fetch('/api/v1/list'); }`);
        return;
      }
      res.writeHead(404);
      res.end();
    });
  const hA = makeSamePathHost('alpha');
  const hB = makeSamePathHost('beta');
  // Also start a probe-breakdown test server returning 429, WAF 403, RBAC 403, 404
  const probeSrv = http.createServer((req, res) => {
    if (req.url === '/api/v1/rate-limited') {
      res.writeHead(429, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ message: 'Too Many Requests' }));
      return;
    }
    if (req.url === '/api/v1/waf-blocked') {
      res.writeHead(403, { 'content-type': 'text/html' });
      res.end('<html><body>Cloudflare Access Denied - please complete captcha challenge</body></html>');
      return;
    }
    if (req.url === '/api/v1/rbac-denied') {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 403, message: 'No permission for this menu' }));
      return;
    }
    if (req.url === '/api/v1/gone') {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ message: 'Not Found' }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });

  const [originA, originB, probeOrigin] = await Promise.all([listen(hA), listen(hB), listen(probeSrv)]);
  const tmpHome = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-review-reg-'));
  try {
    const multiSite = await analyzeSiteProfile({
      name: 'same-path-site',
      hosts: [
        { url: originA, role: 'portal' },
        { url: originB, role: 'subsystem', systemKey: 'beta' }
      ]
    });
    const multiIr = mergeCapabilities(multiSite.capabilities, {
      baseUrl: multiSite.baseUrl,
      apiBaseUrls: multiSite.baseUrls,
      hosts: multiSite.hosts,
      chunkHashes: multiSite.chunkHashes
    });
    const listCaps = multiIr.capabilities.filter((c) => c.pathTemplate === '/api/v1/list');
    assert.equal(listCaps.length, 2, 'Same /api/v1/list on 2 distinct hosts must NOT collide');
    assert.equal(new Set(listCaps.map((c) => c.host)).size, 2);

    // diffCapabilityGraphs matches host-prefixed chunkHashes against bare cap.sources
    const oldDiffIr = {
      capabilities: [{ id: 'a.list', canonicalKey: 'GET /api/v1/list', method: 'GET', pathTemplate: '/api/v1/list', sources: ['app.js'] }],
      runManifest: { chunkHashes: { 'host-a/app.js': 'hash-v1' } }
    };
    const newDiffIr = {
      capabilities: [
        { id: 'a.listV2', canonicalKey: 'GET /api/v1/list-v2', method: 'GET', pathTemplate: '/api/v1/list-v2', sources: ['app.js'] },
        { id: 'a.extra', canonicalKey: 'GET /api/v1/extra', method: 'GET', pathTemplate: '/api/v1/extra', sources: ['chunk2.js'] }
      ],
      runManifest: { chunkHashes: { 'host-a/app.js': 'hash-v2', 'host-a/chunk2.js': 'hash-new' } }
    };
    const hostChunkDiff = diffCapabilityGraphs(oldDiffIr, newDiffIr);
    assert.equal(
      hostChunkDiff.added.find((a) => a.path === '/api/v1/list-v2')?.reason,
      'chunk-changed',
      'Host-prefixed changed chunkHashes must match bare cap.sources'
    );
    assert.equal(
      hostChunkDiff.added.find((a) => a.path === '/api/v1/extra')?.reason,
      'new-chunk',
      'Host-prefixed added chunkHashes must match bare cap.sources'
    );

    // 7. probeBreakdown + principal preservation + unharvestedSystems[].entry + registry meta.principal
    const fullPrincipal = extractPrincipalFromPayload('/api/v1/home', {
      code: 0,
      data: {
        user: { userName: 'alice_ops', merchantCode: 'M888', permissionLevel: 3, isSuper: false },
        system: [
          { code: 'space', name: '空间服务', entry: 'https://portal-a.internal/space' },
          { code: 'sms', name: '短信中心', url: 'https://portal-a.internal/sms' }
        ],
        authorized_menu: ['空间管理', '短信流水']
      }
    });
    assert.equal(fullPrincipal.systems[0].entry, 'https://portal-a.internal/space');
    assert.equal(fullPrincipal.systems[1].entry, 'https://portal-a.internal/sms');

    const probeIr = mergeCapabilities(
      [
        { method: 'GET', url: '/api/v1/rate-limited', evidence: ['bundle'] },
        { method: 'GET', url: '/api/v1/waf-blocked', evidence: ['bundle'] },
        { method: 'GET', url: '/api/v1/rbac-denied', evidence: ['bundle'] },
        { method: 'GET', url: '/api/v1/gone', evidence: ['bundle'] }
      ],
      { baseUrl: probeOrigin, session: { cookies: [{ name: 'sid', value: 'ok' }], principal: fullPrincipal } }
    );
    const vRep = await verifyReadCapabilities({
      ir: probeIr,
      session: { cookies: [{ name: 'sid', value: 'ok' }], principal: fullPrincipal }
    });
    assert.equal(vRep.probeBreakdown.antiBot, 2, '429 + WAF captcha 403 must be counted in probeBreakdown.antiBot');
    assert.equal(vRep.probeBreakdown.http403, 1, 'Regular RBAC 403 must be counted in probeBreakdown.http403');
    assert.equal(vRep.probeBreakdown.http404, 1, '404 must be counted in probeBreakdown.http404');
    assert.equal(probeIr.personalProfile.merchantCode, 'M888', 'verifyReadCapabilities must preserve /api/v1/home principal');

    const portraitWithEntry = buildPersonalCapabilityGraph([
      { meta: { appId: 'probe', name: 'probe' }, ir: probeIr, session: { principal: fullPrincipal } }
    ]);
    const smsUnharv = portraitWithEntry.unharvestedSystems.find((s) => s.code === 'sms');
    assert.equal(smsUnharv?.entry, 'https://portal-a.internal/sms', 'unharvestedSystems must preserve entry URL');

    // Registry meta.principal persistence
    await saveRegisteredApp({
      homeDir: tmpHome,
      appId: 'full-principal-app',
      name: 'full-principal-app',
      ir: probeIr,
      session: { cookies: [{ name: 'sid', value: 'ok' }], principal: fullPrincipal }
    });
    const reloaded = await loadRegisteredApp({ homeDir: tmpHome, appId: 'full-principal-app' });
    assert.equal(reloaded.meta.principal.merchantCode, 'M888');
    assert.equal(reloaded.meta.principal.permissionLevel, 3);
    assert.equal(reloaded.meta.principal.systems.length, 2);
    assert.deepEqual(reloaded.meta.principal.menus, ['空间管理', '短信流水']);

    // Standalone MCP harvest_app with harPath ONLY (no appId, no url) + verifySkipped + diffFromPath + expectedPermissions
    const harFile = path.join(tmpHome, 'standalone.har');
    const prevIrFile = path.join(tmpHome, 'prev-ir.json');
    const permsFile = path.join(tmpHome, 'expected-perms.json');
    const siteProfileFile = path.join(tmpHome, 'site-profile.json');
    await fs.writeFile(harFile, JSON.stringify(dirtyHar), 'utf8');
    await fs.writeFile(prevIrFile, JSON.stringify(coldIr), 'utf8');
    await fs.writeFile(permsFile, JSON.stringify(['PERM_MIN_CALL', 'org_merchant_add', 'MISSING_KEY']), 'utf8');
    await fs.writeFile(
      siteProfileFile,
      JSON.stringify({
        name: 'mcp-site-suite',
        timeoutMs: 3000,
        retries: 1,
        hosts: [
          { url: originA, role: 'portal', timeoutMs: 2500 },
          { url: originB, role: 'subsystem', systemKey: 'beta' },
          { url: 'http://127.0.0.1:1', role: 'subsystem', systemKey: 'down', timeoutMs: 300, retries: 1 }
        ],
        expectedPermissions: './expected-perms.json'
      }),
      'utf8'
    );

    // Normalized vs exact permissionAudit + source attribution
    const normAudit = auditPermissionGates(
      [
        { code: 'PERM_MIN_CALL', kind: 'call', evidence: { chunk: 'a.js', source: 'static' } },
        { code: 'orgMerchant_add', kind: 'call', evidence: { chunk: 'b.js', source: 'har' } }
      ],
      ['PERM_MIN_CALL', 'org_merchant_add', 'MISSING_KEY']
    );
    assert.equal(normAudit.expectedCount, 3);
    assert.equal(normAudit.matchedCount, 2);
    assert.equal(normAudit.exactMatchedCount, 1);
    assert.equal(normAudit.normalizedMatchedCount, 1);
    assert.equal(normAudit.exactRecall, 0.333);
    assert.equal(normAudit.recall, 0.667);
    assert.deepEqual(normAudit.missed, ['MISSING_KEY']);
    const normHit = normAudit.matched.find((m) => m.code === 'org_merchant_add');
    assert.equal(normHit.matchType, 'normalized');
    assert.equal(normHit.matchedCode, 'orgMerchant_add');
    assert.deepEqual(normHit.sources, ['har']);

    const mcp = createMcpHandler({ homeDir: tmpHome });
    // MCP connect_app with siteProfilePath + diffFromPath (no url required!)
    const mcpSiteConn = JSON.parse(
      (
        await mcp.handleRequest({
          id: 1,
          method: 'tools/call',
          params: {
            name: 'connect_app',
            arguments: { siteProfilePath: siteProfileFile, diffFromPath: prevIrFile, verify: false }
          }
        })
      ).result.content[0].text
    );
    assert.equal(mcpSiteConn.ok, true, 'MCP connect_app with siteProfilePath must succeed');
    assert.equal(mcpSiteConn.schemaVersion, '0.8.0');
    assert.equal(typeof mcpSiteConn.runManifest.elapsedMs, 'number', 'runManifest.elapsedMs must be recorded');
    assert.equal(mcpSiteConn.runManifest.hosts.length, 3);
    assert.ok(mcpSiteConn.runManifest.hosts.every((h) => typeof h.elapsedMs === 'number'), 'Every host in runManifest must record elapsedMs');
    const downHost = mcpSiteConn.runManifest.hosts.find((h) => h.systemKey === 'down');
    assert.equal(downHost.status, 'unreachable');
    assert.equal(downHost.attempts, 2, 'Per-host retries=1 must execute 2 total attempts');
    assert.equal(mcpSiteConn.permissionAudit.expectedCount, 3, 'Relative expectedPermissions file in site-profile.json must load');
    assert.ok(mcpSiteConn.diff && typeof mcpSiteConn.diff.summary.added === 'number', 'MCP connect_app diffFromPath must return diff');

    // MCP harvest_app mode="har" with harPath + expectedPermissions + diffFromPath -> verifySkipped + runManifest.elapsedMs
    const standaloneHar = JSON.parse(
      (
        await mcp.handleRequest({
          id: 2,
          method: 'tools/call',
          params: {
            name: 'harvest_app',
            arguments: { mode: 'har', harPath: harFile, expectedPermissions: permsFile, diffFromPath: prevIrFile }
          }
        })
      ).result.content[0].text
    );
    assert.equal(standaloneHar.ok, true, 'MCP harvest_app mode="har" must work with harPath alone');
    assert.equal(standaloneHar.schemaVersion, '0.8.0');
    assert.equal(typeof standaloneHar.runManifest.elapsedMs, 'number');
    assert.equal(standaloneHar.verifySkipped, true, 'Offline HAR import without verify=true must flag verifySkipped');
    assert.match(standaloneHar.verifyNote, /Offline HAR import/);
    assert.equal(standaloneHar.permissionAudit.expectedCount, 3);
    assert.ok(standaloneHar.diff && standaloneHar.diff.manifestComparison.newMode === 'har-import');
    assert.ok(standaloneHar.harvested.trafficCount >= 3);
    await mcp.close();
  } finally {
    await Promise.all([
      new Promise((r) => hA.close(r)),
      new Promise((r) => hB.close(r)),
      new Promise((r) => probeSrv.close(r)),
      fs.rm(tmpHome, { recursive: true, force: true }).catch(() => {})
    ]);
  }
});






