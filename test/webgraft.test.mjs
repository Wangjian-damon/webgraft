import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startEnterpriseErpFixture } from '../fixtures/enterprise-erp/server.mjs';
import { startHeterogeneousPortalFixture } from '../fixtures/heterogeneous-portal/server.mjs';
import { analyzeLiveUrl, analyzeLocalDirectory } from '../src/extract/bundle-loader.mjs';
import { buildAuthHints, classifySafetyDetailed, mergeCapabilities, resolveUnresolvedWithRuntimeTraffic } from '../src/ir/schema.mjs';
import {
  CdpConnection,
  captureSessionViaCdp,
  connectRawWebSocket,
  createPageFetchPool,
  extractLowcodeDataSourceCandidates,
  extractStorageTokens,
  isAllowedApiOrigin,
  isAuthTransitionUrl
} from '../src/cdp/browser.mjs';
import { executeCapability, findCompanionReadDetailCap, validatePreFlight, verifyReadCapabilities } from '../src/runtime/executor.mjs';
import { createMcpHandler } from '../src/mcp/server.mjs';
import { extractFromCode } from '../src/extract/ast-extractor.mjs';
import { extractFromOpenApiSpec } from '../src/extract/openapi-loader.mjs';
import { diffCapabilityGraphs } from '../src/runtime/diff.mjs';
import { runInitSetup } from '../src/init/setup.mjs';
import { buildCompactCapabilityIndex, matchUserIntent } from '../src/runtime/intent-router.mjs';
import { applyPersonalScopeToIr, extractPrincipalFromPayload } from '../src/runtime/capability-graph.mjs';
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

    // 9. Zero-UI Bridge 6-tool MCP protocol verification (connect_app, list_apps, match_intent, describe_capability, run_read, run_write)
    const mcp = createMcpHandler({ ir, session: adminCapture.session, portalName: 'acme-erp' });
    const toolsReply = await mcp.handleRequest({ id: 1, method: 'tools/list' });
    assert.equal(toolsReply.result.tools.length, 6);
    const toolsChars = JSON.stringify(toolsReply.result.tools).length;
    assert.ok(toolsChars < 3400, `Expected lean MCP tool schema (<850 tokens), got ${toolsChars} chars`);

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
    assert.match(skillText, /Strict Read vs Write Separation/);
    assert.match(res.claudeCodeCmd, /claude mcp add webgraft/);
    assert.deepEqual(res.recommendedHarnessPermissions.askEveryTime, ['run_write']);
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

  // P0b: When common.pwd (WRITE) DOES exist, "修改 common 密码" and "重置用户密码" MUST route to WRITE with NEEDS_CONFIRMATION!
  const withPwdIr = mergeCapabilities(
    [...portalAIr.capabilities.map((c) => ({ ...c, url: c.pathTemplate })), { method: 'POST', url: '/api/v1/common/pwd', evidence: ['bundle'] }],
    { baseUrl: 'https://portal-a.internal' }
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
      { baseUrl: 'https://portal-a.internal' }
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





