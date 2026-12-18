import { extractFromCode } from '../src/extract/ast-extractor.mjs';
import { mergeCapabilities, validateIrContract } from '../src/ir/schema.mjs';
import { reconcileIrAgainstGroundTruth } from '../src/eval/reconcile.mjs';

function round3(n) {
  return Math.round(n * 1000) / 1000;
}

/**
 * Deterministically synthesize a ~1.2 MB realistic minified enterprise Webpack/Vite bundle
 * containing noisy vendor/UI boilerplate (React/Vue createElement trees, SVG paths, i18n
 * dictionaries, router tables, non-API constant bags, CSS tokens, static asset paths)
 * interleaved with 12 real API endpoints and 4 genuine permission gates.
 */
export function buildRealisticMinifiedStressBundle() {
  const blocks = [];

  // Realistic vendor / UI / router / SVG / i18n noise generator (repeated to reach ~1.2 MB)
  const noiseChunk = (i) => `
    function UIWidget_${i}(e, t) {
      const s = { path: "/settings/panel-${i}", component: () => null, meta: { title: "Panel ${i}", icon: "grid" } };
      const cfg = { method: "render", url: "/assets/icons/icon-${i}.svg", status: "active", theme: "dark", locale: "zh_CN" };
      const svg = "M12 ${i % 90}L20 12C20 16.4183 16.4183 20 12 20H4V4H12Z";
      const dict = {
        TITLE_${i}: "Enterprise Module ${i}",
        DESC_${i}: "Manage items, invoices, assets and settings in workspace ${i}",
        STATUS_OPEN: "open",
        STATUS_CLOSED: "closed",
        COLOR_PRIMARY: "#1677ff",
        FONT_URL: "https://fonts.googleapis.com/css2?family=Inter&v=${i}",
        SVG_NS: "http://www.w3.org/2000/svg",
        DOC_LINK: "/docs/guide-${i}.md",
        IMG_LOGO: "/static/images/logo-${i}.png",
        CSS_FILE: "/assets/style-${i}.css"
      };
      return React.createElement("div", { className: "card-${i}", accessKey: "k", key: "row_${i}", "data-route": s.path },
        React.createElement("span", { title: dict.TITLE_${i}, code: "not-a-perm-${i}" }, svg, cfg.status)
      );
    }
    const routeTable_${i} = [
      { path: "/dashboard/view-${i}", component: () => import("./vendor-ui-${i}.js") },
      { path: "/reports/section-${i}", element: UIWidget_${i} }
    ];
  `;

  // Section 1: 260 noisy blocks (~300 KB)
  for (let i = 0; i < 260; i++) blocks.push(noiseChunk(i));

  // Real API Module A (scoped short vars + axios.create + permission check on mixed bag)
  blocks.push(`
    import axios from "axios";
    const mA = axios.create({ baseURL: "/stress-api", timeout: 8000 });
    function modOrdersA() {
      const e = "/v1";
      const p = "/orders";
      return [
        mA.get(e + p + "/list", { params: { page: 1, status: "open" } }),
        mA.post(e + p + "/create", { customerId: "C1", amount: 100 })
      ];
    }
    function modOrdersB() {
      const e = "/v2";
      const p = "/orders";
      return mA.delete(e + p + "/" + encodeURIComponent(id));
    }
    const MIXED_BAG_STRESS = {
      PERM_ORDER_EXPORT: "stress:order:export",
      THEME_LIGHT: "light",
      STATUS_DRAFT: "draft",
      LOCALE_EN: "en_US"
    };
    export const allowExportStress = () => hasPermission(MIXED_BAG_STRESS.PERM_ORDER_EXPORT);
  `);

  // Section 2: 340 noisy blocks (~400 KB)
  for (let i = 260; i < 600; i++) blocks.push(noiseChunk(i));

  // Real API Module B (Array.join + new URL + GraphQL fragment + Vue directive + AuthBtn)
  blocks.push(`
    const FRAG_ITEM = \`fragment ItemFields on Item { id sku qty }\`;
    const Q_ITEMS = \`\${FRAG_ITEM}
      query ListWarehouseItems($warehouseId: ID!, $limit: Int) {
        warehouseItems(warehouseId: $warehouseId, limit: $limit) { ...ItemFields }
      }\`;
    const M_ADJUST = \`\${FRAG_ITEM}
      mutation AdjustStock($sku: String!, $delta: Int!) {
        adjustStock(sku: $sku, delta: $delta) { ...ItemFields }
      }\`;
    export function queryItems(warehouseId, limit) {
      return fetch("/graphql", { method: "POST", body: JSON.stringify({ query: Q_ITEMS, variables: { warehouseId, limit } }) });
    }
    export function adjustStock(sku, delta) {
      return fetch("/graphql", { method: "POST", body: JSON.stringify({ query: M_ADJUST, variables: { sku, delta } }) });
    }
    export function approveBatch(batchId) {
      return fetch(["/stress-api", "v1", "batches", batchId, "approve"].join("/"), { method: "POST" });
    }
    export function fetchLedger(accountId) {
      return fetch(new URL("/stress-api/v1/ledger/" + encodeURIComponent(accountId), window.location.origin).toString());
    }
    export function StressToolbar() {
      return [
        React.createElement(AuthBtn, { buttonKey: "STRESS_BATCH_APPROVE", customPath: "/batches" }, "Approve"),
        withDirectives(h("button"), [[resolveDirective("hasPermi"), ["STRESS_LEDGER_VIEW"]]])
      ];
    }
  `);

  // Section 3: 360 noisy blocks (~420 KB)
  for (let i = 600; i < 960; i++) blocks.push(noiseChunk(i));

  // Real API Module C (REST endpoints + dangerous GET + route meta perm + tRPC + Vite chunk map)
  blocks.push(`
    export const listAssetsBiz = () => fetch("/assets/inventory/list");
    export const revokeApiKeyGet = (keyId) => fetch("/stress-api/v1/keys/revoke/" + encodeURIComponent(keyId));
    export const listAlertsTrpc = (teamId) => trpc.alerts.listActive.query({ teamId });
    export const muteAlertTrpc = (alertId) => trpc.alerts.muteOne.mutate({ alertId });
    export const listHealth = () => fetch("/stress-api/v1/health");
    const stressRoutes = [
      { path: "/stress/admin", component: () => null, meta: { permission: "stress:admin:access" } }
    ];
    const stressChunkHashes = { 1: "B9xK2m4p", 2: "Cg3fK9pL" };
    export const loadStressChunk = (k) => "assets/mod-" + stressChunkHashes[k] + ".js";
  `);

  const code = blocks.join('\n');
  return {
    filename: 'dist/assets/app-stress-1mb.js',
    code,
    bytes: Buffer.byteLength(code, 'utf8'),
    expectedChunkHashes: ['B9xK2m4p', 'Cg3fK9pL'],
    groundTruth: {
      expectedEndpoints: [
        { method: 'GET', path: '/stress-api/v1/orders/list', safety: 'READ', safetyConflict: false },
        { method: 'POST', path: '/stress-api/v1/orders/create', safety: 'WRITE', safetyConflict: false },
        { method: 'DELETE', path: '/stress-api/v2/orders/:id', safety: 'DANGEROUS_WRITE', safetyConflict: false },
        {
          method: 'POST',
          path: '/graphql',
          operationName: 'ListWarehouseItems',
          safety: 'READ',
          safetyConflict: false,
          expectedBodyParams: { warehouseId: { required: true }, limit: { required: false } }
        },
        {
          method: 'POST',
          path: '/graphql',
          operationName: 'AdjustStock',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: { sku: { required: true }, delta: { required: true } }
        },
        { method: 'POST', path: '/stress-api/v1/batches/:batchId/approve', safety: 'WRITE', safetyConflict: false },
        { method: 'GET', path: '/stress-api/v1/ledger/:accountId', safety: 'READ', safetyConflict: false },
        { method: 'GET', path: '/assets/inventory/list', safety: 'READ', safetyConflict: false },
        { method: 'GET', path: '/stress-api/v1/keys/revoke/:keyId', safety: 'DANGEROUS_WRITE', safetyConflict: true },
        { method: 'GET', path: '/api/trpc/alerts.listActive', safety: 'READ', safetyConflict: false },
        { method: 'POST', path: '/api/trpc/alerts.muteOne', safety: 'WRITE', safetyConflict: false },
        { method: 'GET', path: '/stress-api/v1/health', safety: 'READ', safetyConflict: false }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: [
        '/settings/panel-0',
        '/dashboard/view-0',
        '/assets/icons/icon-0.svg',
        '/docs/guide-0.md',
        '/static/images/logo-0.png',
        '/assets/style-0.css'
      ],
      expectedPermissionGates: [
        'stress:order:export',
        'STRESS_BATCH_APPROVE',
        'STRESS_LEDGER_VIEW',
        'stress:admin:access'
      ]
    }
  };
}

export async function runL4ScaleStressBench() {
  const fixture = buildRealisticMinifiedStressBundle();
  const t0 = performance.now();
  const ext = extractFromCode(fixture.code, fixture.filename, { evidenceTag: 'bundle' });
  const ir = mergeCapabilities(ext.capabilities, {
    baseUrl: 'https://stress.corp.test',
    apiBaseUrls: ext.baseUrls,
    unresolved: ext.unresolved,
    permissionGates: ext.permissionGates,
    prefixHints: ext.prefixHints
  });
  const elapsedMs = Math.round((performance.now() - t0) * 10) / 10;
  if (ir.runManifest) ir.runManifest.elapsedMs = elapsedMs;

  const contract = validateIrContract(ir, { requireElapsedMs: true });
  const recon = reconcileIrAgainstGroundTruth(ir, fixture.groundTruth, { closedWorld: true });

  const joinedChunks = (ext.chunkImports || []).join('\n');
  let chunkHits = 0;
  const missingChunks = [];
  for (const h of fixture.expectedChunkHashes) {
    if (joinedChunks.includes(h)) chunkHits += 1;
    else missingChunks.push(h);
  }
  const chunkRecall = round3(chunkHits / fixture.expectedChunkHashes.length);
  const latencyBudgetMs = 800;
  const latencyBudgetPassed = elapsedMs <= latencyBudgetMs;

  return {
    bundleBytes: fixture.bytes,
    bundleKb: Math.round(fixture.bytes / 1024),
    elapsedMs,
    latencyBudgetMs,
    latencyBudgetPassed,
    contractOk: contract.ok,
    contractErrors: contract.errors,
    safetyFalseNegatives: recon.metrics.safetyFalseNegatives,
    endpointPrecision: recon.metrics.precision,
    endpointRecall: recon.metrics.recall,
    endpointF1: recon.metrics.f1,
    permissionPrecision: recon.metrics.permissionPrecision,
    permissionRecall: recon.metrics.permissionRecall,
    permissionF1: recon.metrics.permissionF1,
    chunkRecall,
    falsePositives: recon.falsePositives,
    missingEndpoints: recon.missingEndpoints,
    extraPermissionGates: recon.extraPermissionGates,
    missingPermissionGates: recon.missingPermissionGates,
    missingChunks,
    passed:
      contract.ok &&
      recon.passed &&
      missingChunks.length === 0 &&
      latencyBudgetPassed
  };
}
