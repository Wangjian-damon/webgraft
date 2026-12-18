import test from 'node:test';
import assert from 'node:assert/strict';
import { extractFromCode } from '../src/extract/ast-extractor.mjs';

test('Exp5-1: Lexical scope isolation prevents colliding minified short constants from corrupting sibling modules', () => {
  const bundle = `
    function moduleOrders() {
      const e = "/api/v1";
      const c = "/orders";
      return fetch(e + c + "/list");
    }
    function moduleInvoices() {
      const e = "/api/v2";
      const c = "/invoices";
      return fetch(e + c + "/search", { method: "POST", body: JSON.stringify({ page: 1 }) });
    }
    function moduleNestedClosure() {
      const e = "/api/v3";
      function loadSummary() {
        return fetch(e + "/reports/summary");
      }
      return loadSummary;
    }
  `;
  const ext = extractFromCode(bundle, 'dist/app.js');
  const urls = new Set(ext.capabilities.map((c) => `${c.method} ${c.url}`));
  assert.ok(urls.has('GET /api/v1/orders/list'), `Expected /api/v1/orders/list, got ${[...urls]}`);
  assert.ok(urls.has('POST /api/v2/invoices/search'), `Expected /api/v2/invoices/search, got ${[...urls]}`);
  assert.ok(urls.has('GET /api/v3/reports/summary'), `Expected /api/v3/reports/summary from enclosing closure, got ${[...urls]}`);
  assert.equal(urls.has('GET /api/v2/invoices/list'), false, 'Must NOT corrupt moduleOrders with moduleInvoices constants');
  assert.equal(urls.has('GET /api/v3/invoices/list'), false, 'Must NOT leak moduleNestedClosure constant into sibling');
});

test('Exp5-2: Modern TS type aliases, interface extends, intersections, destructured params & nullable unions', () => {
  const tsCode = `
    interface BaseAudit {
      tenantId: string;
      operatorId?: string;
    }
    interface CloseDealReq extends BaseAudit {
      dealId: string;
      reason?: string | null;
    }
    type UpdateTicketReq = {
      ticketId: string;
      priority: 'low' | 'high';
      retryCount?: number | null;
      urgent?: boolean | null;
    };
    type ExportReq = BaseAudit & {
      format: 'csv' | 'xlsx';
      limit?: number | undefined;
    };
    export function updateTicket({ ticketId, priority, retryCount, urgent }: UpdateTicketReq) {
      return request({ url: '/api/v1/tickets/update', method: 'post', data: { ticketId, priority, retryCount, urgent } });
    }
    export function closeDeal(payload: CloseDealReq) {
      return request({ url: '/api/v1/deals/close', method: 'post', data: payload });
    }
    export function exportRecords(req: ExportReq) {
      return request({ url: '/api/v1/records/export', method: 'post', data: req });
    }
  `;
  const ext = extractFromCode(tsCode, 'src/api/crm.ts', { evidenceTag: 'repo' });
  const ticketCap = ext.capabilities.find((c) => c.url === '/api/v1/tickets/update');
  assert.ok(ticketCap);
  assert.equal(ticketCap.bodyParams.ticketId?.required, true);
  assert.equal(ticketCap.bodyParams.ticketId?.type, 'string');
  assert.equal(ticketCap.bodyParams.priority?.required, true);
  assert.deepEqual(ticketCap.bodyParams.priority?.enum, ['low', 'high']);
  assert.equal(ticketCap.bodyParams.retryCount?.required, false);
  assert.equal(ticketCap.bodyParams.retryCount?.type, 'number', 'number | null must stay number, not string');
  assert.equal(ticketCap.bodyParams.urgent?.required, false);
  assert.equal(ticketCap.bodyParams.urgent?.type, 'boolean', 'boolean | null must stay boolean, not string');

  const dealCap = ext.capabilities.find((c) => c.url === '/api/v1/deals/close');
  assert.ok(dealCap);
  assert.equal(dealCap.bodyParams.tenantId?.required, true, 'Must inherit required base interface field');
  assert.equal(dealCap.bodyParams.operatorId?.required, false, 'Must inherit optional base interface field');
  assert.equal(dealCap.bodyParams.dealId?.required, true);
  assert.equal(dealCap.bodyParams.reason?.type, 'string');

  const exportCap = ext.capabilities.find((c) => c.url === '/api/v1/records/export');
  assert.ok(exportCap);
  assert.equal(exportCap.bodyParams.tenantId?.required, true, 'Must resolve TS intersection type');
  assert.equal(exportCap.bodyParams.format?.required, true);
  assert.equal(exportCap.bodyParams.limit?.type, 'number');
});

test('Exp5-3: Permission constant-table does not flood FPs from mixed constant bags while preserving minified perm tables', () => {
  const code = `
    const APP_CONSTS = {
      PERM_ORDER_APPROVE: "erp:order:approve",
      STATUS_OPEN: "open",
      THEME_DARK: "dark",
      DEFAULT_LOCALE: "zh_CN",
      TAB_OVERVIEW: "overview"
    };
    const m = {
      A: "erp:billing:view",
      B: "erp:billing:export"
    };
    const AUTH_CODES = {
      INVOICE_EXPORT: "erp:invoice:export"
    };
    export function guard() {
      return hasPermission(APP_CONSTS.PERM_ORDER_APPROVE) && hasPermission(m.A);
    }
  `;
  const ext = extractFromCode(code, 'dist/perms.js');
  const codes = new Set(ext.permissionGates.map((g) => g.code));
  assert.ok(codes.has('erp:order:approve'), 'Referenced perm from mixed bag must be extracted');
  assert.ok(codes.has('erp:invoice:export'), 'Explicitly named AUTH_CODES table must be extracted');
  assert.ok(codes.has('erp:billing:view'), 'Referenced minified homogeneous perm table item must be extracted');
  assert.ok(codes.has('erp:billing:export'), 'Sibling entry in minified homogeneous perm table must be extracted');
  assert.equal(codes.has('open'), false, 'Plain status word in mixed bag must NOT leak as permissionGate');
  assert.equal(codes.has('dark'), false, 'Theme word in mixed bag must NOT leak as permissionGate');
  assert.equal(codes.has('zh_CN'), false, 'Locale string in mixed bag must NOT leak as permissionGate');
  assert.equal(codes.has('overview'), false, 'Tab name in mixed bag must NOT leak as permissionGate');
});

test('Exp5-4: Webpack/Rspack hoisted chunk hash maps & name maps are discovered cleanly', () => {
  const code = `
    const h = { 12: "aa11bb22", 34: "cc33dd44" };
    const n = { 12: "orders-chunk", 34: "invoices-chunk" };
    export const loadChunkUrl = (id) => "assets/" + (n[id] || id) + "." + h[id] + ".js";
  `;
  const ext = extractFromCode(code, 'dist/runtime.js');
  assert.ok(ext.chunkImports.includes('assets/orders-chunk.aa11bb22.js'), `Got ${JSON.stringify(ext.chunkImports)}`);
  assert.ok(ext.chunkImports.includes('assets/invoices-chunk.cc33dd44.js'), `Got ${JSON.stringify(ext.chunkImports)}`);
});
