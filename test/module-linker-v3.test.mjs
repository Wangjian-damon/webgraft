import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { analyzeLocalDirectory, analyzeLiveUrl } from '../src/extract/bundle-loader.mjs';
import { mergeCapabilities } from '../src/ir/schema.mjs';

test('Exp7-1: analyzeLocalDirectory links cross-file axios clients, barrel re-exports, @/ aliases, constants & transitive TS types', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-exp7-repo-'));
  try {
    const files = {
      'src/utils/http.ts': `import axios from 'axios';
export const erpClient = axios.create({ baseURL: '/erp-api', withCredentials: true });
export const billingClient = axios.create({ baseURL: '/billing-api', withCredentials: true });
export default erpClient;`,
      'src/api/shared/base.ts': `export interface AuditMeta {
  tenantId: string;
  traceId?: string | null;
}`,
      'src/api/shared/urls.ts': `export const API_VER = '/v2';
export const ORDER_URLS = { LIST: '/orders/list', CANCEL: '/orders/cancel' };
export const BILLING_URLS = { SUMMARY: '/invoices/summary' };`,
      'src/api/shared/index.ts': `export * from './base';
export { ORDER_URLS as ORDERS_API, API_VER } from './urls';`,
      'src/api/orders/types.ts': `import type { AuditMeta } from '../shared';
export interface CancelOrderReq extends AuditMeta {
  orderId: string;
  reason: string;
  refundAmount?: number | null;
}`,
      'src/api/orders/service.ts': `import erpHttp, { billingClient } from '@/utils/http';
import { ORDERS_API, API_VER } from '../shared';
import { BILLING_URLS } from '../shared/urls';
import type { CancelOrderReq } from './types';

export function listOrders() {
  return erpHttp.get(API_VER + ORDERS_API.LIST);
}
export function cancelOrder(payload: CancelOrderReq) {
  return erpHttp.post(API_VER + ORDERS_API.CANCEL, payload);
}
export function getBillingSummary(month: string) {
  return billingClient.get(BILLING_URLS.SUMMARY, { params: { month } });
}`
    };

    for (const [rel, content] of Object.entries(files)) {
      const abs = path.join(tmpDir, rel);
      await fs.mkdir(path.dirname(abs), { recursive: true });
      await fs.writeFile(abs, content, 'utf8');
    }

    const res = await analyzeLocalDirectory(tmpDir, { evidenceTag: 'repo' });
    const ir = mergeCapabilities(res.capabilities, {
      baseUrl: 'https://erp-mono.corp.test',
      apiBaseUrls: res.baseUrls,
      unresolved: res.unresolved,
      prefixHints: res.prefixHints
    });

    const listCap = ir.capabilities.find((c) => c.method === 'GET' && c.pathTemplate === '/erp-api/v2/orders/list');
    assert.ok(listCap, `Missing GET /erp-api/v2/orders/list; got ${JSON.stringify(ir.capabilities.map((c) => `${c.method} ${c.pathTemplate}`))}`);

    const cancelCap = ir.capabilities.find((c) => c.method === 'POST' && c.pathTemplate === '/erp-api/v2/orders/cancel');
    assert.ok(cancelCap, 'Missing POST /erp-api/v2/orders/cancel');
    assert.equal(cancelCap.bodyParams.tenantId?.required, true, 'Must resolve 3-hop inherited AuditMeta.tenantId');
    assert.equal(cancelCap.bodyParams.traceId?.required, false);
    assert.equal(cancelCap.bodyParams.orderId?.required, true);
    assert.equal(cancelCap.bodyParams.reason?.required, true);
    assert.equal(cancelCap.bodyParams.refundAmount?.type, 'number');

    const billingCap = ir.capabilities.find((c) => c.method === 'GET' && c.pathTemplate === '/billing-api/invoices/summary');
    assert.ok(billingCap, 'Missing GET /billing-api/invoices/summary from named billingClient');
    assert.equal(billingCap.queryParams.month?.required, true);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
});

test('Exp7-2: analyzeLiveUrl links cross-chunk ESM imports (shared axios client + path constants)', async () => {
  const srv = http.createServer((req, res) => {
    if (req.url === '/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<script type="module" src="/assets/index-1122aabb.js"></script>');
      return;
    }
    if (req.url === '/assets/index-1122aabb.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`
        import { c as e, P as t } from "./shared-3344ccdd.js";
        export const listItems = () => e.get(t.LIST);
        export const createItem = (d) => e.post(t.CREATE, d);
      `);
      return;
    }
    if (req.url === '/assets/shared-3344ccdd.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(`
        import axios from "axios";
        export const c = axios.create({ baseURL: "/erp-api" });
        export const P = { LIST: "/orders/list", CREATE: "/orders/create" };
      `);
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', () => r(undefined)));
  const addr = srv.address();
  const baseUrl = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;
  try {
    const res = await analyzeLiveUrl(baseUrl, { allowCrossOrigin: false });
    const ir = mergeCapabilities(res.capabilities, { baseUrl, apiBaseUrls: res.baseUrls });
    const sigs = new Set(ir.capabilities.map((c) => `${c.method} ${c.pathTemplate}`));
    assert.ok(sigs.has('GET /erp-api/orders/list'), `Expected GET /erp-api/orders/list, got ${[...sigs]}`);
    assert.ok(sigs.has('POST /erp-api/orders/create'), `Expected POST /erp-api/orders/create, got ${[...sigs]}`);
  } finally {
    srv.closeAllConnections?.();
    await new Promise((r) => srv.close(() => r(undefined)));
  }
});
