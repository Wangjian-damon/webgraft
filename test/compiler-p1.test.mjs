import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { extractFromCode } from '../src/extract/ast-extractor.mjs';
import { extractFromOpenApiSpec } from '../src/extract/openapi-loader.mjs';
import { analyzeLiveUrl } from '../src/extract/bundle-loader.mjs';
import { mergeCapabilities } from '../src/ir/schema.mjs';

function startLocalServer(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        port,
        baseUrl: `http://127.0.0.1:${port}`,
        close: () =>
          new Promise((r) => {
            srv.closeAllConnections?.();
            srv.close(() => r(undefined));
          })
      });
    });
  });
}

test('P1-1: axios.create({ baseURL }) consumer functions with static URLs are NOT misclassified as wrapper functions', () => {
  const code = `import axios from "axios";
const e = axios.create({ baseURL: "/prod-api" });
export const listLogs = (t) => e.get("/monitor/logininfor/list", { params: { ipaddr: t } });
export const unlockUser = (t) => e.get("/monitor/logininfor/unlock/" + t);`;
  const ext = extractFromCode(code, 'monitor.js');
  const ir = mergeCapabilities(ext.capabilities, { baseUrl: 'https://ruoyi.test', apiBaseUrls: ext.baseUrls });
  const paths = ir.capabilities.map((c) => `${c.method} ${c.pathTemplate}`);
  assert.ok(paths.includes('GET /prod-api/monitor/logininfor/list'), `Missing listLogs endpoint; got ${JSON.stringify(paths)}`);
  assert.ok(paths.includes('GET /prod-api/monitor/logininfor/unlock/:param0'));
});

test('P1-2: OpenAPI loader resolves $ref, allOf, schema.required, multipart, full server URL prefix, and honest schemaCompleteness', () => {
  const oa = extractFromOpenApiSpec({
    openapi: '3.0.3',
    servers: [{ url: 'https://api.corp.test/api/v1' }],
    components: {
      schemas: {
        Base: { type: 'object', required: ['operatorId'], properties: { operatorId: { type: 'string' } } },
        CreateOrder: {
          allOf: [
            { $ref: '#/components/schemas/Base' },
            {
              type: 'object',
              required: ['customerId', 'amount'],
              properties: {
                customerId: { type: 'string' },
                amount: { type: 'number' },
                note: { type: 'string' }
              }
            }
          ]
        }
      }
    },
    paths: {
      '/orders/create': {
        post: {
          operationId: 'createOrder',
          requestBody: {
            required: true,
            content: { 'application/json': { schema: { $ref: '#/components/schemas/CreateOrder' } } }
          }
        }
      },
      '/receipts/upload': {
        post: {
          operationId: 'uploadReceipt',
          requestBody: {
            required: true,
            content: {
              'multipart/form-data': {
                schema: { type: 'object', required: ['file'], properties: { file: { type: 'string', format: 'binary' } } }
              }
            }
          }
        }
      },
      '/orders/broken-ref': {
        post: {
          operationId: 'brokenRef',
          requestBody: {
            required: true,
            content: { 'application/json': { schema: { $ref: '#/components/schemas/DoesNotExist' } } }
          }
        }
      }
    }
  });

  const ir = mergeCapabilities(oa.capabilities, { baseUrl: 'https://api.corp.test', apiBaseUrls: oa.baseUrls });
  const createCap = ir.capabilities.find((c) => c.pathTemplate === '/api/v1/orders/create');
  assert.ok(createCap, `Expected /api/v1/orders/create; got ${JSON.stringify(ir.capabilities.map((c) => c.pathTemplate))}`);
  assert.equal(createCap.bodyParams.operatorId?.required, true);
  assert.equal(createCap.bodyParams.customerId?.required, true);
  assert.equal(createCap.bodyParams.amount?.required, true);
  assert.equal(createCap.bodyParams.note?.required, false);
  assert.equal(createCap.schemaCompleteness, 'full');

  const uploadCap = ir.capabilities.find((c) => c.pathTemplate === '/api/v1/receipts/upload');
  assert.ok(uploadCap);
  assert.equal(uploadCap.contentType, 'multipart/form-data');
  assert.equal(uploadCap.bodyParams.file?.required, true);

  const brokenCap = ir.capabilities.find((c) => c.pathTemplate === '/api/v1/orders/broken-ref');
  assert.ok(brokenCap);
  assert.equal(brokenCap.schemaCompleteness, 'none', 'Unresolved OpenAPI $ref with 0 bodyParams must NOT claim full');
});

test('P1-3: BinaryExpression + encodeURIComponent, Pass 2c word boundaries, business /assets/* paths, Vue <template> directives & ternary alternate chunks', () => {
  const js = `export const getUser = (id) => fetch("/api/v1/users/" + encodeURIComponent(id));
export const listAssets = () => fetch("/assets/list");
const M = { ASSET_LIST: "/api/v1/asset/list", MODEL_INFO: "/api/v1/model/info", ADDR_QUERY: "/api/v1/address/query", OFFSET_SUM: "/api/v1/offset/summary" };
const chunk = (e) => "static/js/async/" + e + "." + (e === 101 ? "a1b2c3d4" : "e5f6a7b8") + ".js";
export { M, chunk };`;
  const ext = extractFromCode(js, 'app.js');
  const ir = mergeCapabilities(ext.capabilities, { baseUrl: 'https://erp.test' });
  assert.ok(ir.capabilities.some((c) => c.method === 'GET' && c.pathTemplate === '/api/v1/users/:id' || c.pathTemplate === '/api/v1/users/:param0'));
  assert.ok(ir.capabilities.some((c) => c.method === 'GET' && c.pathTemplate === '/assets/list'));
  assert.ok(ir.capabilities.some((c) => c.method === 'GET' && c.pathTemplate === '/api/v1/asset/list'));
  assert.ok(ir.capabilities.some((c) => c.method === 'GET' && c.pathTemplate === '/api/v1/model/info'));
  assert.ok(ir.capabilities.some((c) => c.method === 'GET' && c.pathTemplate === '/api/v1/address/query'));
  assert.ok(ir.capabilities.some((c) => c.method === 'GET' && c.pathTemplate === '/api/v1/offset/summary'));
  assert.ok(ext.chunkImports.some((u) => u.includes('a1b2c3d4')));
  assert.ok(ext.chunkImports.some((u) => u.includes('e5f6a7b8')), `Missing ternary alternate chunk; got ${JSON.stringify(ext.chunkImports)}`);

  const vueSfc = `<template>
  <el-button v-hasPermi="['system:user:export', 'system:user:remove']">Op</el-button>
  <el-button v-permission="'system:user:add'">Add</el-button>
</template>
<script setup>
export const ping = () => fetch('/api/v1/ping');
</script>`;
  const vueExt = extractFromCode(vueSfc, 'User.vue', { evidenceTag: 'repo' });
  const permCodes = vueExt.permissionGates.map((g) => g.code);
  assert.ok(permCodes.includes('system:user:export'));
  assert.ok(permCodes.includes('system:user:remove'));
  assert.ok(permCodes.includes('system:user:add'));
});

test('P1-4: analyzeLiveUrl uses post-redirect finalPageUrl origin, hashes inline scripts, and reports chunk truncation', async () => {
  let inlineRev = '1111aaaa';
  const targetSrv = await startLocalServer((req, res) => {
    if (req.url === '/app') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<script>window.__MAP__ = { 1: "${inlineRev}" };</script><script src="/main.js"></script><script src="/extra1.js"></script><script src="/extra2.js"></script>`);
      return;
    }
    if (req.url === '/main.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end('export const getItems = () => fetch("/api/v1/items/list");');
      return;
    }
    res.writeHead(200, { 'content-type': 'application/javascript' });
    res.end('export const noop = 1;');
  });
  const redirectSrv = await startLocalServer((req, res) => {
    res.writeHead(302, { location: `${targetSrv.baseUrl}/app` });
    res.end();
  });

  try {
    const r1 = await analyzeLiveUrl(`${redirectSrv.baseUrl}/start`, { allowCrossOrigin: false, maxChunks: 2 });
    assert.equal(r1.baseUrl, targetSrv.baseUrl);
    assert.ok(r1.capabilities.some((c) => c.url === '/api/v1/items/list'));
    assert.ok(r1.truncatedChunks >= 1, `Expected truncatedChunks >= 1 when maxChunks=2, got ${r1.truncatedChunks}`);

    inlineRev = '2222bbbb';
    const r2 = await analyzeLiveUrl(`${redirectSrv.baseUrl}/start`, { allowCrossOrigin: false, maxChunks: 2 });
    assert.notEqual(r1.bundleHash, r2.bundleHash, 'Inline script changes must change bundleHash');
  } finally {
    await redirectSrv.close();
    await targetSrv.close();
  }
});
