import test from 'node:test';
import assert from 'node:assert/strict';
import { extractFromCode } from '../src/extract/ast-extractor.mjs';
import { extractFromModuleGraph } from '../src/extract/module-linker.mjs';

test('Exp8-1: Array.join("/") and new URL(path, origin) URL builders are evaluated cleanly', () => {
  const code = `
    export const cancelJob = (id) => fetch(["/saas-api", "jobs", id, "cancel"].join("/"), { method: "POST" });
    export const fetchLedger = (acctId) => fetch(new URL("/saas-api/v1/ledger/" + encodeURIComponent(acctId), window.location.origin).toString());
    export const fetchReport = (id) => fetch(new URL("/api/v2/reports/" + id, "https://reports.corp.test").href);
  `;
  const ext = extractFromCode(code, 'dist/app.js');
  const sigs = new Set(ext.capabilities.map((c) => `${c.method} ${c.url}`));
  assert.ok(sigs.has('POST /saas-api/jobs/:id/cancel'), `Expected Array.join URL, got ${[...sigs]}`);
  assert.ok(sigs.has('GET /saas-api/v1/ledger/:acctId'), `Expected new URL().toString(), got ${[...sigs]}`);
  assert.ok(sigs.has('GET https://reports.corp.test/api/v2/reports/:id'), `Expected explicit-origin new URL().href, got ${[...sigs]}`);
});

test('Exp8-2: GraphQL fragment-interpolated queries (single-file & cross-chunk) preserve operationName, graphqlType & required vars', () => {
  const results = extractFromModuleGraph([
    {
      filename: 'dist/assets/shared.js',
      code: `export const FRAG = "fragment JobFields on Job { id status updatedAt logs { ts msg } }";`
    },
    {
      filename: 'dist/assets/jobs.js',
      code: `
        import { FRAG } from "./shared.js";
        const Q_JOB = \`\${FRAG}
          query GetJobDetail($jobId: ID!, $includeLogs: Boolean) {
            job(id: $jobId, includeLogs: $includeLogs) {
              ...JobFields
            }
          }\`;
        export const getJob = (jobId, includeLogs) =>
          fetch("/graphql", { method: "POST", body: JSON.stringify({ query: Q_JOB, variables: { jobId, includeLogs } }) });
      `
    }
  ]);
  const caps = results.flatMap((r) => r.extracted.capabilities);
  const jobCap = caps.find((c) => c.operationName === 'GetJobDetail');
  assert.ok(jobCap, `Expected GraphQL op GetJobDetail, got ${JSON.stringify(caps.map((c) => ({ u: c.url, op: c.operationName })))}`);
  assert.equal(jobCap.graphqlType, 'query');
  assert.equal(jobCap.bodyParams.jobId?.required, true);
  assert.equal(jobCap.bodyParams.includeLogs?.required, false);
});

test('Exp8-3: Raw fetch() MUST NOT inherit unrelated axios.create({ baseURL }) defaultSingleBaseUrl', () => {
  const code = `
    import axios from "axios";
    const api = axios.create({ baseURL: "/stress-api" });
    export const listOrders = () => api.get("/v1/orders");
    export const listAssets = () => fetch("/assets/inventory/list");
  `;
  const ext = extractFromCode(code, 'dist/app.js');
  const assetCap = ext.capabilities.find((c) => c.url === '/assets/inventory/list');
  assert.ok(assetCap);
  assert.equal(assetCap.baseUrl, '', 'Raw fetch("/assets/inventory/list") must NOT inherit axios baseURL "/stress-api"');
  const orderCap = ext.capabilities.find((c) => c.url === '/v1/orders');
  assert.equal(orderCap?.baseUrl, '/stress-api', 'axios instance calls must still receive "/stress-api"');
});

test('Exp8-4: Vite 5/6 base64url alphanumeric chunk hash maps reconstruct exact chunk URLs', () => {
  const code = `
    const lazy = { 1: "Qp4rS7tU", 2: "Cg3fK9pL" };
    export const loadChunk = (k) => "assets/orders-" + lazy[k] + ".js";
  `;
  const ext = extractFromCode(code, 'dist/assets/index.js');
  assert.ok(ext.chunkImports.includes('assets/orders-Qp4rS7tU.js'), `Got ${JSON.stringify(ext.chunkImports)}`);
  assert.ok(ext.chunkImports.includes('assets/orders-Cg3fK9pL.js'), `Got ${JSON.stringify(ext.chunkImports)}`);
});
