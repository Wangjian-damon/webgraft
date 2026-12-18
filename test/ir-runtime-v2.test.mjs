import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { extractFromOpenApiSpec } from '../src/extract/openapi-loader.mjs';
import { canonicalEndpointKey, mergeCapabilities } from '../src/ir/schema.mjs';
import { detectResponseAnomaly, executeCapability } from '../src/runtime/executor.mjs';

test('Exp6-1: canonicalEndpointKey normalizes MongoDB ObjectId, ULID (upper/lower) & enterprise prefix IDs without corrupting hyphenated words', () => {
  assert.equal(
    canonicalEndpointKey('GET', '/api/v1/docs/65f1a2b3c4d5e6f708192a3b'),
    canonicalEndpointKey('GET', '/api/v1/docs/:id')
  );
  assert.equal(
    canonicalEndpointKey('GET', '/api/v2/runs/01ARZ3NDEKTSV4RRFFQ69G5FAV'),
    canonicalEndpointKey('GET', '/api/v2/runs/:runId')
  );
  assert.equal(
    canonicalEndpointKey('GET', '/api/v2/runs/01arz3ndektsv4rrffq69g5fav'),
    canonicalEndpointKey('GET', '/api/v2/runs/:runId')
  );
  assert.equal(
    canonicalEndpointKey('GET', '/api/v1/projects/PRJ-4209/summary'),
    canonicalEndpointKey('GET', '/api/v1/projects/:projCode/summary')
  );
  assert.equal(
    canonicalEndpointKey('GET', '/api/v1/tickets/TKT-801'),
    canonicalEndpointKey('GET', '/api/v1/tickets/:id')
  );
  // Negative checks: normal hyphenated/versioned words MUST NOT become wildcards!
  assert.equal(canonicalEndpointKey('POST', '/api/v1/merchant-list-by-page'), 'POST /api/v1/merchant-list-by-page');
  assert.equal(canonicalEndpointKey('POST', '/space-proxy/api/v1/jobs'), 'POST /space-proxy/api/v1/jobs');
  assert.equal(canonicalEndpointKey('GET', '/api/v1/encoding/UTF-8'), 'GET /api/v1/encoding/UTF-8');

  // Verify static + runtime merge onto a single capability without duplicates
  const ir = mergeCapabilities(
    [
      { method: 'GET', url: '/api/v1/docs/:id', evidence: ['bundle'] },
      { method: 'GET', url: '/api/v1/docs/65f1a2b3c4d5e6f708192a3b', evidence: ['runtime'] }
    ],
    { baseUrl: 'https://ops.corp.test' }
  );
  assert.equal(ir.capabilities.length, 1);
  assert.equal(ir.capabilities[0].pathTemplate, '/api/v1/docs/:id');
  assert.ok(ir.capabilities[0].evidence.includes('runtime'));
});

test('Exp6-2: OpenAPI loader handles oneOf/anyOf union properties, required intersection, Swagger 2.0 & 3.1 nullable scalars', () => {
  const spec = {
    swagger: '2.0',
    basePath: '/crm-api',
    definitions: {
      EmailChannel: {
        type: 'object',
        required: ['tenantId', 'email'],
        properties: {
          tenantId: { type: 'string' },
          email: { type: 'string' },
          retries: { anyOf: [{ type: 'number' }, { type: 'null' }] }
        }
      },
      PhoneChannel: {
        type: 'object',
        required: ['tenantId', 'phone'],
        properties: {
          tenantId: { type: 'string' },
          phone: { type: 'string' }
        }
      }
    },
    paths: {
      '/contacts/notify': {
        post: {
          operationId: 'notifyContact',
          parameters: [
            {
              name: 'body',
              in: 'body',
              required: true,
              schema: {
                oneOf: [{ $ref: '#/definitions/EmailChannel' }, { $ref: '#/definitions/PhoneChannel' }]
              }
            }
          ]
        }
      }
    }
  };
  const res = extractFromOpenApiSpec(spec, 'swagger.json');
  assert.equal(res.capabilities.length, 1);
  const cap = res.capabilities[0];
  assert.equal(cap.baseUrl, '/crm-api');
  assert.equal(cap.bodyParams.tenantId?.required, true, 'Field required in ALL branches must be required=true');
  assert.equal(cap.bodyParams.email?.required, false, 'Field required in only 1 branch must be required=false');
  assert.equal(cap.bodyParams.phone?.required, false, 'Field required in only 1 branch must be required=false');
  assert.equal(cap.bodyParams.retries?.type, 'number', 'anyOf [number, null] must infer type=number');
});

test('Exp6-3: HTTP 200 HTML SSO/login page triggers AUTH_EXPIRED while legitimate non-login HTML stays ok', async () => {
  const ssoHtml =
    '<!doctype html><html><head><title>Corp SSO Login</title></head><body><form action="/sso/login" method="post"><input type="password" name="pwd"/></form></body></html>';
  const legitHtml = '<!doctype html><html><head><title>Invoice Preview</title></head><body><h1>Invoice #42</h1></body></html>';

  const ssoAnom = detectResponseAnomaly(200, ssoHtml, {}, 'text/html; charset=utf-8');
  assert.equal(ssoAnom?.kind, 'AUTH_EXPIRED', 'HTTP 200 HTML SSO login form must be classified AUTH_EXPIRED');

  const okAnom = detectResponseAnomaly(200, legitHtml, {}, 'text/html; charset=utf-8');
  assert.equal(okAnom, null, 'Legitimate non-login HTML response must not false-positive as AUTH_EXPIRED');

  const srv = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(req.url === '/api/v1/orders' ? ssoHtml : legitHtml);
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', () => r(undefined)));
  const addr = srv.address();
  const baseUrl = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;
  try {
    const ir = mergeCapabilities(
      [
        { method: 'GET', url: '/api/v1/orders', evidence: ['runtime'], readiness: 'VERIFIED_READY' },
        { method: 'GET', url: '/api/v1/invoice/preview', evidence: ['runtime'], readiness: 'VERIFIED_READY' }
      ],
      { baseUrl, session: { origin: baseUrl, cookies: [{ name: 'sid', value: 'expired' }] } }
    );
    const expiredRes = await executeCapability({
      ir,
      capabilityId: ir.capabilities.find((c) => c.pathTemplate === '/api/v1/orders').id,
      args: {},
      session: { origin: baseUrl, cookies: [{ name: 'sid', value: 'expired' }] },
      autoHeal: false
    });
    assert.equal(expiredRes.ok, false);
    assert.equal(expiredRes.anomaly?.kind, 'AUTH_EXPIRED');

    const previewRes = await executeCapability({
      ir,
      capabilityId: ir.capabilities.find((c) => c.pathTemplate === '/api/v1/invoice/preview').id,
      args: {},
      session: { origin: baseUrl, cookies: [{ name: 'sid', value: 'valid' }] },
      autoHeal: false
    });
    assert.equal(previewRes.ok, true);
  } finally {
    srv.closeAllConnections?.();
    await new Promise((r) => srv.close(() => r(undefined)));
  }
});
