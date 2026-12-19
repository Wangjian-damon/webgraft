import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mergeCapabilities, validateIrContract } from '../src/ir/schema.mjs';
import { importHarObject } from '../src/runtime/har-importer.mjs';
import { executeCapability, validatePreFlight } from '../src/runtime/executor.mjs';

function startTestServer(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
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

test('OA RPC splitting separates query/body dispatchers, auto-detects plain paths, and never splits non-RPC REST', () => {
  const ir = mergeCapabilities(
    [
      // Plain non-.do path with >=2 distinct RPC actions in body -> auto-split!
      {
        method: 'POST',
        url: '/api/v1/dispatch',
        bodyParams: { cmd: { type: 'string', example: 'queryLedger' }, accountId: { type: 'string' } },
        evidence: ['runtime']
      },
      {
        method: 'POST',
        url: '/api/v1/dispatch',
        bodyParams: { cmd: { type: 'string', example: 'deleteLedger' }, accountId: { type: 'string' } },
        evidence: ['runtime']
      },
      // Normal REST endpoint with ignored/generic filter value -> MUST NOT split as RPC
      {
        method: 'GET',
        url: '/api/v1/orders?action=all&status=pending',
        evidence: ['runtime']
      }
    ],
    {
      baseUrl: 'https://oa.corp.test',
      session: { origin: 'https://oa.corp.test', cookies: [{ name: 'sid', value: 'ok' }] }
    }
  );
  if (ir.runManifest) ir.runManifest.elapsedMs = 1;
  const contract = validateIrContract(ir, { requireElapsedMs: true });
  assert.equal(contract.ok, true, contract.errors.join('; '));

  const queryCap = ir.capabilities.find((c) => c.actionKey === 'cmd=queryLedger');
  const deleteCap = ir.capabilities.find((c) => c.actionKey === 'cmd=deleteLedger');
  const restCap = ir.capabilities.find((c) => c.pathTemplate === '/api/v1/orders');

  assert.ok(queryCap);
  assert.equal(queryCap.safety, 'READ_POST');
  assert.equal(queryCap.protocol, 'rpc');
  assert.deepEqual(queryCap.actionParam, { in: 'body', name: 'cmd', value: 'queryLedger' });

  assert.ok(deleteCap);
  assert.equal(deleteCap.safety, 'DANGEROUS_WRITE');
  assert.equal(deleteCap.protocol, 'rpc');

  assert.ok(restCap);
  assert.equal(restCap.actionKey, undefined);
  assert.equal(restCap.protocol, 'http');
});

test('RPC action pinning auto-injects discriminator and blocks RPC action smuggling fail-closed', async () => {
  let hits = 0;
  let lastQuery = '';
  let lastBody = null;
  const srv = await startTestServer(async (req, res) => {
    hits += 1;
    lastQuery = req.url || '';
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString('utf8');
    lastBody = raw ? JSON.parse(raw) : null;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ code: 0, data: { ok: true } }));
  });

  try {
    const session = { origin: srv.baseUrl, cookies: [{ name: 'sid', value: 'ok' }] };
    const ir = mergeCapabilities(
      [
        {
          method: 'POST',
          url: '/weaver/common.do?method=getEmployee',
          bodyParams: { empNo: { type: 'string', required: true } },
          evidence: ['runtime'],
          readiness: 'VERIFIED_READY'
        },
        {
          method: 'POST',
          url: '/oa/action.do',
          bodyParams: { action: { type: 'string', required: true, example: 'listTodo' }, pageNo: { type: 'number' } },
          evidence: ['runtime'],
          readiness: 'VERIFIED_READY'
        }
      ],
      { baseUrl: srv.baseUrl, session }
    );

    const queryRpc = ir.capabilities.find((c) => c.actionKey === 'method=getEmployee');
    const bodyRpc = ir.capabilities.find((c) => c.actionKey === 'action=listTodo');
    assert.ok(queryRpc && bodyRpc);

    // 1. Caller omits pinned query `method` -> auto-injected onto URL query string
    const res1 = await executeCapability({
      ir,
      capabilityId: queryRpc.id,
      args: { empNo: 'E1001' },
      session
    });
    assert.equal(res1.ok, true);
    assert.equal(lastQuery, '/weaver/common.do?method=getEmployee');
    assert.deepEqual(lastBody, { empNo: 'E1001' });

    // 2. Caller omits pinned body `action` -> Gate 1 allows it & executor auto-injects `action: "listTodo"`
    const preOk = validatePreFlight(bodyRpc, { pageNo: 2 });
    assert.equal(preOk.passed, true);
    const res2 = await executeCapability({
      ir,
      capabilityId: bodyRpc.id,
      args: { pageNo: 2 },
      session
    });
    assert.equal(res2.ok, true);
    assert.deepEqual(lastBody, { pageNo: 2, action: 'listTodo' });

    // 3. SECURITY: Attacker tries RPC action smuggling (overriding `action: "approveBill"` on READ_POST `listTodo`)
    const hitsBefore = hits;
    const preBad = validatePreFlight(bodyRpc, { action: 'approveBill', pageNo: 1 });
    assert.equal(preBad.passed, false);
    assert.equal(preBad.violations[0].code, 'RPC_ACTION_MISMATCH');

    const smuggleRes = await executeCapability({
      ir,
      capabilityId: bodyRpc.id,
      args: { action: 'approveBill', pageNo: 1 },
      session
    });
    assert.equal(smuggleRes.ok, false);
    assert.equal(hits, hitsBefore, 'Smuggled RPC call MUST NOT hit the backend server');

    // 4. SECURITY: Case-variant RPC smuggling (ACTION / Method) MUST ALSO fail closed!
    const caseSmugglePre = validatePreFlight(bodyRpc, { ACTION: 'approveBill', pageNo: 1 });
    assert.equal(caseSmugglePre.passed, false);
    assert.equal(caseSmugglePre.violations[0].code, 'RPC_ACTION_MISMATCH');
    const caseSmuggleExec = await executeCapability({
      ir,
      capabilityId: queryRpc.id,
      args: { Method: 'submitLeave', empNo: 'E1001' },
      session
    });
    assert.equal(caseSmuggleExec.ok, false);
    assert.equal(hits, hitsBefore, 'Case-variant smuggled RPC call MUST NOT hit the backend server');
  } finally {
    await srv.close();
  }
});

test('HAR import harvests HTML hidden token keys without leaking secrets and grounds dict enums with human labels', () => {
  const har = {
    log: {
      version: '1.2',
      entries: [
        {
          request: { method: 'GET', url: 'https://oa.corp.test/form.jsp', headers: [{ name: 'Cookie', value: 'SID=s1' }] },
          response: {
            status: 200,
            content: {
              mimeType: 'text/html',
              text: `<form>
                <input type="hidden" name="formToken" value="SUPER_SECRET_FORM_TOKEN_999"/>
                <select name="leaveType">
                  <option value="LV_ANNUAL">年假</option>
                  <option value="LV_SICK">病假</option>
                </select>
              </form>`
            }
          }
        },
        {
          request: {
            method: 'POST',
            url: 'https://oa.corp.test/weaver/common.do?method=submitLeave',
            headers: [
              { name: 'Cookie', value: 'SID=s1' },
              { name: 'Content-Type', value: 'application/json' }
            ],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({ leaveType: 'LV_ANNUAL', days: 2, formToken: 'SUPER_SECRET_FORM_TOKEN_999' })
            }
          },
          response: {
            status: 200,
            content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { billNo: 'OA-1' } }) }
          }
        }
      ]
    }
  };

  const imported = importHarObject(har, { baseUrl: 'https://oa.corp.test' });
  assert.deepEqual(imported.hiddenFormTokens, ['formToken']);

  const ir = mergeCapabilities(imported.runtimeCandidates, {
    baseUrl: 'https://oa.corp.test',
    captureMode: 'har-import',
    session: imported.session
  });
  if (ir.runManifest) ir.runManifest.elapsedMs = 1;

  // Contract MUST pass and raw formToken value MUST NEVER appear in serialized IR!
  const contract = validateIrContract(ir, { requireElapsedMs: true });
  assert.equal(contract.ok, true, contract.errors.join('; '));
  assert.equal(JSON.stringify(ir).includes('SUPER_SECRET_FORM_TOKEN_999'), false);
  assert.ok(ir.target.authHints.detectedTokenKeys.includes('formToken'));

  // Dict enum & labels grounded onto submitLeave.bodyParams.leaveType
  const submitCap = ir.capabilities.find((c) => c.actionKey === 'method=submitLeave');
  assert.ok(submitCap);
  assert.deepEqual(submitCap.bodyParams.leaveType.enum, ['LV_ANNUAL', 'LV_SICK']);
  assert.deepEqual(submitCap.bodyParams.leaveType.enumLabels, { LV_ANNUAL: '年假', LV_SICK: '病假' });

  // Gate 1 pre-flight catches raw Chinese label and teaches agent the exact dict code + label!
  const badEnum = validatePreFlight(submitCap, { leaveType: '年假', days: 2 });
  assert.equal(badEnum.passed, false);
  assert.equal(badEnum.violations[0].code, 'INVALID_ENUM');
  assert.match(badEnum.violations[0].message, /LV_ANNUAL\(年假\)/);
});
