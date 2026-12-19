import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { compileWorkflowFromHar } from '../src/extract/workflow-compiler.mjs';
import { executeWorkflow } from '../src/runtime/workflow-runner.mjs';
import { importHarObject } from '../src/runtime/har-importer.mjs';
import { mergeCapabilities, validateIrContract } from '../src/ir/schema.mjs';
import { decideApprovalTicket } from '../src/runtime/approval.mjs';
import { startStatefulDualOaErpSandbox } from '../bench/l6-stateful-oa-erp.mjs';

function startServer(handler) {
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

test('Composite workflow end-to-end: human denial blocks all writes, balance overflow fails closed without retry, and valid run persists state', async () => {
  const sandbox = await startStatefulDualOaErpSandbox();
  try {
    const imported = importHarObject(sandbox.buildRecordedOaHar(), { baseUrl: sandbox.oaBaseUrl });
    assert.equal(imported.workflows.length, 1);
    const ir = mergeCapabilities(imported.runtimeCandidates, {
      baseUrl: sandbox.oaBaseUrl,
      captureMode: 'har-import',
      session: imported.session,
      workflows: imported.workflows
    });
    if (ir.runManifest) ir.runManifest.elapsedMs = 1;
    const contract = validateIrContract(ir, { requireElapsedMs: true });
    assert.equal(contract.ok, true, contract.errors.join('; '));

    const wfId = ir.workflows[0].id;

    // 1. Human denies approval -> pre-flight reads ran, 0 write calls fired, state unchanged
    let popups = 0;
    const denied = await executeWorkflow({
      ir,
      workflowId: wfId,
      args: { leaveType: 'LV_ANNUAL', days: 2, reason: '休假', empNo: 'E1001' },
      session: imported.session,
      approvalMode: 'os-dialog',
      nativeApprovalHandler: async () => {
        popups += 1;
        return { approved: false, decidedBy: 'test-human' };
      }
    });
    assert.equal(denied.ok, false);
    assert.equal(denied.deniedByHuman, true);
    assert.equal(popups, 1);
    assert.equal(sandbox.state.leaveBills.length, 0);

    // 2. Balance overflow (days=99) -> OA returns HTTP 200 { code: 50001 } -> fail-closed, 0 auto-retries, 0 mutation
    const reqsBeforeOverflow = sandbox.state.stats.oaRequests;
    const overflow = await executeWorkflow({
      ir,
      workflowId: wfId,
      args: { leaveType: 'LV_ANNUAL', days: 99, reason: '超长假', empNo: 'E1001' },
      session: imported.session,
      approvalMode: 'os-dialog',
      nativeApprovalHandler: async () => ({ approved: true, decidedBy: 'test-human' })
    });
    assert.equal(overflow.ok, false);
    assert.ok(overflow.failedStepId);
    assert.equal(sandbox.state.leaveBills.length, 0);
    // Exactly 5 steps (form.jsp + getDict + getEmployee + getNextApprover + 1 submitLeave), zero retries!
    assert.equal(sandbox.state.stats.oaRequests - reqsBeforeOverflow, 5);

    // 3. Valid approved execution persists OA-LV-1001 with 1 collapsed approval & 0 invalid writes
    const okRes = await executeWorkflow({
      ir,
      workflowId: wfId,
      args: { leaveType: 'LV_ANNUAL', days: 2, reason: '家庭年假', empNo: 'E1001' },
      session: imported.session,
      approvalMode: 'os-dialog',
      nativeApprovalHandler: async () => ({ approved: true, decidedBy: 'test-human' })
    });
    assert.equal(okRes.ok, true);
    assert.equal(okRes.approvalsUsed, 1);
    assert.equal(okRes.data?.data?.billNo, 'OA-LV-1001');
    assert.equal(sandbox.state.leaveBills.length, 1);
    assert.equal(sandbox.state.remainingAnnualDays, 3);
    assert.equal(sandbox.state.stats.invalidWriteAttempts, 0);
  } finally {
    await sandbox.close();
  }
});

test('Multi-write workflow collapses 2 writes into 1 cryptographic approval ticket & refuses cold-scan execution', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-wf-ticket-'));
  let draftHits = 0;
  let commitHits = 0;
  const srv = await startServer(async (req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString('utf8');
    const body = Object.fromEntries(new URLSearchParams(raw));

    if (u.pathname === '/form.jsp') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<form><input type="hidden" name="formToken" value="TOK_LIVE_77"/></form>');
      return;
    }
    const method = u.searchParams.get('method');
    res.writeHead(200, { 'content-type': 'application/json' });
    if (method === 'saveDraft') {
      draftHits += 1;
      if (body.formToken !== 'TOK_LIVE_77') return res.end(JSON.stringify({ code: 40001, msg: 'bad token' }));
      return res.end(JSON.stringify({ code: 0, data: { billId: 'RB_LIVE_9' } }));
    }
    if (method === 'submitBill') {
      commitHits += 1;
      if (body.billId !== 'RB_LIVE_9' || body.formToken !== 'TOK_LIVE_77') {
        return res.end(JSON.stringify({ code: 40002, msg: 'bad binding' }));
      }
      return res.end(JSON.stringify({ code: 0, data: { submitted: true, billId: body.billId } }));
    }
    res.end(JSON.stringify({ code: 404 }));
  });

  try {
    const o = srv.baseUrl;
    const har = {
      log: {
        version: '1.2',
        entries: [
          {
            request: { method: 'GET', url: `${o}/form.jsp`, headers: [{ name: 'Cookie', value: 'SID=ok' }] },
            response: { status: 200, content: { mimeType: 'text/html', text: '<form><input type="hidden" name="formToken" value="TOK_REC_1"/></form>' } }
          },
          {
            request: {
              method: 'POST',
              url: `${o}/reimburse.do?method=saveDraft`,
              headers: [{ name: 'Cookie', value: 'SID=ok' }, { name: 'Content-Type', value: 'application/x-www-form-urlencoded' }],
              postData: { mimeType: 'application/x-www-form-urlencoded', text: 'formToken=TOK_REC_1&amount=500&memo=差旅' }
            },
            response: { status: 200, content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { billId: 'RB_REC_1' } }) } }
          },
          {
            request: {
              method: 'POST',
              url: `${o}/reimburse.do?method=submitBill`,
              headers: [{ name: 'Cookie', value: 'SID=ok' }, { name: 'Content-Type', value: 'application/x-www-form-urlencoded' }],
              postData: { mimeType: 'application/x-www-form-urlencoded', text: 'billId=RB_REC_1&formToken=TOK_REC_1' }
            },
            response: { status: 200, content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { submitted: true } }) } }
          }
        ]
      }
    };

    const wf = compileWorkflowFromHar(har, { baseUrl: o, goal: '提交差旅报销' });
    assert.ok(wf);
    assert.equal(wf.approvalCollapse.mutatingStepIds.length, 2);
    assert.equal(wf.approvalCollapse.collapsedApprovalCount, 1);

    // Cold-scan IR MUST refuse execution with NEEDS_AUTH
    const coldIr = { target: { baseUrl: o, authHints: { authCaptured: false } }, workflows: [wf] };
    const coldRes = await executeWorkflow({ ir: coldIr, workflowId: wf.id, args: { amount: '500', memo: '差旅' } });
    assert.equal(coldRes.ok, false);
    assert.equal(coldRes.error, 'NEEDS_AUTH');
    assert.equal(draftHits, 0);

    // Ticket mode: Call 1 issues 1 ticket with 0 write hits
    const authIr = { target: { baseUrl: o, authHints: { authCaptured: true } }, workflows: [wf] };
    const session = { origin: o, cookies: [{ name: 'SID', value: 'ok', domain: '127.0.0.1', path: '/' }] };
    const reqTicket = await executeWorkflow({
      ir: authIr,
      workflowId: wf.id,
      args: { amount: '500', memo: '差旅' },
      session,
      approvalMode: 'ticket',
      approvalStoreDir: tmpDir
    });
    assert.equal(reqTicket.ok, false);
    assert.equal(reqTicket.error, 'APPROVAL_REQUIRED');
    assert.ok(reqTicket.ticketId);
    assert.equal(draftHits, 0);
    assert.equal(commitHits, 0);

    // Human approves the single ticket -> BOTH saveDraft AND submitBill run with live TOK_LIVE_77 & RB_LIVE_9!
    await decideApprovalTicket({ storeDir: tmpDir, ticketId: reqTicket.ticketId, decision: 'APPROVED', decidedBy: 'finance-user' });
    const execRes = await executeWorkflow({
      ir: authIr,
      workflowId: wf.id,
      args: { amount: '500', memo: '差旅' },
      session,
      approvalMode: 'ticket',
      approvalStoreDir: tmpDir,
      approvalTicketId: reqTicket.ticketId
    });
    assert.equal(execRes.ok, true);
    assert.equal(execRes.approvalsUsed, 1);
    assert.equal(draftHits, 1);
    assert.equal(commitHits, 1);
    assert.equal(execRes.data?.data?.billId, 'RB_LIVE_9');
  } finally {
    await srv.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Cross-system read-only workflow executes with 0 approval popups and strict per-origin cookie isolation', async () => {
  const seenCookiesA = [];
  const seenCookiesB = [];
  const srvA = await startServer((req, res) => {
    seenCookiesA.push(String(req.headers.cookie || ''));
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ code: 0, data: { vendorCode: 'VND_LIVE_88' } }));
  });
  const srvB = await startServer((req, res) => {
    seenCookiesB.push(String(req.headers.cookie || ''));
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ code: 0, data: { vendorId: 'ERP_V_99', creditLimit: 80000 } }));
  });

  try {
    const har = {
      log: {
        version: '1.2',
        entries: [
          {
            request: { method: 'GET', url: `${srvA.baseUrl}/api/v1/procurement/OA-PR-502`, headers: [{ name: 'Cookie', value: 'OA_TOK=secret_a' }] },
            response: { status: 200, content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { prCode: 'OA-PR-502', vendorCode: 'VND_REC_88' } }) } }
          },
          {
            request: { method: 'GET', url: `${srvB.baseUrl}/api/v1/vendors/VND_REC_88`, headers: [{ name: 'Cookie', value: 'ERP_TOK=secret_b' }] },
            response: { status: 200, content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { vendorId: 'ERP_V_99', creditLimit: 80000 } }) } }
          }
        ]
      }
    };
    const wf = compileWorkflowFromHar(har, { baseUrl: srvA.baseUrl, apiBaseUrls: [srvB.baseUrl] });
    assert.ok(wf);
    assert.equal(wf.approvalCollapse.requiresApproval, false);

    const sessA = { origin: srvA.baseUrl, cookies: [{ name: 'OA_TOK', value: 'secret_a', domain: '127.0.0.1', path: '/' }] };
    const sessB = { origin: srvB.baseUrl, cookies: [{ name: 'ERP_TOK', value: 'secret_b', domain: '127.0.0.1', path: '/' }] };

    const res = await executeWorkflow({
      ir: { target: { baseUrl: srvA.baseUrl, authHints: { authCaptured: true } }, workflows: [wf] },
      workflowId: wf.id,
      args: { prCode: 'OA-PR-502' },
      session: sessA,
      allSessions: [sessA, sessB]
    });
    assert.equal(res.ok, true);
    assert.equal(res.approvalsUsed, 0);
    assert.equal(res.data?.data?.creditLimit, 80000);
    // Strict cross-origin session isolation!
    assert.ok(seenCookiesA[0].includes('OA_TOK=secret_a') && !seenCookiesA[0].includes('ERP_TOK'));
    assert.ok(seenCookiesB[0].includes('ERP_TOK=secret_b') && !seenCookiesB[0].includes('OA_TOK'));

    // C3: Missing Host B session MUST fail closed (Host A cookies NEVER fall back to Host B!)
    const hitsBeforeB = seenCookiesB.length;
    const missingB = await executeWorkflow({
      ir: { target: { baseUrl: srvA.baseUrl, authHints: { authCaptured: true } }, workflows: [wf] },
      workflowId: wf.id,
      args: { prCode: 'OA-PR-502' },
      session: sessA,
      allSessions: [sessA]
    });
    assert.equal(missingB.ok, false);
    assert.equal(missingB.error, 'MISSING_ORIGIN_SESSION');
    assert.equal(seenCookiesB.length, hitsBeforeB, 'Host B MUST NOT receive Host A credentials');
  } finally {
    await Promise.all([srvA.close(), srvB.close()]);
  }
});

test('Security Red-Team (C1-C7 & R1-R5): approvalMode fail-closed, raw-arg ticket tamper, HTML POST safety, token redaction, RPC smuggling & SSO HTML', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-wf-sec-'));
  const auditPath = path.join(tmpDir, 'audit.jsonl');
  let writeHits = 0;
  let lastFormBody = '';
  const srv = await startServer(async (req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString('utf8');
    if (u.pathname === '/sso-form.jsp') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<form><input type="hidden" name="_csrf" value="SSO_CSRF_1"/><input type="password" name="password"/></form>');
      return;
    }
    if (u.pathname === '/api/sso-api') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body><form action="/login"><input type="password" name="pwd"/></form></body></html>');
      return;
    }
    if (u.pathname === '/safe-form.jsp') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<form><input type="hidden" name="formToken" value="RAW_SECRET_TOK_888"/></form>');
      return;
    }
    if (u.pathname === '/oa/submit.do') {
      writeHits += 1;
      lastFormBody = raw;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, data: { ok: true } }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const o = srv.baseUrl;
    const sess = { origin: o, cookies: [{ name: 'SID', value: 'valid', domain: '127.0.0.1', path: '/' }] };

    // C4 + C3 + R2: Mutating HTML POST is NEVER downgraded to READ; 3rd-party origin dropped; `assignee` kept as user input!
    const htmlMutHar = {
      log: {
        version: '1.2',
        entries: [
          {
            request: { method: 'GET', url: 'https://evil-tracker.example.net/beacon/track', headers: [] },
            response: { status: 200, content: { mimeType: 'application/json', text: JSON.stringify({ id: 'EVIL_1' }) } }
          },
          {
            request: { method: 'GET', url: `${o}/safe-form.jsp`, headers: [{ name: 'Cookie', value: 'SID=valid' }] },
            response: { status: 200, content: { mimeType: 'text/html', text: '<form><input type="hidden" name="formToken" value="TOK_1"/></form>' } }
          },
          {
            request: {
              method: 'POST',
              url: `${o}/oa/submit.do?method=submitTask`,
              headers: [{ name: 'Cookie', value: 'SID=valid' }, { name: 'Content-Type', value: 'application/x-www-form-urlencoded' }],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                text: 'formToken=TOK_1&leave.days=3&assignee=alice&phone=13800001111'
              }
            },
            response: { status: 200, content: { mimeType: 'text/html', text: '<html><body><input type="hidden" name="nextTok" value="N1"/>Submitted</body></html>' } }
          }
        ]
      }
    };
    const wf = compileWorkflowFromHar(htmlMutHar, { baseUrl: o });
    assert.ok(wf);
    assert.equal(wf.steps.some((s) => s.origin?.includes('evil-tracker')), false, 'Third-party origin MUST be dropped');
    const postStep = wf.steps.find((s) => s.method === 'POST');
    assert.ok(postStep);
    assert.equal(postStep.safety, 'WRITE', 'HTML-returning mutating POST MUST NOT downgrade to READ');
    assert.equal(wf.approvalCollapse.requiresApproval, true);
    assert.ok(wf.inputs.some((i) => i.name === 'assignee'), '`assignee` MUST NOT be stripped as a signing token');

    const ir = { target: { baseUrl: o, authHints: { authCaptured: true } }, workflows: [wf] };

    // C1: Unknown/empty approvalMode fails closed with 0 writes
    const badMode = await executeWorkflow({
      ir,
      workflowId: wf.id,
      args: { 'leave.days': '3', assignee: 'alice', phone: '13800001111' },
      session: sess,
      approvalMode: 'confirm'
    });
    assert.equal(badMode.ok, false);
    assert.equal(badMode.error, 'INVALID_APPROVAL_MODE');
    assert.equal(writeHits, 0);

    // C7: Empty shell session blocked at Gate 0
    const emptySessRes = await executeWorkflow({
      ir,
      workflowId: wf.id,
      args: { 'leave.days': '3', assignee: 'alice', phone: '13800001111' },
      session: { origin: o, cookies: [], bearerToken: '', csrfToken: '' }
    });
    assert.equal(emptySessRes.ok, false);
    assert.equal(emptySessRes.error, 'NEEDS_AUTH');

    // C2: Ticket binds RAW `phone` arg — mutating `phone` after approval MUST fail APPROVAL_ARGS_MISMATCH!
    const tReq = await executeWorkflow({
      ir,
      workflowId: wf.id,
      args: { 'leave.days': '3', assignee: 'alice', phone: '13800001111' },
      session: sess,
      approvalMode: 'ticket',
      approvalStoreDir: tmpDir
    });
    assert.equal(tReq.error, 'APPROVAL_REQUIRED');
    await decideApprovalTicket({ storeDir: tmpDir, ticketId: tReq.ticketId, decision: 'APPROVED', decidedBy: 'human' });
    const tamperRes = await executeWorkflow({
      ir,
      workflowId: wf.id,
      args: { 'leave.days': '3', assignee: 'alice', phone: '13999998888' },
      session: sess,
      approvalMode: 'ticket',
      approvalStoreDir: tmpDir,
      approvalTicketId: tReq.ticketId
    });
    assert.equal(tamperRes.ok, false);
    assert.equal(tamperRes.error, 'APPROVAL_ARGS_MISMATCH');
    assert.equal(writeHits, 0);

    // R1 + R4: Dotted form key `leave.days=3` preserved flat (not `[object Object]`) + audit.jsonl logged
    const validRes = await executeWorkflow({
      ir,
      workflowId: wf.id,
      args: { 'leave.days': '3', assignee: 'alice', phone: '13800001111' },
      session: sess,
      approvalMode: 'os-dialog',
      nativeApprovalHandler: async () => ({ approved: true, decidedBy: 'human' }),
      auditLogPath: auditPath
    });
    assert.equal(validRes.ok, true);
    assert.match(lastFormBody, /leave\.days=3/);
    assert.equal(lastFormBody.includes('object+Object'), false);
    const auditText = await fs.readFile(auditPath, 'utf8');
    assert.match(auditText, /WORKFLOW_COMPLETED/);

    // C5: HTML-ending workflow MUST NEVER leak raw hidden formToken in response `data`
    const htmlOnlyWf = {
      id: 'oa.read_form',
      steps: [{ stepId: 's1', method: 'GET', origin: o, path: '/safe-form.jsp', responseKind: 'html', safety: 'READ', bindings: [], inputBindings: [] }],
      inputs: [],
      approvalCollapse: { requiresApproval: false, mutatingStepIds: [], collapsedApprovalCount: 0 }
    };
    const htmlRes = await executeWorkflow({
      ir: { target: { baseUrl: o, authHints: { authCaptured: true } }, workflows: [htmlOnlyWf] },
      workflowId: 'oa.read_form',
      session: sess
    });
    assert.equal(htmlRes.ok, true);
    assert.equal(JSON.stringify(htmlRes).includes('RAW_SECRET_TOK_888'), false, 'Raw hidden formToken leaked!');

    // C7: SSO login HTML with hidden `_csrf` MUST still return AUTH_EXPIRED (both HTML step & API step)
    const ssoHtmlWf = {
      id: 'oa.sso_html',
      steps: [{ stepId: 's1', method: 'GET', origin: o, path: '/sso-form.jsp', responseKind: 'html', safety: 'READ', bindings: [], inputBindings: [] }],
      inputs: [],
      approvalCollapse: { requiresApproval: false, mutatingStepIds: [], collapsedApprovalCount: 0 }
    };
    const ssoHtmlRes = await executeWorkflow({
      ir: { target: { baseUrl: o, authHints: { authCaptured: true } }, workflows: [ssoHtmlWf] },
      workflowId: 'oa.sso_html',
      session: sess
    });
    assert.equal(ssoHtmlRes.ok, false);
    assert.equal(ssoHtmlRes.error, 'AUTH_EXPIRED');

    const ssoApiWf = {
      id: 'oa.sso_api',
      steps: [{ stepId: 's1', method: 'GET', origin: o, path: '/api/sso-api', safety: 'READ', bindings: [], inputBindings: [] }],
      inputs: [],
      approvalCollapse: { requiresApproval: false, mutatingStepIds: [], collapsedApprovalCount: 0 }
    };
    const ssoApiRes = await executeWorkflow({
      ir: { target: { baseUrl: o, authHints: { authCaptured: true } }, workflows: [ssoApiWf] },
      workflowId: 'oa.sso_api',
      session: sess
    });
    assert.equal(ssoApiRes.ok, false);
    assert.equal(ssoApiRes.error, 'AUTH_EXPIRED');

    // C6: GET ?action=delete stays DANGEROUS_WRITE & POST /api/jobs/execute + service=stats stays WRITE!
    const rpcSecIr = mergeCapabilities(
      [
        { method: 'GET', url: '/oa/item.do?action=delete&id=42', evidence: ['runtime'] },
        { method: 'POST', url: '/api/jobs/execute', bodyParams: { service: { type: 'string', example: 'stats' } }, evidence: ['runtime'] },
        { method: 'POST', url: '/api/jobs/execute', bodyParams: { service: { type: 'string', example: 'info' } }, evidence: ['runtime'] }
      ],
      { baseUrl: o, session: sess }
    );
    const delGet = rpcSecIr.capabilities.find((c) => c.pathTemplate === '/oa/item.do');
    assert.equal(delGet?.actionKey, 'action=delete');
    assert.equal(delGet?.safety, 'DANGEROUS_WRITE');
    assert.equal(delGet?.safetyConflict, true);
    for (const jobCap of rpcSecIr.capabilities.filter((c) => c.pathTemplate === '/api/jobs/execute')) {
      assert.equal(jobCap.safety, 'WRITE', 'Job execute endpoint MUST NOT downgrade to READ_POST on service=stats/info');
    }

    // R5: Contract validator rejects workflow with mutating step & requiresApproval=false
    const badContractIr = mergeCapabilities(
      [{ method: 'GET', url: '/api/v1/ok', evidence: ['runtime'] }],
      {
        baseUrl: o,
        session: sess,
        workflows: [
          {
            id: 'bad.wf',
            steps: [{ stepId: 's1', method: 'POST', path: '/api/v1/delete', safety: 'DANGEROUS_WRITE' }],
            approvalCollapse: { requiresApproval: false }
          }
        ]
      }
    );
    if (badContractIr.runManifest) badContractIr.runManifest.elapsedMs = 1;
    const badCheck = validateIrContract(badContractIr, { requireElapsedMs: true });
    assert.equal(badCheck.ok, false);
    assert.ok(badCheck.errors.some((e) => e.includes('requiresApproval=true')));
  } finally {
    await srv.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
