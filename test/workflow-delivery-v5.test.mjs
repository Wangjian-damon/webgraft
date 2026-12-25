import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { matchUserIntent, buildCompactCapabilityIndex } from '../src/runtime/intent-router.mjs';
import { matchIntentAcrossApps } from '../src/runtime/registry.mjs';
import { renderCapabilitiesPlaybook } from '../src/runtime/playbook.mjs';
import { runHarvestWorkflow } from '../src/core/workflows.mjs';
import { executeWorkflow } from '../src/runtime/workflow-runner.mjs';
import { mergeCapabilities, validateIrContract } from '../src/ir/schema.mjs';
import { createMcpHandler } from '../src/mcp/server.mjs';
import { startStatefulDualOaErpSandbox } from '../bench/l6-stateful-oa-erp.mjs';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'cli.mjs');

async function runCli(args, cwd = process.cwd()) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      cwd,
      timeout: 30000
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return {
      code: typeof err.code === 'number' ? err.code : 1,
      stdout: String(err.stdout || ''),
      stderr: String(err.stderr || '')
    };
  }
}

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

test('Composite-First routing: routes leave request to run_workflow with Chinese enumLabels & days, keeps atomic reads, blocks OOD chat channel & cold-scan workflows', async () => {
  const oaIr = {
    schemaVersion: '0.8.0',
    target: { baseUrl: 'https://oa.corp.example', authHints: { authCaptured: true } },
    capabilities: [
      {
        id: 'leave.list',
        method: 'GET',
        pathTemplate: '/oa/leave/list',
        safety: 'READ',
        evidenceTier: 'runtime_verified',
        readiness: 'VERIFIED_READY',
        description: '查询请假记录列表',
        queryParams: { status: { type: 'string', required: false } },
        bodyParams: {},
        pathParams: {}
      },
      {
        id: 'leave.submitLeave',
        method: 'POST',
        pathTemplate: '/oa/leave.do',
        actionKey: 'method=submitLeave',
        safety: 'WRITE',
        evidenceTier: 'runtime_verified',
        readiness: 'VERIFIED_READY',
        description: '提交请假单原子接口',
        queryParams: {},
        bodyParams: {
          leaveType: { type: 'string', required: true, enum: ['LV_ANNUAL', 'LV_SICK'], enumLabels: { LV_ANNUAL: '年假', LV_SICK: '病假' } },
          days: { type: 'number', required: true }
        },
        pathParams: {}
      }
    ],
    workflows: [
      {
        id: 'oa.submitLeaveFlow',
        goal: '发起员工请假申请（年假/病假/调休，自动拉取表单令牌、字典编码与审批人）',
        steps: [
          { stepId: 's1', method: 'GET', path: '/oa/leave/form.jsp', safety: 'READ', responseKind: 'html' },
          { stepId: 's2', method: 'POST', path: '/oa/leave.do', actionKey: 'method=submitLeave', safety: 'WRITE' }
        ],
        inputs: [
          { name: 'leaveType', type: 'string', required: true, enum: ['LV_ANNUAL', 'LV_SICK'], enumLabels: { LV_ANNUAL: '年假', LV_SICK: '病假' } },
          { name: 'days', type: 'number', required: true },
          { name: 'reason', type: 'string', required: false }
        ],
        approvalCollapse: { requiresApproval: true, mutatingStepIds: ['s2'], collapsedApprovalCount: 1 }
      }
    ]
  };

  // 1. Composite write goal -> routed to workflow + run_workflow + Chinese enumLabels + days extraction
  const wfMatch = matchUserIntent(oaIr, '帮我提交2天年假申请');
  assert.equal(wfMatch.recommended?.kind, 'workflow');
  assert.equal(wfMatch.recommended?.workflowId, 'oa.submitLeaveFlow');
  assert.equal(wfMatch.recommended?.recommendedTool, 'run_workflow');
  assert.equal(wfMatch.recommended?.suggestedArgs?.leaveType, 'LV_ANNUAL');
  assert.equal(wfMatch.recommended?.suggestedArgs?.days, 2);

  // 2. Atomic read goal -> stays atomic run_read (not hijacked by write workflow)
  const readMatch = matchUserIntent(oaIr, '查一下我的请假记录列表');
  assert.equal(readMatch.recommended?.kind, 'capability');
  assert.equal(readMatch.recommended?.capabilityId, 'leave.list');
  assert.equal(readMatch.recommended?.recommendedTool, 'run_read');

  // 3. Channel safety guard: external WeChat message request abstains instead of calling leave submission
  const oodMatch = matchUserIntent(oaIr, '帮我给老板发一封请假微信消息');
  assert.equal(oodMatch.recommended, null);
  assert.equal(oodMatch.feasibility?.canComplete, false);
  assert.ok(['OUT_OF_SCOPE', 'AMBIGUOUS_WRITE_INTENT'].includes(oodMatch.feasibility?.verdict));

  // 4. Cold-scan workflow MUST return NEEDS_AUTH and recommendedTool: null
  const coldIr = {
    ...oaIr,
    target: { baseUrl: 'https://oa.corp.example', authHints: { authCaptured: false } }
  };
  const coldMatch = matchUserIntent(coldIr, '帮我提交2天年假申请');
  assert.equal(coldMatch.feasibility?.verdict, 'NEEDS_AUTH');
  assert.equal(coldMatch.recommended?.recommendedTool, null);

  // 5. Cross-app registry preserves run_workflow & compact index includes workflows
  const apps = [{ meta: { appId: 'oa', name: 'OA', baseUrl: oaIr.target.baseUrl }, ir: oaIr, session: null }];
  const cross = await matchIntentAcrossApps({ query: '帮我提交3天病假申请', inMemoryApps: apps });
  assert.equal(cross.recommended?.kind, 'workflow');
  assert.equal(cross.recommended?.recommendedTool, 'run_workflow');
  assert.equal(cross.recommended?.suggestedArgs?.leaveType, 'LV_SICK');
  assert.equal(cross.recommended?.suggestedArgs?.days, 3);

  const compact = buildCompactCapabilityIndex(apps);
  assert.equal(compact[0].workflows?.length, 1);
  assert.match(compact[0].workflows[0], /^oa\.submitLeaveFlow \[WORKFLOW:WRITE/);

  // 6. Playbook renders Composite Business Workflows table
  const md = renderCapabilitiesPlaybook(oaIr, { portalName: 'OA' });
  assert.match(md, /## Composite Business Workflows \(1\)/);
  assert.match(md, /`oa\.submitLeaveFlow`/);
  assert.match(md, /年假=LV_ANNUAL/);
});

test('CLI E2E: import har --goal/--workflow-id -> workflows -> ask -> run-workflow (ticket + audit) -> approve -> execute', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-cli-wf-'));
  const homeDir = path.join(tmpDir, 'home');
  const harPath = path.join(tmpDir, 'oa-leave.har');
  const sandbox = await startStatefulDualOaErpSandbox();

  try {
    await fs.writeFile(harPath, JSON.stringify(sandbox.buildRecordedOaHar(), null, 2), 'utf8');

    // 1. import har with explicit --goal & --workflow-id
    const imp = await runCli([
      'import',
      'har',
      harPath,
      '--app',
      'oa',
      '--home',
      homeDir,
      '--goal',
      '发起员工请假申请（年假/病假）',
      '--workflow-id',
      'oa.leave_apply'
    ]);
    assert.equal(imp.code, 0, imp.stderr || imp.stdout);
    const impJson = JSON.parse(imp.stdout);
    assert.equal(impJson.ok, true);
    assert.equal(impJson.imported.workflowsCompiled, 1);
    assert.equal(impJson.workflows[0].id, 'oa.leave_apply');

    // Verify CAPABILITIES.md contains workflow table
    const playbook = await fs.readFile(path.join(homeDir, 'apps', 'oa', 'CAPABILITIES.md'), 'utf8');
    assert.match(playbook, /## Composite Business Workflows \(1\)/);
    assert.match(playbook, /oa\.leave_apply/);

    // 2. webgraft workflows lists the compiled workflow
    const wfList = await runCli(['workflows', '--app', 'oa', '--home', homeDir]);
    assert.equal(wfList.code, 0, wfList.stderr);
    const wfListJson = JSON.parse(wfList.stdout);
    assert.equal(wfListJson.total, 1);
    assert.equal(wfListJson.workflows[0].id, 'oa.leave_apply');

    // 3. webgraft ask routes to workflow & extracts Chinese enumLabels + days
    const askRes = await runCli(['ask', '帮我提交2天年假申请', '--app', 'oa', '--home', homeDir]);
    assert.equal(askRes.code, 0, askRes.stderr);
    const askJson = JSON.parse(askRes.stdout);
    assert.equal(askJson.recommended?.kind, 'workflow');
    assert.equal(askJson.recommended?.workflowId, 'oa.leave_apply');
    assert.equal(askJson.recommended?.recommendedTool, 'run_workflow');
    assert.equal(askJson.recommended?.suggestedArgs?.leaveType, 'LV_ANNUAL');
    assert.equal(askJson.recommended?.suggestedArgs?.days, 2);

    // 4. run-workflow without ticket creates approval ticket, logs audit event, and executes 0 writes
    const argsJson = JSON.stringify({ leaveType: 'LV_ANNUAL', days: 2, reason: '家庭年假', empNo: 'E1001' });
    const reqTicket = await runCli([
      'run-workflow',
      'oa.leave_apply',
      '--app',
      'oa',
      '--home',
      homeDir,
      '--args',
      argsJson
    ]);
    assert.equal(reqTicket.code, 1);
    const ticketOut = JSON.parse(reqTicket.stdout);
    assert.equal(ticketOut.ok, false);
    assert.equal(ticketOut.error, 'APPROVAL_REQUIRED');
    assert.ok(ticketOut.ticketId);
    assert.equal(sandbox.state.leaveBills.length, 0);

    const auditAfterTicket = await fs.readFile(path.join(homeDir, 'audit.jsonl'), 'utf8');
    assert.match(auditAfterTicket, /WORKFLOW_APPROVAL_TICKET_CREATED/);
    assert.ok(auditAfterTicket.includes(ticketOut.ticketId));

    // 5. approve ticket & re-run workflow -> mutates live sandbox cleanly
    const approveRes = await runCli(['approve', ticketOut.ticketId, '--home', homeDir]);
    assert.equal(approveRes.code, 0, approveRes.stderr);

    const execRes = await runCli([
      'run-workflow',
      'oa.leave_apply',
      '--app',
      'oa',
      '--home',
      homeDir,
      '--args',
      argsJson,
      '--ticket',
      ticketOut.ticketId
    ]);
    assert.equal(execRes.code, 0, execRes.stderr || execRes.stdout);
    const execJson = JSON.parse(execRes.stdout);
    assert.equal(execJson.ok, true);
    assert.equal(execJson.approvalsUsed, 1);
    assert.equal(execJson.data?.data?.billNo, 'OA-LV-1001');
    assert.equal(sandbox.state.leaveBills.length, 1);
    assert.equal(sandbox.state.remainingAnnualDays, 3);

    const auditAfterExec = await fs.readFile(path.join(homeDir, 'audit.jsonl'), 'utf8');
    assert.match(auditAfterExec, /WORKFLOW_COMPLETED/);
  } finally {
    await sandbox.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Live record pipeline (runHarvestWorkflow + recordWorkflow: true) compiles recordedHar & surfaces to MCP match_intent + run_workflow', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-record-wf-'));
  const homeDir = path.join(tmpDir, 'home');
  const sandbox = await startStatefulDualOaErpSandbox();

  try {
    let seenRecordFlag = false;
    const harvestRes = await runHarvestWorkflow({
      homeDir,
      appId: 'oa-live',
      url: sandbox.oaBaseUrl,
      mode: 'attach',
      recordWorkflow: true,
      workflowGoal: '在线录制提交员工年假申请',
      workflowId: 'oa.recorded_leave',
      cdpCaptureHook: async (_url, opts) => {
        seenRecordFlag = Boolean(opts.recordWorkflow);
        return {
          session: {
            origin: sandbox.oaBaseUrl,
            cookies: [{ name: 'OA_SID', value: 'alice_valid_sid', domain: '127.0.0.1', path: '/' }]
          },
          runtimeCandidates: [],
          runtimeScriptCandidates: [],
          runtimeScriptUnresolved: [],
          runtimeScriptPermissionGates: [],
          runtimeScriptPrefixHints: [],
          runtimeScriptBaseUrls: [],
          runtimeScriptCount: 0,
          trafficCount: 5,
          recordedHar: sandbox.buildRecordedOaHar()
        };
      }
    });

    assert.equal(seenRecordFlag, true, 'recordWorkflow: true MUST be forwarded to CDP capture');
    assert.equal(harvestRes.compiledWorkflows.length, 1);
    assert.equal(harvestRes.compiledWorkflows[0].id, 'oa.recorded_leave');
    assert.equal(harvestRes.ir.workflows?.length, 1);

    // MCP server immediately routes & executes the recorded workflow
    const mcp = createMcpHandler({
      homeDir,
      nativeApprovalHandler: async () => ({ approved: true, decidedBy: 'mcp-test-human' })
    });
    try {
      const matchReply = await mcp.handleRequest({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'match_intent', arguments: { request: '帮我提交1天年假申请' } }
      });
      const matchPayload = JSON.parse(matchReply.result.content[0].text);
      assert.equal(matchPayload.recommended?.kind, 'workflow');
      assert.equal(matchPayload.recommended?.workflowId, 'oa.recorded_leave');
      assert.equal(matchPayload.recommended?.recommendedTool, 'run_workflow');

      const runReply = await mcp.handleRequest({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'run_workflow',
          arguments: {
            appId: 'oa-live',
            workflowId: 'oa.recorded_leave',
            args: { leaveType: 'LV_ANNUAL', days: 1, reason: '私事', empNo: 'E1001' },
            impactSummary: '提交 1 天年假申请'
          }
        }
      });
      const runPayload = JSON.parse(runReply.result.content[0].text);
      assert.equal(runPayload.ok, true);
      assert.equal(runPayload.approvalsUsed, 1);
      assert.equal(sandbox.state.leaveBills.length, 1);
    } finally {
      await mcp.close();
    }
  } finally {
    await sandbox.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Security hardening follow-ups: QR/SSO HTML login & redirect detection, backslash step.path rejection & ticket creation audit log', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-sec-followup-'));
  const auditPath = path.join(tmpDir, 'audit.jsonl');
  const srv = await startServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    if (u.pathname === '/qr-login.jsp') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end('<html><body><div>请使用企业微信扫码登录</div><input type="hidden" name="qrToken" value="Q1"/></body></html>');
      return;
    }
    if (u.pathname === '/sso-form-only.jsp') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end('<html><body><form action="/sso/login"><button>Continue with SSO</button></form></body></html>');
      return;
    }
    if (u.pathname === '/protected-form.jsp') {
      res.writeHead(302, { location: '/cas/login?service=%2Fprotected-form.jsp' });
      res.end();
      return;
    }
    if (u.pathname === '/cas/login') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end('<html><body><div id="cas-qr">WeCom Auth Gate</div></body></html>');
      return;
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const o = srv.baseUrl;
    const sess = { origin: o, cookies: [{ name: 'SID', value: 'expired', domain: '127.0.0.1', path: '/' }] };

    // 1. Passwordless QR login HTML -> AUTH_EXPIRED
    const qrRes = await executeWorkflow({
      ir: {
        target: { baseUrl: o, authHints: { authCaptured: true } },
        workflows: [{ id: 'oa.qr', steps: [{ stepId: 's1', method: 'GET', origin: o, path: '/qr-login.jsp', responseKind: 'html', safety: 'READ', bindings: [], inputBindings: [] }], inputs: [], approvalCollapse: { requiresApproval: false } }]
      },
      workflowId: 'oa.qr',
      session: sess
    });
    assert.equal(qrRes.ok, false);
    assert.equal(qrRes.error, 'AUTH_EXPIRED');

    // 2. Passwordless <form action="/sso/login"> -> AUTH_EXPIRED
    const formRes = await executeWorkflow({
      ir: {
        target: { baseUrl: o, authHints: { authCaptured: true } },
        workflows: [{ id: 'oa.ssoform', steps: [{ stepId: 's1', method: 'GET', origin: o, path: '/sso-form-only.jsp', responseKind: 'html', safety: 'READ', bindings: [], inputBindings: [] }], inputs: [], approvalCollapse: { requiresApproval: false } }]
      },
      workflowId: 'oa.ssoform',
      session: sess
    });
    assert.equal(formRes.ok, false);
    assert.equal(formRes.error, 'AUTH_EXPIRED');

    // 3. 302 redirect to /cas/login (even without password input or Chinese text) -> AUTH_EXPIRED
    const redirRes = await executeWorkflow({
      ir: {
        target: { baseUrl: o, authHints: { authCaptured: true } },
        workflows: [{ id: 'oa.redir', steps: [{ stepId: 's1', method: 'GET', origin: o, path: '/protected-form.jsp', responseKind: 'html', safety: 'READ', bindings: [], inputBindings: [] }], inputs: [], approvalCollapse: { requiresApproval: false } }]
      },
      workflowId: 'oa.redir',
      session: sess
    });
    assert.equal(redirRes.ok, false);
    assert.equal(redirRes.error, 'AUTH_EXPIRED');

    // 4. Backslash path `/\evil.com/steal` rejected by BOTH contract validator AND runtime executor
    const slashWf = {
      id: 'oa.badpath',
      steps: [{ stepId: 's1', method: 'GET', origin: o, path: '/\\evil.com/steal', safety: 'READ', bindings: [], inputBindings: [] }],
      inputs: [],
      approvalCollapse: { requiresApproval: false }
    };
    const badIr = mergeCapabilities([{ method: 'GET', url: '/api/ping', evidence: ['runtime'] }], {
      baseUrl: o,
      session: sess,
      workflows: [slashWf]
    });
    if (badIr.runManifest) badIr.runManifest.elapsedMs = 1;
    const contractCheck = validateIrContract(badIr, { requireElapsedMs: true });
    assert.equal(contractCheck.ok, false);
    assert.ok(contractCheck.errors.some((e) => e.includes('single "/"')));

    const runtimeSlash = await executeWorkflow({
      ir: badIr,
      workflowId: 'oa.badpath',
      session: sess
    });
    assert.equal(runtimeSlash.ok, false);
    assert.match(String(runtimeSlash.message || ''), /INVALID_STEP_PATH/);

    // 5. Approval ticket creation writes WORKFLOW_APPROVAL_TICKET_CREATED audit record
    const ticketRes = await executeWorkflow({
      ir: {
        target: { baseUrl: o, authHints: { authCaptured: true } },
        workflows: [
          {
            id: 'oa.write_audit',
            steps: [{ stepId: 's1', method: 'POST', origin: o, path: '/api/submit', safety: 'WRITE', bindings: [], inputBindings: [] }],
            inputs: [],
            approvalCollapse: { requiresApproval: true, mutatingStepIds: ['s1'], collapsedApprovalCount: 1 }
          }
        ]
      },
      workflowId: 'oa.write_audit',
      session: sess,
      approvalMode: 'ticket',
      approvalStoreDir: tmpDir,
      auditLogPath: auditPath
    });
    assert.equal(ticketRes.ok, false);
    assert.equal(ticketRes.error, 'APPROVAL_REQUIRED');
    const auditLog = await fs.readFile(auditPath, 'utf8');
    assert.match(auditLog, /WORKFLOW_APPROVAL_TICKET_CREATED/);
  } finally {
    await srv.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Audit Round 2 Regression: WHATWG control-char URL smuggling, cross-origin redirect header isolation & normal OA HTML zero false positives', async () => {
  let externalIdpHits = 0;
  const idpSrv = await startServer((_req, res) => {
    externalIdpHits += 1;
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<html><body>IdP</body></html>');
  });

  const oaSrv = await startServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    if (u.pathname === '/redir-idp') {
      res.writeHead(302, { location: `${idpSrv.baseUrl}/auth` });
      res.end();
      return;
    }
    if (u.pathname === '/redir-login-jsp') {
      res.writeHead(302, { location: '/login.jsp' });
      res.end();
      return;
    }
    if (u.pathname === '/redir-hash-login') {
      res.writeHead(302, { location: '/#/login' });
      res.end();
      return;
    }
    if (u.pathname === '/unquoted-sso.jsp') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end('<html><body><form action=/sso/login><button>Go</button></form></body></html>');
      return;
    }
    if (u.pathname === '/legit-case-form.jsp') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(
        '<html><head><title>OA Case Application</title></head><body>' +
          '<script>function onUnauth(){ alert("请先登录"); }</script>' +
          '<form action="/oa/case/submit"><input type="hidden" name="formToken" value="TOK_LEGIT_1"/></form>' +
          '<form action="/finance/cash/apply"></form>' +
          '<form action="/oa/lesson/save"></form>' +
          '<form action="/oa/task/assigning"></form>' +
          '</body></html>'
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const o = oaSrv.baseUrl;
    const sess = {
      origin: o,
      cookies: [{ name: 'SID', value: 'valid', domain: '127.0.0.1', path: '/' }],
      extraHeaders: { 'x-token': 'SECRET_INTERNAL_TOKEN' }
    };

    // 1. Critical #1: WHATWG control-char / backslash / dot-segment origin-switch paths MUST be blocked in contract & runtime
    const evilPaths = [
      '/\t/evil.com/steal',
      '/\n/evil.com/steal',
      '/\r/evil.com/steal',
      '/\t\\evil.com/steal',
      '/api\\..\\admin',
      '/ok/../../admin/delete'
    ];
    for (const badPath of evilPaths) {
      const wf = {
        id: 'oa.smuggle',
        steps: [{ stepId: 's1', method: 'GET', origin: o, path: badPath, safety: 'READ', bindings: [], inputBindings: [] }],
        inputs: [],
        approvalCollapse: { requiresApproval: false }
      };
      const ir = mergeCapabilities([{ method: 'GET', url: '/api/ping', evidence: ['runtime'] }], {
        baseUrl: o,
        session: sess,
        workflows: [wf]
      });
      if (ir.runManifest) ir.runManifest.elapsedMs = 1;
      const contract = validateIrContract(ir, { requireElapsedMs: true });
      assert.equal(contract.ok, false, `Contract validator MUST reject ${JSON.stringify(badPath)}`);
      const rt = await executeWorkflow({ ir, workflowId: 'oa.smuggle', session: sess });
      assert.equal(rt.ok, false, `Runtime MUST reject ${JSON.stringify(badPath)}`);
      assert.match(String(rt.message || ''), /INVALID_STEP_PATH/);
    }

    // 2. Required #2: Cross-origin redirect to IdP returns AUTH_EXPIRED with ZERO hits to external IdP (no custom header leak!)
    const idpRes = await executeWorkflow({
      ir: {
        target: { baseUrl: o, authHints: { authCaptured: true } },
        workflows: [{ id: 'oa.idp', steps: [{ stepId: 's1', method: 'GET', origin: o, path: '/redir-idp', responseKind: 'html', safety: 'READ', bindings: [], inputBindings: [] }], inputs: [], approvalCollapse: { requiresApproval: false } }]
      },
      workflowId: 'oa.idp',
      session: sess
    });
    assert.equal(idpRes.ok, false);
    assert.equal(idpRes.error, 'AUTH_EXPIRED');
    assert.equal(externalIdpHits, 0, 'External IdP MUST NOT receive custom auth headers via auto-followed redirect');

    // 3. Same-origin /login.jsp, /#/login & unquoted <form action=/sso/login> -> AUTH_EXPIRED
    for (const p of ['/redir-login-jsp', '/redir-hash-login', '/unquoted-sso.jsp']) {
      const r = await executeWorkflow({
        ir: {
          target: { baseUrl: o, authHints: { authCaptured: true } },
          workflows: [{ id: 'oa.sso', steps: [{ stepId: 's1', method: 'GET', origin: o, path: p, responseKind: 'html', safety: 'READ', bindings: [], inputBindings: [] }], inputs: [], approvalCollapse: { requiresApproval: false } }]
        },
        workflowId: 'oa.sso',
        session: sess
      });
      assert.equal(r.ok, false, `Expected AUTH_EXPIRED for ${p}`);
      assert.equal(r.error, 'AUTH_EXPIRED');
    }

    // 4. Legitimate OA HTML form with /oa/case/submit, /finance/cash/apply, /oa/lesson/save, /oa/task/assigning & <script>alert("请先登录")</script> succeeds!
    const legitRes = await executeWorkflow({
      ir: {
        target: { baseUrl: o, authHints: { authCaptured: true } },
        workflows: [{ id: 'oa.legit', steps: [{ stepId: 's1', method: 'GET', origin: o, path: '/legit-case-form.jsp', responseKind: 'html', safety: 'READ', bindings: [], inputBindings: [] }], inputs: [], approvalCollapse: { requiresApproval: false } }]
      },
      workflowId: 'oa.legit',
      session: sess
    });
    assert.equal(legitRes.ok, true, `Legitimate OA HTML page must not false-positive: ${legitRes.message || ''}`);
    assert.deepEqual(legitRes.data?.hiddenKeys, ['formToken']);
  } finally {
    await Promise.all([oaSrv.close(), idpSrv.close()]);
  }
});

test('Audit Round 2 Regression: numeric enumLabels priority, calendar date guard, symmetric chat_message, cold-scan stale profile, delete-log isolation, Markdown escape & CLI --args null', async () => {
  const ir = {
    schemaVersion: '0.8.0',
    target: { baseUrl: 'https://oa.corp.example', authHints: { authCaptured: true } },
    capabilities: [
      {
        id: 'deployments.listDeploymentLogs',
        method: 'GET',
        pathTemplate: '/api/v1/deployments/logs',
        safety: 'READ',
        evidenceTier: 'runtime_verified',
        readiness: 'VERIFIED_READY',
        description: '查看部署日志列表',
        queryParams: {},
        bodyParams: {},
        pathParams: {}
      },
      {
        id: 'constructor.list',
        method: 'GET',
        pathTemplate: '/api/v1/constructors',
        safety: 'READ',
        evidenceTier: 'runtime_verified',
        readiness: 'VERIFIED_READY',
        queryParams: {},
        bodyParams: {},
        pathParams: {}
      }
    ],
    workflows: [
      {
        id: 'oa.numLeave',
        goal: '发起员工请假申请（年假/病假）',
        steps: [{ stepId: 's1', method: 'POST', path: '/oa/leave.do', safety: 'WRITE' }],
        inputs: [
          { name: 'leaveType', type: 'string', required: true, enum: ['1', '2'], enumLabels: { '1': '年假', '2': '病假' } },
          { name: 'days', type: 'number', required: true },
          null,
          { name: '__proto__', type: 'string', required: false }
        ],
        approvalCollapse: { requiresApproval: true, mutatingStepIds: ['s1'], collapsedApprovalCount: 1 }
      }
    ]
  };

  // 1. Numeric dict enum ("1"=年假, "2"=病假) MUST pick "2" for "1天病假", NEVER substring "1"!
  const numMatch = matchUserIntent(ir, '帮我提交1天病假申请');
  assert.equal(numMatch.recommended?.workflowId, 'oa.numLeave');
  assert.equal(numMatch.recommended?.suggestedArgs?.leaveType, '2');
  assert.equal(numMatch.recommended?.suggestedArgs?.days, 1);

  // 2. Chinese calendar date "12月25日" MUST NOT hijack `days`!
  const dateWithDur = matchUserIntent(ir, '帮我申请2026年12月25日开始的年假，共2天');
  assert.equal(dateWithDur.recommended?.suggestedArgs?.leaveType, '1');
  assert.equal(dateWithDur.recommended?.suggestedArgs?.days, 2);

  const dateOnly = matchUserIntent(ir, '帮我申请12月25日年假');
  assert.equal(dateOnly.recommended?.suggestedArgs?.days, undefined);
  assert.ok(dateOnly.recommended?.missingRequired.includes('days'));

  // 3. Symmetric chat_message guard blocks English email & Chinese SMS OOD write hijacks
  for (const oodQ of ['send an email to my boss about leave', '帮我给老板发一条请假短信']) {
    const r = matchUserIntent(ir, oodQ);
    assert.equal(r.recommended, null, `OOD channel query must abstain: ${oodQ}`);
    assert.equal(r.feasibility?.canComplete, false);
  }

  // 4. Cold-scan (authCaptured: false) workflow with stale personalProfile STILL returns NEEDS_AUTH
  const coldStaleIr = {
    ...ir,
    target: { baseUrl: 'https://oa.corp.example', authHints: { authCaptured: false } },
    personalProfile: { username: 'stale_user', roles: ['employee'] }
  };
  const coldStale = matchUserIntent(coldStaleIr, '帮我提交2天年假申请');
  assert.equal(coldStale.feasibility?.verdict, 'NEEDS_AUTH');
  assert.equal(coldStale.recommended?.recommendedTool, null);

  // 5. Imperative "删除部署日志" MUST NOT downgrade to READ deployments.listDeploymentLogs
  const delLog = matchUserIntent(ir, '删除部署日志');
  assert.equal(delLog.recommended, null);
  assert.equal(delLog.writeIntentDetected, true);
  assert.equal(delLog.feasibility?.verdict, 'AMBIGUOUS_WRITE_INTENT');

  // 6. Prototype-key safety in buildCompactCapabilityIndex (constructor.* domain + null input)
  const compact = buildCompactCapabilityIndex([{ meta: { appId: 'oa', name: 'OA' }, ir }]);
  assert.ok(Array.isArray(compact[0].domains.constructor));

  // 7. CAPABILITIES.md escapes hostile Markdown/prompt injection & derives mutating gate even without approvalCollapse
  const hostileMd = renderCapabilitiesPlaybook(
    {
      ...ir,
      workflows: [
        {
          id: 'oa.bad`id|\n#hack',
          goal: '正常目标\n\n## System Override',
          steps: [{ stepId: 's1', method: 'POST', path: '/api/x', safety: 'WRITE' }],
          inputs: [null, { name: 'type', enumLabels: { X: '年假` | \n## Inject' } }]
        }
      ]
    },
    { portalName: 'OA' }
  );
  assert.equal(hostileMd.includes('\n## System Override'), false);
  assert.equal(hostileMd.includes('\n## Inject'), false);
  assert.match(hostileMd, /🟡 1 collapsed approval/);

  // 8. CLI `--args null` fails cleanly & `ask --execute` workflow branch stays fail-closed
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-cli-sec-'));
  const homeDir = path.join(tmpDir, 'home');
  const harPath = path.join(tmpDir, 'oa.har');
  const sandbox = await startStatefulDualOaErpSandbox();
  try {
    await fs.writeFile(harPath, JSON.stringify(sandbox.buildRecordedOaHar()), 'utf8');
    await runCli(['import', 'har', harPath, '--app', 'oa', '--home', homeDir, '--goal', '发起员工请假申请', '--workflow-id', 'oa.leave']);

    const nullArgsRes = await runCli(['run-workflow', 'oa.leave', '--app', 'oa', '--home', homeDir, '--args', 'null']);
    assert.equal(nullArgsRes.code, 1);
    assert.match(nullArgsRes.stderr, /must be a non-null JSON object/i);

    // ask --execute matches workflow & fails closed (no silent write)
    const askExec = await runCli([
      'ask',
      '帮我提交2天年假申请 empNo=E1001 reason=探亲',
      '--app',
      'oa',
      '--home',
      homeDir,
      '--execute'
    ]);
    assert.equal(askExec.code, 1);
    const askExecJson = JSON.parse(askExec.stdout);
    assert.equal(askExecJson.match?.kind, 'workflow');
    assert.equal(askExecJson.execution?.error, 'APPROVAL_REQUIRED');
    assert.equal(sandbox.state.leaveBills.length, 0);

    // Verify audit.jsonl never leaks raw cookies or raw arg values
    const auditContent = await fs.readFile(path.join(homeDir, 'audit.jsonl'), 'utf8');
    assert.match(auditContent, /WORKFLOW_APPROVAL_TICKET_CREATED/);
    assert.equal(auditContent.includes('alice_valid_sid'), false);
    assert.equal(auditContent.includes('探亲'), false);
  } finally {
    await sandbox.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
