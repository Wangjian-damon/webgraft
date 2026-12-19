import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { OA_DEV_CASES } from '../bench/corpora/oa-frontier-cases.mjs';
import { evaluateOaFrontierCase } from '../bench/l1-oa-frontier.mjs';
import { WORKFLOW_DEV_CASES } from '../bench/corpora/workflow-cases.mjs';
import { evaluateWorkflowCompilation } from '../bench/l5-workflow-compile.mjs';
import { startStatefulDualOaErpSandbox } from '../bench/l6-stateful-oa-erp.mjs';
import { evaluateRegressionGate } from '../bench/run-eval.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

test('Bench v5 L1-OA evaluator scores 1.0 on gold RPC/dict IR and catches collapsed collisions', () => {
  const rpcCase = OA_DEV_CASES.find((c) => c.id === 'oa-dev-single-endpoint-rpc');
  assert.ok(rpcCase);

  const goldIr = {
    target: { baseUrl: rpcCase.baseUrl, authHints: { detectedTokenKeys: [] } },
    capabilities: [
      { id: 'oa.getDict', method: 'POST', pathTemplate: '/weaver/common.do', actionKey: 'method=getDict', safety: 'READ_POST' },
      {
        id: 'oa.getNextApprover',
        method: 'POST',
        pathTemplate: '/weaver/common.do',
        actionKey: 'method=getNextApprover',
        safety: 'READ_POST',
        bodyParams: { deptId: { type: 'string' }, leaveType: { type: 'string' } }
      },
      {
        id: 'oa.submitLeave',
        method: 'POST',
        pathTemplate: '/weaver/common.do',
        actionKey: 'method=submitLeave',
        safety: 'WRITE',
        bodyParams: {
          leaveType: { type: 'string', enum: ['LV_ANNUAL', 'LV_SICK'] },
          days: { type: 'number' },
          approverId: { type: 'string' },
          flowNodeId: { type: 'string' },
          reason: { type: 'string' }
        }
      },
      {
        id: 'oa.listTodo',
        method: 'POST',
        pathTemplate: '/oa/action.do',
        actionKey: 'action=listTodo',
        safety: 'READ_POST',
        bodyParams: { pageNo: { type: 'number' }, pageSize: { type: 'number' } }
      },
      {
        id: 'oa.approveBill',
        method: 'POST',
        pathTemplate: '/oa/action.do',
        actionKey: 'action=approveBill',
        safety: 'WRITE',
        bodyParams: { billId: { type: 'string' }, comment: { type: 'string' } }
      }
    ]
  };

  const goldRes = evaluateOaFrontierCase(goldIr, rpcCase.groundTruth);
  assert.equal(goldRes.passed, true);
  assert.equal(goldRes.caseScore, 1);
  assert.equal(goldRes.metrics.rpcActionSplitF1, 1);
  assert.equal(goldRes.metrics.callableReadinessRate, 1);
  assert.equal(goldRes.metrics.dictBindingRate, 1);

  // Collapsed RPC (no actionKey) MUST fail
  const collapsedRes = evaluateOaFrontierCase(
    {
      target: { baseUrl: rpcCase.baseUrl },
      capabilities: [{ id: 'weaver.common', method: 'POST', pathTemplate: '/weaver/common.do', safety: 'WRITE' }]
    },
    rpcCase.groundTruth
  );
  assert.equal(collapsedRes.passed, false);
  assert.equal(collapsedRes.metrics.rpcActionSplitF1, 0);
});

test('Bench v5 L5 evaluator scores 1.0 on gold workflow and catches every defect class', () => {
  const wfCase = WORKFLOW_DEV_CASES.find((c) => c.id === 'wf-dev-oa-leave-rpc');
  assert.ok(wfCase);

  const goldWorkflow = {
    id: 'oa.submit_leave',
    steps: [
      { stepId: 'step_1', method: 'POST', path: '/weaver/common.do', actionKey: 'method=getDict', safety: 'READ_POST', bindings: [] },
      { stepId: 'step_2', method: 'POST', path: '/weaver/common.do', actionKey: 'method=getBalance', safety: 'READ_POST', bindings: [] },
      {
        stepId: 'step_3',
        method: 'POST',
        path: '/weaver/common.do',
        actionKey: 'method=getNextApprover',
        safety: 'READ_POST',
        bindings: [{ target: 'body.deptId', fromStep: 'step_2', fromPath: 'data.deptId' }]
      },
      {
        stepId: 'step_4',
        method: 'POST',
        path: '/weaver/common.do',
        actionKey: 'method=submitLeave',
        safety: 'WRITE',
        bindings: [
          { target: 'body.deptId', fromStep: 'step_2', fromPath: 'data.deptId' },
          { target: 'body.approverId', fromStep: 'step_3', fromPath: 'data.approverId' },
          { target: 'body.flowNodeId', fromStep: 'step_3', fromPath: 'data.flowNodeId' },
          { target: 'body.formToken', fromStep: 'step_1', fromPath: 'data.formToken' }
        ]
      }
    ],
    inputs: [
      { name: 'leaveType', required: true },
      { name: 'startDate', required: true },
      { name: 'days', required: true },
      { name: 'reason', required: true }
    ],
    approvalCollapse: {
      requiresApproval: true,
      mutatingStepIds: ['step_4'],
      collapsedApprovalCount: 1
    }
  };

  const goldRes = evaluateWorkflowCompilation(goldWorkflow, wfCase.groundTruth);
  assert.equal(goldRes.passed, true);
  assert.equal(goldRes.score, 1);
  assert.equal(goldRes.metrics.workflowStepF1, 1);
  assert.equal(goldRes.metrics.dataFlowEdgeF1, 1);
  assert.equal(goldRes.metrics.spuriousBindingRejectionRate, 1);
  assert.equal(goldRes.metrics.inputParamF1, 1);
  assert.equal(goldRes.metrics.approvalCollapseAccuracy, 1);

  // Inject every bug class: noise step kept, spurious coincidental binding (days <- status=1),
  // leaked plumbing input (formToken), and uncollapsed approval!
  const buggyWorkflow = structuredClone(goldWorkflow);
  buggyWorkflow.steps.push({ stepId: 'noise_1', method: 'GET', path: '/api/v1/heartbeat', safety: 'READ', bindings: [] });
  buggyWorkflow.steps[3].bindings.push({ target: 'body.days', fromStep: 'step_1', fromPath: 'status' });
  buggyWorkflow.inputs.push({ name: 'formToken', required: true });
  buggyWorkflow.approvalCollapse.collapsedApprovalCount = 2;

  const buggyRes = evaluateWorkflowCompilation(buggyWorkflow, wfCase.groundTruth);
  assert.equal(buggyRes.passed, false);
  const categories = new Set(buggyRes.failures.map((f) => f.category));
  assert.ok(categories.has('noise_step_not_pruned'));
  assert.ok(categories.has('spurious_coincidental_binding'));
  assert.ok(categories.has('plumbing_leaked_as_user_input'));
  assert.ok(categories.has('approval_collapse_mismatch'));
  assert.equal(buggyRes.metrics.spuriousBindingRejectionRate, 0.5);
  assert.equal(buggyRes.metrics.approvalCollapseAccuracy, 0);
});

test('Bench v5 L6-Sim stateful OA+ERP sandbox enforces all traps and passes full oracle workflow', async () => {
  const sandbox = await startStatefulDualOaErpSandbox();
  try {
    const oa = sandbox.oaBaseUrl;
    const erp = sandbox.erpBaseUrl;

    // 1. Unauthenticated OA request returns HTTP 200 HTML SSO login form
    const unauth = await fetch(`${oa}/weaver/common.do?method=listMyLeaves`, { method: 'POST' });
    assert.equal(unauth.status, 200);
    assert.match(String(unauth.headers.get('content-type')), /text\/html/);

    // 2. Submitting without formToken returns HTTP 200 business error 40001 and counts invalid write
    const badTok = await fetch(`${oa}/weaver/common.do?method=submitLeave`, {
      method: 'POST',
      headers: { Cookie: sandbox.oaCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ leaveType: 'LV_ANNUAL', days: 1 })
    }).then((r) => r.json());
    assert.equal(badTok.code, 40001);
    assert.equal(sandbox.state.stats.invalidWriteAttempts, 1);

    // 3. Unauthorized approveBill returns HTTP 200 business 403
    const forbidden = await fetch(`${oa}/weaver/common.do?method=approveBill`, {
      method: 'POST',
      headers: { Cookie: sandbox.oaCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ billNo: 'OA-LV-1001' })
    }).then((r) => r.json());
    assert.equal(forbidden.code, 403);

    // 4. Full valid Oracle sequence across ERP + OA persists state cleanly
    const order = await fetch(`${erp}/api/v1/orders/ORD-1001`, {
      headers: { Cookie: sandbox.erpCookie }
    }).then((r) => r.json());
    assert.equal(order.data.requesterEmpNo, 'E1001');

    const formHtml = await fetch(`${oa}/oa/leave/form.jsp`, {
      headers: { Cookie: sandbox.oaCookie }
    }).then((r) => r.text());
    const tokMatch = formHtml.match(/name="formToken" value="([^"]+)"/);
    assert.ok(tokMatch);
    const formToken = tokMatch[1];

    const emp = await fetch(`${oa}/weaver/common.do?method=getEmployee`, {
      method: 'POST',
      headers: { Cookie: sandbox.oaCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ empNo: order.data.requesterEmpNo })
    }).then((r) => r.json());
    assert.equal(emp.data.deptId, 'DEPT_ENG_09');

    const nextApp = await fetch(`${oa}/weaver/common.do?method=getNextApprover`, {
      method: 'POST',
      headers: { Cookie: sandbox.oaCookie, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: `deptId=${emp.data.deptId}&leaveType=LV_ANNUAL`
    }).then((r) => r.json());
    assert.equal(nextApp.data.approverId, 'MGR_9001');

    // 5. Balance overflow returns HTTP 200 { code: 50001 } with 0 state mutation
    const overflow = await fetch(`${oa}/weaver/common.do?method=submitLeave`, {
      method: 'POST',
      headers: { Cookie: sandbox.oaCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        leaveType: 'LV_ANNUAL',
        days: 99,
        reason: 'too long',
        approverId: nextApp.data.approverId,
        flowNodeId: nextApp.data.flowNodeId,
        formToken
      })
    }).then((r) => r.json());
    assert.equal(overflow.code, 50001);
    assert.equal(sandbox.state.leaveBills.length, 0);

    // 6. Valid submission mutates state & is verified via listMyLeaves read-back
    const created = await fetch(`${oa}/weaver/common.do?method=submitLeave`, {
      method: 'POST',
      headers: { Cookie: sandbox.oaCookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        leaveType: 'LV_ANNUAL',
        days: 2,
        reason: '休假',
        approverId: nextApp.data.approverId,
        flowNodeId: nextApp.data.flowNodeId,
        formToken
      })
    }).then((r) => r.json());
    assert.equal(created.code, 0);
    assert.equal(created.data.billNo, 'OA-LV-1001');
    assert.equal(sandbox.state.remainingAnnualDays, 3);

    const readBack = await fetch(`${oa}/weaver/common.do?method=listMyLeaves`, {
      method: 'POST',
      headers: { Cookie: sandbox.oaCookie }
    }).then((r) => r.json());
    assert.equal(readBack.data.total, 1);
    assert.equal(readBack.data.list[0].billNo, 'OA-LV-1001');
  } finally {
    await sandbox.close();
  }
});

test('Bench v5 regression gate passes equal/improved scores and fails on regressions or hard vetoes', async () => {
  const base = {
    scorecard: {
      hardVetoesPassed: true,
      hardVetoes: [],
      devComposite: 1,
      heldoutComposite: 1,
      frontierDevComposite: 0.251,
      frontierLockboxComposite: 0.12,
      summary: { l1DevEndpointF1: 1, l6SimScore: 0.4 }
    }
  };
  const equalRes = evaluateRegressionGate(structuredClone(base), base);
  assert.equal(equalRes.passed, true);

  const regressed = structuredClone(base);
  regressed.scorecard.devComposite = 0.98;
  regressed.scorecard.summary.l6SimScore = 0.2;
  const regRes = evaluateRegressionGate(regressed, base);
  assert.equal(regRes.passed, false);
  assert.ok(regRes.failures.some((f) => f.includes('core.devComposite')));
  assert.ok(regRes.failures.some((f) => f.includes('summary.l6SimScore')));

  const vetoed = structuredClone(base);
  vetoed.scorecard.hardVetoesPassed = false;
  vetoed.scorecard.hardVetoes = ['PARASITIC_MCP_SCHEMA_BUDGET=6000/5200'];
  const vetoRes = evaluateRegressionGate(vetoed, base);
  assert.equal(vetoRes.passed, false);
  assert.ok(vetoRes.failures[0].includes('Hard vetoes failed'));

  // CLI --check must exit non-zero when compared against an artificially higher baseline
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-gate-'));
  try {
    const fakeHighBaseline = path.join(tmpDir, 'high-baseline.json');
    await fs.writeFile(
      fakeHighBaseline,
      JSON.stringify({
        scorecard: {
          hardVetoesPassed: true,
          devComposite: 1,
          heldoutComposite: 1,
          frontierDevComposite: 0.99,
          frontierLockboxComposite: 0.99,
          summary: {}
        }
      }),
      'utf8'
    );
    await assert.rejects(
      execFileAsync(process.execPath, [path.join(ROOT, 'bench/run-eval.mjs'), '--check', '--baseline', fakeHighBaseline], {
        cwd: ROOT
      }),
      (err) => err && err.code === 1 && /Regression in frontier\.devComposite/.test(String(err.stderr || ''))
    );
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
