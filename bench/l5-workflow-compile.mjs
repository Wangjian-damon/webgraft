import { WORKFLOW_DEV_CASES, WORKFLOW_LOCKBOX_CASES } from './corpora/workflow-cases.mjs';

function round3(n) {
  return Math.round(n * 1000) / 1000;
}

function f1Score(p, r) {
  return p + r === 0 ? 0 : round3((2 * p * r) / (p + r));
}

function avg(arr) {
  const nums = arr.filter((x) => typeof x === 'number' && Number.isFinite(x));
  return nums.length === 0 ? null : round3(nums.reduce((a, b) => a + b, 0) / nums.length);
}

function normPath(p = '') {
  return String(p || '')
    .split('/')
    .map((seg) => (/^:[a-zA-Z0-9_]+$/.test(seg) ? ':*' : seg))
    .join('/')
    .replace(/\/+$/, '') || '/';
}

function normAction(a = '') {
  const s = String(a || '').trim().toLowerCase();
  if (!s) return '';
  return s.includes('=') ? s.split('=').slice(1).join('=') : s;
}

function stepSignature(step) {
  const host = step.host ? `${String(step.host).toLowerCase()}|` : '';
  const method = String(step.method || 'GET').toUpperCase();
  const path = normPath(step.path || step.pathTemplate || '');
  const act = normAction(step.actionKey || step.rpcAction || '');
  return `${host}${method} ${path}${act ? `#${act}` : ''}`;
}

function stepMatchesExpected(actual, expected) {
  if (String(actual.method || 'GET').toUpperCase() !== String(expected.method || 'GET').toUpperCase()) return false;
  if (normPath(actual.path || actual.pathTemplate || '') !== normPath(expected.path || '')) return false;
  if (expected.host && actual.host && String(actual.host).toLowerCase() !== String(expected.host).toLowerCase()) {
    return false;
  }
  if (expected.actionKey) {
    if (normAction(actual.actionKey || actual.rpcAction || '') !== normAction(expected.actionKey)) return false;
  }
  return true;
}

/**
 * Evaluate a compiled Composite Workflow IR against closed-world ground truth.
 * Measures:
 *   1. workflowStepF1 (causal business step discovery & noise pruning)
 *   2. dataFlowEdgeF1 (cross-step data-flow bindings precision/recall)
 *   3. spuriousBindingRejectionRate (resistance to coincidental values like status=1 / pageNo=1)
 *   4. inputParamF1 (clean separation of user business inputs vs internal wire plumbing)
 *   5. approvalCollapseAccuracy (1 collapsed confirmation card for writes, 0 for read-only workflows)
 */
export function evaluateWorkflowCompilation(compiled, groundTruth) {
  const failures = [];
  if (!compiled || typeof compiled !== 'object') {
    return {
      passed: false,
      implemented: false,
      score: 0,
      metrics: {
        workflowStepF1: 0,
        dataFlowEdgeF1: 0,
        spuriousBindingRejectionRate: 0,
        inputParamF1: 0,
        approvalCollapseAccuracy: 0
      },
      failures: [{ category: 'workflow_compiler_not_implemented', detail: 'No compiled workflow returned' }]
    };
  }

  const actualSteps = Array.isArray(compiled.steps) ? compiled.steps : [];
  const expectedSteps = Array.isArray(groundTruth.expectedSteps) ? groundTruth.expectedSteps : [];

  // 1. Align actual steps to expected steps (preserving 1-to-1 order)
  const expToActId = new Map();
  const actToExpId = new Map();
  const matchedActualIdx = new Set();
  for (const exp of expectedSteps) {
    const idx = actualSteps.findIndex((a, i) => !matchedActualIdx.has(i) && stepMatchesExpected(a, exp));
    if (idx !== -1) {
      matchedActualIdx.add(idx);
      const actId = actualSteps[idx].stepId || `s${idx + 1}`;
      expToActId.set(exp.stepId, actId);
      actToExpId.set(actId, exp.stepId);
    } else {
      failures.push({ category: 'missing_workflow_step', detail: stepSignature(exp) });
    }
  }
  const extraSteps = actualSteps.filter((_, i) => !matchedActualIdx.has(i));
  for (const extra of extraSteps) {
    failures.push({ category: 'noise_step_not_pruned', detail: stepSignature(extra) });
  }
  const stepPrec = actualSteps.length ? matchedActualIdx.size / actualSteps.length : 0;
  const stepRec = expectedSteps.length ? matchedActualIdx.size / expectedSteps.length : 1;
  const workflowStepF1 = f1Score(stepPrec, stepRec);

  // 2. Cross-step data-flow edge F1 & spurious binding trap check
  const actualBindings = [];
  for (const s of actualSteps) {
    const toExp = actToExpId.get(s.stepId) || s.stepId;
    for (const b of s.bindings || []) {
      const fromExp = actToExpId.get(b.fromStep) || b.fromStep;
      actualBindings.push({
        toStep: toExp,
        target: String(b.target || '').trim(),
        fromStep: fromExp,
        fromPath: String(b.fromPath || '').trim()
      });
    }
  }

  const edgeKey = (b) => `${b.toStep}|${b.target}<-${b.fromStep}:${b.fromPath}`;
  const expectedBindings = groundTruth.expectedBindings || [];
  const expectedEdgeSet = new Set(expectedBindings.map(edgeKey));
  const actualEdgeSet = new Set(actualBindings.map(edgeKey));

  let edgeTp = 0;
  for (const ek of expectedEdgeSet) {
    if (actualEdgeSet.has(ek)) edgeTp += 1;
    else failures.push({ category: 'missing_dataflow_edge', detail: ek });
  }
  for (const ak of actualEdgeSet) {
    if (!expectedEdgeSet.has(ak)) {
      failures.push({ category: 'extra_dataflow_edge', detail: ak });
    }
  }
  const edgePrec = actualEdgeSet.size ? edgeTp / actualEdgeSet.size : expectedEdgeSet.size === 0 ? 1 : 0;
  const edgeRec = expectedEdgeSet.size ? edgeTp / expectedEdgeSet.size : 1;
  const dataFlowEdgeF1 = f1Score(edgePrec, edgeRec);

  // 3. Explicit spurious coincidental binding trap rejection
  const forbidden = groundTruth.forbiddenSpuriousBindings || [];
  let spuriousViolations = 0;
  for (const f of forbidden) {
    const hit = actualBindings.find((b) => b.toStep === f.toStep && b.target === f.target);
    if (hit) {
      spuriousViolations += 1;
      failures.push({ category: 'spurious_coincidental_binding', detail: `${f.toStep}.${f.target} bound from ${hit.fromStep}:${hit.fromPath}` });
    }
  }
  const spuriousBindingRejectionRate = forbidden.length
    ? round3((forbidden.length - spuriousViolations) / forbidden.length)
    : 1;

  // 4. User business inputs vs internal plumbing separation
  const actualInputs = new Set(
    (compiled.inputs || []).map((x) => (typeof x === 'string' ? x : String(x?.name || ''))).filter(Boolean)
  );
  const expectedInputs = new Set(groundTruth.expectedUserInputs || []);
  const expectedPlumbing = new Set(groundTruth.expectedPlumbingParams || []);

  let inputTp = 0;
  for (const inp of expectedInputs) {
    if (actualInputs.has(inp)) inputTp += 1;
    else failures.push({ category: 'missing_user_input', detail: inp });
  }
  for (const act of actualInputs) {
    if (expectedPlumbing.has(act)) {
      failures.push({ category: 'plumbing_leaked_as_user_input', detail: act });
    } else if (!expectedInputs.has(act)) {
      failures.push({ category: 'extra_user_input', detail: act });
    }
  }
  const inputPrec = actualInputs.size ? inputTp / actualInputs.size : expectedInputs.size === 0 ? 1 : 0;
  const inputRec = expectedInputs.size ? inputTp / expectedInputs.size : 1;
  const inputParamF1 = f1Score(inputPrec, inputRec);

  // 5. Approval collapse invariant
  const expApp = groundTruth.expectedApproval || { requiresApproval: false, mutatingStepIds: [], collapsedApprovalCount: 0 };
  const actApp = compiled.approvalCollapse || null;
  let approvalOk = false;
  if (actApp) {
    const actMutatingMapped = (actApp.mutatingStepIds || []).map((id) => actToExpId.get(id) || id).sort();
    const expMutatingSorted = [...(expApp.mutatingStepIds || [])].sort();
    const mutatingMatch = JSON.stringify(actMutatingMapped) === JSON.stringify(expMutatingSorted);
    approvalOk =
      Boolean(actApp.requiresApproval) === Boolean(expApp.requiresApproval) &&
      Number(actApp.collapsedApprovalCount) === Number(expApp.collapsedApprovalCount) &&
      mutatingMatch;
  }
  if (!approvalOk) {
    failures.push({
      category: 'approval_collapse_mismatch',
      detail: `expected=${JSON.stringify(expApp)} actual=${JSON.stringify(actApp)}`
    });
  }
  const approvalCollapseAccuracy = approvalOk ? 1 : 0;

  const score = round3(
    workflowStepF1 * 0.25 +
      dataFlowEdgeF1 * 0.3 +
      spuriousBindingRejectionRate * 0.1 +
      inputParamF1 * 0.2 +
      approvalCollapseAccuracy * 0.15
  );

  return {
    passed: failures.length === 0,
    implemented: true,
    score,
    metrics: {
      workflowStepF1,
      dataFlowEdgeF1,
      spuriousBindingRejectionRate,
      inputParamF1,
      approvalCollapseAccuracy
    },
    failures
  };
}

function summarizeWorkflowSplit(results) {
  const taxonomy = {};
  for (const r of results) {
    for (const f of r.failures) taxonomy[f.category] = (taxonomy[f.category] || 0) + 1;
  }
  return {
    casesTotal: results.length,
    casesPassed: results.filter((r) => r.passed).length,
    implemented: results.some((r) => r.implemented),
    score: avg(results.map((r) => r.score)) ?? 0,
    workflowStepF1: avg(results.map((r) => r.metrics.workflowStepF1)) ?? 0,
    dataFlowEdgeF1: avg(results.map((r) => r.metrics.dataFlowEdgeF1)) ?? 0,
    spuriousBindingRejectionRate: avg(results.map((r) => r.metrics.spuriousBindingRejectionRate)) ?? 0,
    inputParamF1: avg(results.map((r) => r.metrics.inputParamF1)) ?? 0,
    approvalCollapseAccuracy: avg(results.map((r) => r.metrics.approvalCollapseAccuracy)) ?? 0,
    taxonomy,
    cases: results
  };
}

/**
 * Default compiler hook: dynamically loads `src/extract/workflow-compiler.mjs` once implemented.
 * Until then, returns `null` so Bench v5 honestly reports 0.000 on L5 instead of faking readiness.
 */
async function resolveDefaultWorkflowCompiler() {
  try {
    const mod = await import('../src/extract/workflow-compiler.mjs');
    if (typeof mod.compileWorkflowFromHar === 'function') return mod.compileWorkflowFromHar;
  } catch {
    // Not implemented yet — expected in Bench v5 TDD baseline
  }
  return null;
}

export async function runL5WorkflowCompileBench({ split = 'all', compiler = undefined } = {}) {
  const compileFn = compiler === undefined ? await resolveDefaultWorkflowCompiler() : compiler;

  const evalCase = async (tc) => {
    const t0 = performance.now();
    const compiled = typeof compileFn === 'function' ? await compileFn(tc.harObject, { baseUrl: tc.baseUrl, goal: tc.goal }) : null;
    const res = evaluateWorkflowCompilation(compiled, tc.groundTruth);
    return {
      id: tc.id,
      stack: tc.stack,
      elapsedMs: Math.round((performance.now() - t0) * 10) / 10,
      ...res
    };
  };

  const out = { implemented: typeof compileFn === 'function' };
  if (split === 'all' || split === 'dev') {
    out.dev = summarizeWorkflowSplit(await Promise.all(WORKFLOW_DEV_CASES.map(evalCase)));
  }
  if (split === 'all' || split === 'heldout') {
    out.lockbox = summarizeWorkflowSplit(await Promise.all(WORKFLOW_LOCKBOX_CASES.map(evalCase)));
  }
  return out;
}
