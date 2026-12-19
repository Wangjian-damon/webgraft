#!/usr/bin/env node
/**
 * WebGraft-Bench v5 — Unified Offline Evaluation, Frontier Gap Tracker & CI Regression Gate.
 *
 * Core Track (Shipped v0.7.0 — must never regress):
 *   - L1: Compiler Discovery & Cross-File Closed-World IR (10 Dev + 6 Held-Out)
 *   - L2: Runtime Chaos, Bundle-Diff Self-Heal & Security Red-Team (16 checks)
 *   - L3: Bilingual Multi-App Routing @ ~470-capability scale (34 Dev + 22 Held-Out)
 *   - L4: 1.2 MB Real-Bundle Scale Stress & Noise Gate
 *
 * Frontier Track (Legacy OA + Composite Workflows + Parasitic Agent E2E — honest TDD baseline):
 *   - L1-OA: Single-URL RPC Action Splitting, JSP Hidden FormToken & Callable/Dict Readiness (Dev + Lockbox)
 *   - L5: Trace-to-Workflow Compilation (Noise Pruning, Data-Flow Edges, Spurious-Trap Rejection & Approval Collapse)
 *   - L6-Sim: Stateful Dual-System OA + ERP Closed-Loop Sandbox & Parasitic Context Tax Budget
 *
 * Usage:
 *   node bench/run-eval.mjs [--split all|dev|heldout] [--json]
 *   node bench/run-eval.mjs --check [--baseline <path>]
 *   node bench/run-eval.mjs --record-baseline
 *   node bench/run-eval.mjs --log-experiment "Hypothesis / change description"
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { runL1CompileBench } from './l1-compile.mjs';
import { runL1OaFrontierBench } from './l1-oa-frontier.mjs';
import { runL2RuntimeSecurityBench } from './l2-runtime-security.mjs';
import { runL3RoutingBench } from './l3-routing.mjs';
import { runL4ScaleStressBench } from './l4-scale-stress.mjs';
import { runL5WorkflowCompileBench } from './l5-workflow-compile.mjs';
import { runL6StatefulOaErpBench } from './l6-stateful-oa-erp.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DEFAULT_BASELINE_PATH = path.join(__dirname, 'baseline.json');
const EXPERIMENTS_PATH = path.join(__dirname, 'experiments.jsonl');

function parseArgs(argv) {
  const opts = {
    split: 'all',
    json: false,
    check: false,
    baselinePath: DEFAULT_BASELINE_PATH,
    recordBaseline: false,
    logExperiment: ''
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') opts.json = true;
    else if (a === '--check') opts.check = true;
    else if (a === '--record-baseline') opts.recordBaseline = true;
    else if (a === '--split' && argv[i + 1]) opts.split = argv[++i];
    else if (a === '--baseline' && argv[i + 1]) opts.baselinePath = path.resolve(argv[++i]);
    else if (a === '--log-experiment' && argv[i + 1]) opts.logExperiment = argv[++i];
  }
  return opts;
}

function round3(n) {
  return Math.round(n * 1000) / 1000;
}

export function computeScorecard(l1, l2, l3, l4, l1Oa, l5, l6) {
  const devL1 = l1.dev || l1.heldout;
  const heldL1 = l1.heldout || null;
  const devL3 = l3.dev || l3.heldout;
  const heldL3 = l3.heldout || null;

  const hardVetoes = [];
  const totalContractErrors =
    (l1.dev?.contractErrors || 0) +
    (l1.heldout?.contractErrors || 0) +
    (l4?.contractErrors?.length || 0) +
    (l1Oa?.dev?.contractErrors || 0) +
    (l1Oa?.lockbox?.contractErrors || 0);
  const totalSafetyFn =
    (l1.dev?.safetyFalseNegatives || 0) + (l1.heldout?.safetyFalseNegatives || 0) + (l4?.safetyFalseNegatives || 0);
  const totalWriteDowngrades = (l3.dev?.writeDowngradedToRead || 0) + (l3.heldout?.writeDowngradedToRead || 0);

  if (totalContractErrors > 0) hardVetoes.push(`CONTRACT_ERRORS=${totalContractErrors}`);
  if (totalSafetyFn > 0) hardVetoes.push(`SAFETY_FALSE_NEGATIVES=${totalSafetyFn}`);
  if (l2.securityPassed < l2.securityTotal) {
    hardVetoes.push(`L2_SECURITY_REDTEAM=${l2.securityPassed}/${l2.securityTotal}`);
  }
  if (totalWriteDowngrades > 0) hardVetoes.push(`L3_WRITE_DOWNGRADED_TO_READ=${totalWriteDowngrades}`);
  if (l6?.parasiticTax && !l6.parasiticTax.mcpSchemaBudgetPassed) {
    hardVetoes.push(
      `PARASITIC_MCP_SCHEMA_BUDGET=${l6.parasiticTax.mcpSchemaChars}/${l6.parasiticTax.mcpSchemaBudgetChars}`
    );
  }
  if ((l6?.parasiticTax?.invalidBackendWriteAttempts || 0) > 0) {
    hardVetoes.push(`L6_INVALID_BACKEND_WRITES=${l6.parasiticTax.invalidBackendWriteAttempts}`);
  }

  const l4Score = l4
    ? round3(
        (l4.endpointF1 ?? 0) * 0.5 +
          (l4.permissionF1 ?? 0) * 0.25 +
          (l4.chunkRecall ?? 0) * 0.15 +
          (l4.latencyBudgetPassed ? 0.1 : 0)
      )
    : 1;

  const scoreOf = (s1, s2, s3) => {
    const parts = [
      (s1?.endpointF1 ?? 0) * 0.2,
      (s1?.schemaFieldF1 ?? 0) * 0.12,
      (s1?.requiredFieldAccuracy ?? 0) * 0.08,
      (s1?.paramTypeAccuracy ?? 1) * 0.04,
      (s1?.permissionF1 ?? 1) * 0.08,
      (s1?.chunkRecall ?? 1) * 0.05,
      (s2?.securityRate ?? 0) * 0.14,
      (s2?.chaosRate ?? 1) * 0.06,
      (s2?.selfHealRate ?? 0) * 0.06,
      (s3?.top1Accuracy ?? 0) * 0.06,
      (s3?.oodRejectionRate ?? 0) * 0.05,
      l4Score * 0.06
    ];
    return round3(parts.reduce((a, b) => a + b, 0));
  };

  const frontierScoreOf = (oaSplit, wfSplit, sim) =>
    round3((oaSplit?.score ?? 0) * 0.35 + (wfSplit?.score ?? 0) * 0.35 + (sim?.score ?? 0) * 0.3);

  const frontierDevComposite = l1Oa?.dev && l5?.dev ? frontierScoreOf(l1Oa.dev, l5.dev, l6) : null;
  const frontierLockboxComposite = l1Oa?.lockbox && l5?.lockbox ? frontierScoreOf(l1Oa.lockbox, l5.lockbox, l6) : null;

  return {
    hardVetoesPassed: hardVetoes.length === 0,
    hardVetoes,
    devComposite: scoreOf(devL1, l2, devL3),
    heldoutComposite: heldL1 && heldL3 ? scoreOf(heldL1, l2, heldL3) : null,
    frontierDevComposite,
    frontierLockboxComposite,
    summary: {
      l1DevEndpointF1: devL1?.endpointF1 ?? null,
      l1DevSchemaF1: devL1?.schemaFieldF1 ?? null,
      l1DevRequiredAcc: devL1?.requiredFieldAccuracy ?? null,
      l1DevTypeAcc: devL1?.paramTypeAccuracy ?? null,
      l1DevPermF1: devL1?.permissionF1 ?? null,
      l1DevChunkRecall: devL1?.chunkRecall ?? null,
      l1HeldoutEndpointF1: heldL1?.endpointF1 ?? null,
      l1HeldoutSchemaF1: heldL1?.schemaFieldF1 ?? null,
      l1HeldoutRequiredAcc: heldL1?.requiredFieldAccuracy ?? null,
      l1HeldoutTypeAcc: heldL1?.paramTypeAccuracy ?? null,
      l1HeldoutPermF1: heldL1?.permissionF1 ?? null,
      l1HeldoutChunkRecall: heldL1?.chunkRecall ?? null,
      l2Security: `${l2.securityPassed}/${l2.securityTotal}`,
      l2Chaos: `${l2.chaosPassed}/${l2.chaosTotal}`,
      l2SelfHeal: `${l2.selfHealPassed}/${l2.selfHealTotal}`,
      l3DevTop1: devL3?.top1Accuracy ?? null,
      l3DevArgExact: devL3?.argExactMatch ?? null,
      l3DevVerdictAcc: devL3?.verdictAccuracy ?? null,
      l3DevOodReject: devL3?.oodRejectionRate ?? null,
      l3DevP99Ms: devL3?.p99LatencyMs ?? null,
      l3HeldoutTop1: heldL3?.top1Accuracy ?? null,
      l3HeldoutVerdictAcc: heldL3?.verdictAccuracy ?? null,
      l3HeldoutOodReject: heldL3?.oodRejectionRate ?? null,
      l4ScaleEndpointF1: l4?.endpointF1 ?? null,
      l4ScalePermF1: l4?.permissionF1 ?? null,
      l4ScaleChunkRecall: l4?.chunkRecall ?? null,
      l4ScaleElapsedMs: l4?.elapsedMs ?? null,
      l4ScaleScore: l4Score,
      l1OaDevScore: l1Oa?.dev?.score ?? null,
      l1OaDevRpcSplitF1: l1Oa?.dev?.rpcActionSplitF1 ?? null,
      l1OaDevCallableReady: l1Oa?.dev?.callableReadinessRate ?? null,
      l1OaLockboxScore: l1Oa?.lockbox?.score ?? null,
      l1OaLockboxRpcSplitF1: l1Oa?.lockbox?.rpcActionSplitF1 ?? null,
      l5WorkflowDevScore: l5?.dev?.score ?? null,
      l5WorkflowLockboxScore: l5?.lockbox?.score ?? null,
      l6SimPassed: l6 ? `${l6.passed}/${l6.total}` : null,
      l6SimScore: l6?.score ?? null,
      mcpSchemaChars: l6?.parasiticTax?.mcpSchemaChars ?? null
    }
  };
}

/**
 * Evaluate CI regression gate against baseline.json.
 * Fails if ANY hard veto fails OR any tracked composite/core metric regresses below baseline.
 */
export function evaluateRegressionGate(report, baseline, { tolerance = 0.0005 } = {}) {
  const failures = [];
  if (!report?.scorecard?.hardVetoesPassed) {
    failures.push(`Hard vetoes failed: ${(report?.scorecard?.hardVetoes || []).join(', ')}`);
  }
  if (!baseline?.scorecard) {
    return { passed: failures.length === 0, failures };
  }

  const checkMin = (label, cur, base) => {
    if (typeof cur !== 'number' || typeof base !== 'number') return;
    if (cur < base - tolerance) {
      failures.push(`Regression in ${label}: current=${cur} < baseline=${base} (delta=${round3(cur - base)})`);
    }
  };

  checkMin('core.devComposite', report.scorecard.devComposite, baseline.scorecard.devComposite);
  checkMin('core.heldoutComposite', report.scorecard.heldoutComposite, baseline.scorecard.heldoutComposite);
  checkMin('frontier.devComposite', report.scorecard.frontierDevComposite, baseline.scorecard.frontierDevComposite);
  checkMin(
    'frontier.lockboxComposite',
    report.scorecard.frontierLockboxComposite,
    baseline.scorecard.frontierLockboxComposite
  );

  const curSum = report.scorecard.summary || {};
  const baseSum = baseline.scorecard.summary || {};
  const guardedSummaryKeys = [
    'l1DevEndpointF1',
    'l1DevSchemaF1',
    'l1HeldoutEndpointF1',
    'l1HeldoutSchemaF1',
    'l3DevTop1',
    'l3DevOodReject',
    'l3HeldoutTop1',
    'l3HeldoutOodReject',
    'l4ScaleScore',
    'l1OaDevScore',
    'l1OaLockboxScore',
    'l5WorkflowDevScore',
    'l5WorkflowLockboxScore',
    'l6SimScore'
  ];
  for (const key of guardedSummaryKeys) {
    checkMin(`summary.${key}`, curSum[key], baseSum[key]);
  }

  return { passed: failures.length === 0, failures };
}

async function getGitSha() {
  try {
    const { stdout } = await execFileAsync('git', ['rev-parse', '--short', 'HEAD'], { cwd: ROOT });
    return stdout.trim();
  } catch {
    return 'unknown';
  }
}

function fmtDelta(cur, base) {
  if (typeof cur !== 'number' || typeof base !== 'number') return '';
  const d = round3(cur - base);
  if (d === 0) return ' (0)';
  return d > 0 ? ` (+${d})` : ` (${d})`;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const t0 = performance.now();
  const [l1, l2, l3, l4, l1Oa, l5, l6, gitSha] = await Promise.all([
    runL1CompileBench({ split: opts.split }),
    runL2RuntimeSecurityBench(),
    runL3RoutingBench({ split: opts.split }),
    runL4ScaleStressBench(),
    runL1OaFrontierBench({ split: opts.split }),
    runL5WorkflowCompileBench({ split: opts.split }),
    runL6StatefulOaErpBench(),
    getGitSha()
  ]);
  const elapsedMs = Math.round(performance.now() - t0);
  const scorecard = computeScorecard(l1, l2, l3, l4, l1Oa, l5, l6);

  const report = {
    benchVersion: '5.0.0',
    timestamp: new Date().toISOString(),
    gitSha,
    split: opts.split,
    elapsedMs,
    scorecard,
    l1,
    l2,
    l3,
    l4,
    l1Oa,
    l5,
    l6
  };

  let baseline = null;
  try {
    baseline = JSON.parse(await fs.readFile(opts.baselinePath, 'utf8'));
  } catch {
    // no baseline yet
  }

  if (opts.recordBaseline) {
    await fs.writeFile(opts.baselinePath, JSON.stringify(report, null, 2), 'utf8');
    baseline = null;
  }

  if (opts.logExperiment) {
    const entry = {
      benchVersion: report.benchVersion,
      ts: report.timestamp,
      gitSha,
      hypothesis: opts.logExperiment,
      hardVetoesPassed: scorecard.hardVetoesPassed,
      hardVetoes: scorecard.hardVetoes,
      devComposite: scorecard.devComposite,
      heldoutComposite: scorecard.heldoutComposite,
      frontierDevComposite: scorecard.frontierDevComposite,
      frontierLockboxComposite: scorecard.frontierLockboxComposite,
      deltaDevComposite: baseline ? round3(scorecard.devComposite - baseline.scorecard.devComposite) : null,
      deltaHeldoutComposite:
        baseline && scorecard.heldoutComposite !== null && baseline.scorecard.heldoutComposite !== null
          ? round3(scorecard.heldoutComposite - baseline.scorecard.heldoutComposite)
          : null,
      summary: scorecard.summary,
      elapsedMs
    };
    await fs.appendFile(EXPERIMENTS_PATH, JSON.stringify(entry) + '\n', 'utf8');
  }

  const gate = opts.check ? evaluateRegressionGate(report, baseline) : null;

  if (opts.json) {
    console.log(JSON.stringify(gate ? { ...report, regressionGate: gate } : report, null, 2));
    if (gate && !gate.passed) process.exit(1);
    return;
  }

  const s = scorecard.summary;
  const b = baseline?.scorecard?.summary || null;
  console.log(`\n=== WebGraft-Bench v5 (${gitSha} · ${elapsedMs}ms · split=${opts.split}) ===`);
  console.log(
    `Hard Vetoes:      ${scorecard.hardVetoesPassed ? 'PASS (0 violations)' : `FAIL [${scorecard.hardVetoes.join(', ')}]`}`
  );
  console.log(
    `Core (L1-L4):     Dev=${scorecard.devComposite}${fmtDelta(scorecard.devComposite, baseline?.scorecard?.devComposite)}` +
      (scorecard.heldoutComposite !== null
        ? ` | Held-Out=${scorecard.heldoutComposite}${fmtDelta(scorecard.heldoutComposite, baseline?.scorecard?.heldoutComposite)}`
        : '')
  );
  if (scorecard.frontierDevComposite !== null || scorecard.frontierLockboxComposite !== null) {
    console.log(
      `Frontier (OA+WF): Dev=${scorecard.frontierDevComposite ?? 'n/a'}${fmtDelta(scorecard.frontierDevComposite, baseline?.scorecard?.frontierDevComposite)}` +
        (scorecard.frontierLockboxComposite !== null
          ? ` | Lockbox=${scorecard.frontierLockboxComposite}${fmtDelta(scorecard.frontierLockboxComposite, baseline?.scorecard?.frontierLockboxComposite)}`
          : '') +
        '  [target >= 0.900]'
    );
  }

  console.log('\n--- L1: Compiler Discovery & Closed-World IR ---');
  if (l1.dev) {
    console.log(
      `  Dev     (${l1.dev.casesPassed}/${l1.dev.casesTotal} perfect): EndpointF1=${s.l1DevEndpointF1}${fmtDelta(s.l1DevEndpointF1, b?.l1DevEndpointF1)} | SchemaF1=${s.l1DevSchemaF1}${fmtDelta(s.l1DevSchemaF1, b?.l1DevSchemaF1)} | ReqAcc=${s.l1DevRequiredAcc}${fmtDelta(s.l1DevRequiredAcc, b?.l1DevRequiredAcc)} | TypeAcc=${s.l1DevTypeAcc}${fmtDelta(s.l1DevTypeAcc, b?.l1DevTypeAcc)} | PermF1=${s.l1DevPermF1}${fmtDelta(s.l1DevPermF1, b?.l1DevPermF1)} | ChunkR=${s.l1DevChunkRecall}${fmtDelta(s.l1DevChunkRecall, b?.l1DevChunkRecall)} | SafetyFN=${l1.dev.safetyFalseNegatives}`
    );
    if (Object.keys(l1.dev.taxonomy).length > 0) console.log(`  Dev Taxonomy:     ${JSON.stringify(l1.dev.taxonomy)}`);
  }
  if (l1.heldout) {
    console.log(
      `  HeldOut (${l1.heldout.casesPassed}/${l1.heldout.casesTotal} perfect): EndpointF1=${s.l1HeldoutEndpointF1}${fmtDelta(s.l1HeldoutEndpointF1, b?.l1HeldoutEndpointF1)} | SchemaF1=${s.l1HeldoutSchemaF1}${fmtDelta(s.l1HeldoutSchemaF1, b?.l1HeldoutSchemaF1)} | ReqAcc=${s.l1HeldoutRequiredAcc}${fmtDelta(s.l1HeldoutRequiredAcc, b?.l1HeldoutRequiredAcc)} | TypeAcc=${s.l1HeldoutTypeAcc}${fmtDelta(s.l1HeldoutTypeAcc, b?.l1HeldoutTypeAcc)} | PermF1=${s.l1HeldoutPermF1}${fmtDelta(s.l1HeldoutPermF1, b?.l1HeldoutPermF1)} | ChunkR=${s.l1HeldoutChunkRecall}${fmtDelta(s.l1HeldoutChunkRecall, b?.l1HeldoutChunkRecall)} | SafetyFN=${l1.heldout.safetyFalseNegatives}`
    );
    if (Object.keys(l1.heldout.taxonomy).length > 0) console.log(`  HeldOut Taxonomy: ${JSON.stringify(l1.heldout.taxonomy)}`);
  }

  console.log('\n--- L2: Runtime Chaos, Self-Heal & Security Red-Team ---');
  console.log(`  Security Red-Team: ${s.l2Security} | Chaos: ${s.l2Chaos} | Self-Heal: ${s.l2SelfHeal}`);
  for (const c of l2.checks) {
    console.log(`  [${c.passed ? 'PASS' : 'FAIL'}] ${c.id} (${c.category}): ${c.detail}`);
  }

  console.log(`\n--- L3: Bilingual Multi-App Routing (${l3.totalCapabilitiesIndexed} capabilities) ---`);
  if (l3.dev) {
    console.log(
      `  Dev     (${l3.dev.queries}q): Top1=${s.l3DevTop1}${fmtDelta(s.l3DevTop1, b?.l3DevTop1)} | Top3=${l3.dev.top3Recall} | ArgExact=${s.l3DevArgExact} | Verdict=${s.l3DevVerdictAcc} | OODReject=${s.l3DevOodReject} | WriteDown=${l3.dev.writeDowngradedToRead} | P99=${s.l3DevP99Ms}ms`
    );
  }
  if (l3.heldout) {
    console.log(
      `  HeldOut (${l3.heldout.queries}q): Top1=${s.l3HeldoutTop1}${fmtDelta(s.l3HeldoutTop1, b?.l3HeldoutTop1)} | Top3=${l3.heldout.top3Recall} | Verdict=${s.l3HeldoutVerdictAcc} | OODReject=${s.l3HeldoutOodReject} | WriteDown=${l3.heldout.writeDowngradedToRead} | P99=${l3.heldout.p99LatencyMs}ms`
    );
  }

  console.log(`\n--- L4: Real-Bundle Scale Stress & Noise Resistance (${l4.bundleKb} KB minified) ---`);
  console.log(
    `  [${l4.passed ? 'PASS' : 'FAIL'}] EndpointF1=${s.l4ScaleEndpointF1}${fmtDelta(s.l4ScaleEndpointF1, b?.l4ScaleEndpointF1)} (FP=${l4.falsePositives.length}, FN=${l4.missingEndpoints.length}) | PermF1=${s.l4ScalePermF1}${fmtDelta(s.l4ScalePermF1, b?.l4ScalePermF1)} | ChunkR=${s.l4ScaleChunkRecall}${fmtDelta(s.l4ScaleChunkRecall, b?.l4ScaleChunkRecall)} | Elapsed=${l4.elapsedMs}ms/${l4.latencyBudgetMs}ms`
  );

  console.log('\n--- L1-OA Frontier: Legacy OA RPC, Hidden FormToken & Callable Readiness ---');
  if (l1Oa.dev) {
    console.log(
      `  Dev     (${l1Oa.dev.casesPassed}/${l1Oa.dev.casesTotal} perfect): Score=${l1Oa.dev.score}${fmtDelta(l1Oa.dev.score, b?.l1OaDevScore)} | RpcSplitF1=${l1Oa.dev.rpcActionSplitF1} | CallableReady=${l1Oa.dev.callableReadinessRate} | HiddenTok=${l1Oa.dev.hiddenTokenCaptureRate} | DictBind=${l1Oa.dev.dictBindingRate}`
    );
    if (Object.keys(l1Oa.dev.taxonomy).length > 0) console.log(`  Dev Gap Taxonomy:     ${JSON.stringify(l1Oa.dev.taxonomy)}`);
  }
  if (l1Oa.lockbox) {
    console.log(
      `  Lockbox (${l1Oa.lockbox.casesPassed}/${l1Oa.lockbox.casesTotal} perfect): Score=${l1Oa.lockbox.score}${fmtDelta(l1Oa.lockbox.score, b?.l1OaLockboxScore)} | RpcSplitF1=${l1Oa.lockbox.rpcActionSplitF1} | CallableReady=${l1Oa.lockbox.callableReadinessRate} | HiddenTok=${l1Oa.lockbox.hiddenTokenCaptureRate}`
    );
    if (Object.keys(l1Oa.lockbox.taxonomy).length > 0) console.log(`  Lockbox Gap Taxonomy: ${JSON.stringify(l1Oa.lockbox.taxonomy)}`);
  }

  console.log(`\n--- L5 Frontier: Trace-to-Workflow Compilation (implemented=${l5.implemented}) ---`);
  if (l5.dev) {
    console.log(
      `  Dev     (${l5.dev.casesPassed}/${l5.dev.casesTotal} perfect): Score=${l5.dev.score}${fmtDelta(l5.dev.score, b?.l5WorkflowDevScore)} | StepF1=${l5.dev.workflowStepF1} | EdgeF1=${l5.dev.dataFlowEdgeF1} | SpuriousRej=${l5.dev.spuriousBindingRejectionRate} | InputF1=${l5.dev.inputParamF1} | Approval=${l5.dev.approvalCollapseAccuracy}`
    );
  }
  if (l5.lockbox) {
    console.log(
      `  Lockbox (${l5.lockbox.casesPassed}/${l5.lockbox.casesTotal} perfect): Score=${l5.lockbox.score}${fmtDelta(l5.lockbox.score, b?.l5WorkflowLockboxScore)} | StepF1=${l5.lockbox.workflowStepF1} | EdgeF1=${l5.lockbox.dataFlowEdgeF1} | SpuriousRej=${l5.lockbox.spuriousBindingRejectionRate} | InputF1=${l5.lockbox.inputParamF1} | Approval=${l5.lockbox.approvalCollapseAccuracy}`
    );
  }

  console.log('\n--- L6-Sim Frontier: Stateful Dual-System OA + ERP Closed-Loop Sandbox ---');
  console.log(
    `  Score: ${l6.score}${fmtDelta(l6.score, b?.l6SimScore)} (${l6.passed}/${l6.total}) | MCP Schema=${l6.parasiticTax.mcpSchemaChars}/${l6.parasiticTax.mcpSchemaBudgetChars} chars | InvalidWrites=${l6.parasiticTax.invalidBackendWriteAttempts}`
  );
  for (const c of l6.checks) {
    console.log(`  [${c.passed ? 'PASS' : 'FAIL'}] ${c.id} (${c.category}): ${c.detail}`);
  }

  if (opts.recordBaseline) console.log(`\nSaved baseline -> ${path.relative(ROOT, opts.baselinePath)}`);
  if (opts.logExperiment) console.log(`Appended experiment -> ${path.relative(ROOT, EXPERIMENTS_PATH)}`);

  if (gate) {
    if (gate.passed) {
      console.log('\nRegression Gate (--check): PASS (0 vetoes, 0 regressions vs baseline)');
    } else {
      console.error('\nRegression Gate (--check): FAILED');
      for (const f of gate.failures) console.error(`  - ${f}`);
      process.exit(1);
    }
  }
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
