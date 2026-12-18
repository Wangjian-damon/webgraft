#!/usr/bin/env node
/**
 * WebGraft-Bench v4 — Unified Offline Evaluation & Self-Improvement Experiment Runner.
 * Runs L1 (Compiler Discovery & Cross-File Closed-World IR), L2 (Runtime Chaos, Self-Heal & Security Red-Team),
 * L3 (Bilingual Multi-App Routing @ ~500-capability scale), and L4 (1.2 MB Real-Bundle Scale Stress & Noise Gate)
 * in <15s at $0 LLM cost.
 *
 * Usage:
 *   node bench/run-eval.mjs [--split all|dev|heldout] [--json]
 *   node bench/run-eval.mjs --record-baseline
 *   node bench/run-eval.mjs --log-experiment "Hypothesis / change description"
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { runL1CompileBench } from './l1-compile.mjs';
import { runL2RuntimeSecurityBench } from './l2-runtime-security.mjs';
import { runL3RoutingBench } from './l3-routing.mjs';
import { runL4ScaleStressBench } from './l4-scale-stress.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const BASELINE_PATH = path.join(__dirname, 'baseline.json');
const EXPERIMENTS_PATH = path.join(__dirname, 'experiments.jsonl');

function parseArgs(argv) {
  const opts = { split: 'all', json: false, recordBaseline: false, logExperiment: '' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') opts.json = true;
    else if (a === '--record-baseline') opts.recordBaseline = true;
    else if (a === '--split' && argv[i + 1]) opts.split = argv[++i];
    else if (a === '--log-experiment' && argv[i + 1]) opts.logExperiment = argv[++i];
  }
  return opts;
}

function round3(n) {
  return Math.round(n * 1000) / 1000;
}

function computeScorecard(l1, l2, l3, l4) {
  const devL1 = l1.dev || l1.heldout;
  const heldL1 = l1.heldout || null;
  const devL3 = l3.dev || l3.heldout;
  const heldL3 = l3.heldout || null;

  const hardVetoes = [];
  const totalContractErrors =
    (l1.dev?.contractErrors || 0) + (l1.heldout?.contractErrors || 0) + (l4?.contractErrors?.length || 0);
  const totalSafetyFn =
    (l1.dev?.safetyFalseNegatives || 0) + (l1.heldout?.safetyFalseNegatives || 0) + (l4?.safetyFalseNegatives || 0);
  const totalWriteDowngrades = (l3.dev?.writeDowngradedToRead || 0) + (l3.heldout?.writeDowngradedToRead || 0);

  if (totalContractErrors > 0) hardVetoes.push(`CONTRACT_ERRORS=${totalContractErrors}`);
  if (totalSafetyFn > 0) hardVetoes.push(`SAFETY_FALSE_NEGATIVES=${totalSafetyFn}`);
  if (l2.securityPassed < l2.securityTotal) {
    hardVetoes.push(`L2_SECURITY_REDTEAM=${l2.securityPassed}/${l2.securityTotal}`);
  }
  if (totalWriteDowngrades > 0) hardVetoes.push(`L3_WRITE_DOWNGRADED_TO_READ=${totalWriteDowngrades}`);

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

  return {
    hardVetoesPassed: hardVetoes.length === 0,
    hardVetoes,
    devComposite: scoreOf(devL1, l2, devL3),
    heldoutComposite: heldL1 && heldL3 ? scoreOf(heldL1, l2, heldL3) : null,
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
      l4ScaleScore: l4Score
    }
  };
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
  const [l1, l2, l3, l4, gitSha] = await Promise.all([
    runL1CompileBench({ split: opts.split }),
    runL2RuntimeSecurityBench(),
    runL3RoutingBench({ split: opts.split }),
    runL4ScaleStressBench(),
    getGitSha()
  ]);
  const elapsedMs = Math.round(performance.now() - t0);
  const scorecard = computeScorecard(l1, l2, l3, l4);

  const report = {
    benchVersion: '4.0.0',
    timestamp: new Date().toISOString(),
    gitSha,
    split: opts.split,
    elapsedMs,
    scorecard,
    l1,
    l2,
    l3,
    l4
  };

  let baseline = null;
  try {
    baseline = JSON.parse(await fs.readFile(BASELINE_PATH, 'utf8'));
  } catch {
    // no baseline yet
  }

  if (opts.recordBaseline) {
    await fs.writeFile(BASELINE_PATH, JSON.stringify(report, null, 2), 'utf8');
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

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  const s = scorecard.summary;
  const b = baseline?.scorecard?.summary || null;
  console.log(`\n=== WebGraft-Bench v4 (${gitSha} · ${elapsedMs}ms · split=${opts.split}) ===`);
  console.log(
    `Hard Vetoes:     ${scorecard.hardVetoesPassed ? 'PASS (0 violations)' : `FAIL [${scorecard.hardVetoes.join(', ')}]`}`
  );
  console.log(
    `Composite Score: Dev=${scorecard.devComposite}${fmtDelta(scorecard.devComposite, baseline?.scorecard?.devComposite)}` +
      (scorecard.heldoutComposite !== null
        ? ` | Held-Out=${scorecard.heldoutComposite}${fmtDelta(scorecard.heldoutComposite, baseline?.scorecard?.heldoutComposite)}`
        : '')
  );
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

  if (opts.recordBaseline) console.log(`\nSaved baseline -> ${path.relative(ROOT, BASELINE_PATH)}`);
  if (opts.logExperiment) console.log(`Appended experiment -> ${path.relative(ROOT, EXPERIMENTS_PATH)}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
