import { startEnterpriseErpFixture } from '../fixtures/enterprise-erp/server.mjs';
import { analyzeLiveUrl } from '../src/extract/bundle-loader.mjs';
import { mergeCapabilities } from '../src/ir/schema.mjs';
import { captureSessionViaCdp, launchCdpBrowser } from '../src/cdp/browser.mjs';
import { executeCapability } from '../src/runtime/executor.mjs';

const STEP_SEQUENCE_EVAL = `(async () => {
  const waitOutput = async (pred) => {
    for (let i = 0; i < 80; i++) {
      const txt = document.getElementById('output')?.textContent || '';
      if (pred(txt)) return txt;
      await new Promise(r => setTimeout(r, 10));
    }
    throw new Error('Timed out waiting for UI update');
  };
  document.getElementById('output').textContent = '';
  document.getElementById('btn-load-orders').click();
  await waitOutput(t => t.includes('ORD-1001'));
  document.getElementById('output').textContent = '';
  document.getElementById('btn-search-orders').click();
  await waitOutput(t => t.includes('total'));
  document.getElementById('output').textContent = '';
  document.getElementById('btn-load-customers').click();
  await waitOutput(t => t.includes('Acme Corp'));
})()`;

async function runColdBrowserWorkflowOnce(baseUrl) {
  const t0 = performance.now();
  const browser = await launchCdpBrowser();
  try {
    await browser.navigate(baseUrl);
    await browser.evaluate(`(async () => {
      document.getElementById('username').value = 'admin';
      document.getElementById('btn-login').click();
      for (let i = 0; i < 80; i++) {
        if ((document.getElementById('output')?.textContent || '').includes('csrfToken')) break;
        await new Promise(r => setTimeout(r, 10));
      }
    })()`);
    await browser.evaluate(STEP_SEQUENCE_EVAL);
    return performance.now() - t0;
  } finally {
    await browser.close();
  }
}

async function runWarmBrowserSequential(baseUrl, runs = 5) {
  const browser = await launchCdpBrowser();
  try {
    await browser.navigate(baseUrl);
    await browser.evaluate(`(async () => {
      document.getElementById('username').value = 'admin';
      document.getElementById('btn-login').click();
      for (let i = 0; i < 80; i++) {
        if ((document.getElementById('output')?.textContent || '').includes('csrfToken')) break;
        await new Promise(r => setTimeout(r, 10));
      }
    })()`);
    // 1 warm-up pass before timing
    await browser.evaluate(STEP_SEQUENCE_EVAL);
    const samples = [];
    for (let i = 0; i < runs; i++) {
      const t0 = performance.now();
      await browser.evaluate(STEP_SEQUENCE_EVAL);
      samples.push(performance.now() - t0);
    }
    return samples;
  } finally {
    await browser.close();
  }
}

async function main() {
  const asJson = process.argv.includes('--json');
  const erp = await startEnterpriseErpFixture({ version: 'v1' });
  try {
    // Step 1: One-time compile + session capture
    const compileStart = performance.now();
    const bundleRes = await analyzeLiveUrl(erp.baseUrl);
    const captureRes = await captureSessionViaCdp(erp.baseUrl, {
      async interact(browser) {
        await browser.evaluate(`(async () => {
          document.getElementById('username').value = 'admin';
          document.getElementById('btn-login').click();
          await new Promise(r => setTimeout(r, 120));
        })()`);
      }
    });
    const ir = mergeCapabilities([...bundleRes.capabilities, ...captureRes.runtimeCandidates], {
      baseUrl: erp.baseUrl,
      bundleHash: bundleRes.bundleHash,
      chunkCount: bundleRes.chunkCount
    });
    const compileMs = Math.round(performance.now() - compileStart);

    // Step 2a: Fair steady-state baseline — Warm logged-in browser, 3 sequential DOM ops (avg of 5 runs)
    const warmBrowserRuns = await runWarmBrowserSequential(erp.baseUrl, 5);
    const warmBrowserAvgMs = warmBrowserRuns.reduce((a, b) => a + b, 0) / warmBrowserRuns.length;

    // Step 2b: Cold browser baseline — cold Chrome launch + login + 3 sequential DOM ops (avg of 3 runs)
    const coldBrowserRuns = [];
    for (let i = 0; i < 3; i++) {
      coldBrowserRuns.push(await runColdBrowserWorkflowOnce(erp.baseUrl));
    }
    const coldBrowserAvgMs = coldBrowserRuns.reduce((a, b) => a + b, 0) / coldBrowserRuns.length;

    // Step 3a: Fair apples-to-apples — Pure-HTTP MCP, same 3 ops SEQUENTIALLY (avg of 20 runs)
    const httpSeqRuns = [];
    for (let i = 0; i < 20; i++) {
      const t0 = performance.now();
      const r1 = await executeCapability({ ir, capabilityId: 'orders.listOrders', args: { keyword: 'Acme' }, session: captureRes.session });
      const r2 = await executeCapability({ ir, capabilityId: 'orders.searchOrders', args: { keyword: 'Acme', minAmount: 1000 }, session: captureRes.session });
      const r3 = await executeCapability({ ir, capabilityId: 'graphql.GetCustomerOverview', args: {}, session: captureRes.session });
      if (!r1.ok || !r2.ok || !r3.ok) throw new Error('Compiled HTTP sequential call failed during benchmark');
      httpSeqRuns.push(performance.now() - t0);
    }
    const httpSeqAvgMs = httpSeqRuns.reduce((a, b) => a + b, 0) / httpSeqRuns.length;

    // Step 3b: Pure-HTTP Parallel Batch — same 3 independent READ ops via Promise.all (avg of 20 runs)
    const httpParRuns = [];
    for (let i = 0; i < 20; i++) {
      const t0 = performance.now();
      const [r1, r2, r3] = await Promise.all([
        executeCapability({ ir, capabilityId: 'orders.listOrders', args: { keyword: 'Acme' }, session: captureRes.session }),
        executeCapability({ ir, capabilityId: 'orders.searchOrders', args: { keyword: 'Acme', minAmount: 1000 }, session: captureRes.session }),
        executeCapability({ ir, capabilityId: 'graphql.GetCustomerOverview', args: {}, session: captureRes.session })
      ]);
      if (!r1.ok || !r2.ok || !r3.ok) throw new Error('Compiled HTTP parallel call failed during benchmark');
      httpParRuns.push(performance.now() - t0);
    }
    const httpParAvgMs = httpParRuns.reduce((a, b) => a + b, 0) / httpParRuns.length;

    // Step 4: Trigger live portal v1 -> v2 breaking upgrade & measure Bundle-Diff Self-Heal
    erp.setVersion('v2');
    const healRes = await executeCapability({
      ir,
      capabilityId: 'orders.listOrders',
      args: { keyword: 'Initech' },
      session: captureRes.session,
      autoHeal: true
    });

    const postHealStart = performance.now();
    const postHealRes = await executeCapability({
      ir,
      capabilityId: 'orders.listOrders',
      args: { keyword: 'Initech' },
      session: captureRes.session
    });
    const postHealMs = performance.now() - postHealStart;

    const fairSeqSpeedup = Math.round((warmBrowserAvgMs / httpSeqAvgMs) * 10) / 10;
    const coldVsSeqSpeedup = Math.round((coldBrowserAvgMs / httpSeqAvgMs) * 10) / 10;
    const warmVsParSpeedup = Math.round((warmBrowserAvgMs / httpParAvgMs) * 10) / 10;

    const summary = {
      methodology: 'apples-to-apples steady-state sequential (warm browser vs warm pure-HTTP), plus cold browser & HTTP parallel batch reported separately',
      compileOnceMs: compileMs,
      capabilitiesDiscovered: ir.stats.total,
      chunksAnalyzed: bundleRes.chunkCount,
      warmBrowserSequentialAvgMs: Math.round(warmBrowserAvgMs * 100) / 100,
      coldBrowserSequentialAvgMs: Math.round(coldBrowserAvgMs * 100) / 100,
      pureHttpSequentialAvgMs: Math.round(httpSeqAvgMs * 100) / 100,
      pureHttpParallelAvgMs: Math.round(httpParAvgMs * 100) / 100,
      fairWarmSequentialSpeedupX: fairSeqSpeedup,
      coldVsHttpSequentialSpeedupX: coldVsSeqSpeedup,
      warmVsHttpParallelSpeedupX: warmVsParSpeedup,
      selfHeal: {
        ok: healRes.ok,
        type: healRes.healed?.type || null,
        oldPath: healRes.healed?.diff?.oldPath || null,
        newPath: healRes.healed?.diff?.newPath || null,
        paramRenames: healRes.healed?.diff?.paramRenames || null,
        healLatencyMs: healRes.latencyMs,
        postHealSteadyMs: Math.round(postHealMs * 100) / 100,
        itemsReturned: postHealRes.data?.items?.length ?? 0
      }
    };

    if (asJson) {
      console.log(JSON.stringify(summary, null, 2));
      return;
    }

    console.log('=== WebGraft Fair Benchmark: Compiled Pure-HTTP MCP vs Headless Browser ===\n');
    console.log(`One-time compile + session capture:      ${compileMs} ms (${ir.stats.total} capabilities across ${bundleRes.chunkCount} chunks)`);
    console.log(`Warm Browser (3 sequential DOM ops):     ${warmBrowserAvgMs.toFixed(1)} ms avg  (logged-in tab, 0 LLM wait)`);
    console.log(`Pure-HTTP MCP (3 sequential HTTP ops):   ${httpSeqAvgMs.toFixed(2)} ms avg  (fair apples-to-apples -> ${fairSeqSpeedup}x faster)`);
    console.log(`Pure-HTTP MCP (3 parallel Promise.all):  ${httpParAvgMs.toFixed(2)} ms avg  (batch speedup vs warm browser -> ${warmVsParSpeedup}x faster)`);
    console.log(`Cold Browser (launch + login + 3 ops):   ${coldBrowserAvgMs.toFixed(1)} ms avg  (vs sequential HTTP -> ${coldVsSeqSpeedup}x faster)`);
    console.log(`\nLive Portal v1 -> v2 Breaking Upgrade (endpoint moved + param renamed):`);
    console.log(`  Self-heal success: ${healRes.ok} (${healRes.healed?.type})`);
    console.log(`  Patched:           ${healRes.healed?.diff.oldPath} -> ${healRes.healed?.diff.newPath}`);
    console.log(`  Param remapped:    ${JSON.stringify(healRes.healed?.diff.paramRenames)}`);
    console.log(`  Self-heal time:    ${healRes.latencyMs} ms (incl. re-fetch + oxc-parser AST diff + retry)`);
    console.log(`  Post-heal steady:  ${postHealMs.toFixed(2)} ms (${postHealRes.data.items.length} item returned)`);
  } finally {
    await erp.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
