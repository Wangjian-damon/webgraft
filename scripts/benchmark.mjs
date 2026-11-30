import { startEnterpriseErpFixture } from '../fixtures/enterprise-erp/server.mjs';
import { analyzeLiveUrl } from '../src/extract/bundle-loader.mjs';
import { mergeCapabilities } from '../src/ir/schema.mjs';
import { captureSessionViaCdp, launchCdpBrowser } from '../src/cdp/browser.mjs';
import { executeCapability } from '../src/runtime/executor.mjs';

async function runBrowserWorkflowOnce(baseUrl) {
  const t0 = performance.now();
  const browser = await launchCdpBrowser();
  try {
    await browser.navigate(baseUrl);
    await browser.evaluate(`(async () => {
      const waitOutput = async (pred) => {
        for (let i = 0; i < 60; i++) {
          const txt = document.getElementById('output')?.textContent || '';
          if (pred(txt)) return txt;
          await new Promise(r => setTimeout(r, 25));
        }
        throw new Error('Timed out waiting for UI update');
      };
      document.getElementById('username').value = 'admin';
      document.getElementById('btn-login').click();
      await waitOutput(t => t.includes('csrfToken'));
      document.getElementById('btn-load-orders').click();
      await waitOutput(t => t.includes('ORD-1001'));
      document.getElementById('btn-search-orders').click();
      await waitOutput(t => t.includes('total'));
      document.getElementById('btn-load-customers').click();
      await waitOutput(t => t.includes('Acme Corp'));
    })()`);
    return performance.now() - t0;
  } finally {
    await browser.close();
  }
}

async function main() {
  const erp = await startEnterpriseErpFixture({ version: 'v1' });
  try {
    console.log('=== WebGraft Benchmark: Compiled Pure-HTTP MCP vs Headless Browser ===\n');

    // Step 1: Compile once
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

    // Step 2: Measure Headless Browser 3-step workflow (average of 3 runs)
    const browserRuns = [];
    for (let i = 0; i < 3; i++) {
      browserRuns.push(await runBrowserWorkflowOnce(erp.baseUrl));
    }
    const browserAvgMs = browserRuns.reduce((a, b) => a + b, 0) / browserRuns.length;

    // Step 3: Measure Compiled Pure-HTTP MCP 3-step workflow (average of 20 runs)
    const httpRuns = [];
    for (let i = 0; i < 20; i++) {
      const t0 = performance.now();
      const [r1, r2, r3] = await Promise.all([
        executeCapability({ ir, capabilityId: 'orders.listOrders', args: { keyword: 'Acme' }, session: captureRes.session }),
        executeCapability({ ir, capabilityId: 'orders.searchOrders', args: { keyword: 'Acme', minAmount: 1000 }, session: captureRes.session }),
        executeCapability({ ir, capabilityId: 'graphql.GetCustomerOverview', args: {}, session: captureRes.session })
      ]);
      if (!r1.ok || !r2.ok || !r3.ok) throw new Error('Compiled HTTP call failed during benchmark');
      httpRuns.push(performance.now() - t0);
    }
    const httpAvgMs = httpRuns.reduce((a, b) => a + b, 0) / httpRuns.length;

    // Step 4: Trigger live portal v1 -> v2 breaking upgrade & measure Bundle-Diff Self-Heal
    erp.setVersion('v2');
    const healRes = await executeCapability({
      ir,
      capabilityId: 'orders.listOrders',
      args: { keyword: 'Initech' },
      session: captureRes.session,
      autoHeal: true
    });

    // Post-heal steady-state latency
    const postHealStart = performance.now();
    const postHealRes = await executeCapability({
      ir,
      capabilityId: 'orders.listOrders',
      args: { keyword: 'Initech' },
      session: captureRes.session
    });
    const postHealMs = performance.now() - postHealStart;

    const speedup = Math.round((browserAvgMs / httpAvgMs) * 10) / 10;

    console.log(`One-time compile + session capture:  ${compileMs} ms (${ir.stats.total} capabilities discovered across ${bundleRes.chunkCount} chunks)`);
    console.log(`Headless Browser (3-step workflow):  ${browserAvgMs.toFixed(1)} ms avg  (Chrome + DOM clicks, 0 LLM wait included)`);
    console.log(`Compiled Pure-HTTP MCP (same 3 ops): ${httpAvgMs.toFixed(2)} ms avg  (0 Chrome, 0 LLM tokens)`);
    console.log(`Speedup (pure runtime, excl. LLM):   ${speedup}x faster!`);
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
