import { analyzeLiveUrl } from '../src/extract/bundle-loader.mjs';
import { mergeCapabilities } from '../src/ir/schema.mjs';

const TARGETS = process.argv.slice(2).length
  ? process.argv.slice(2)
  : [
      'https://preview.pro.ant.design/',
      'https://panjiachen.github.io/vue-element-admin/',
      'https://www.vben.pro/',
      'https://vue.ruoyi.vip/',
      'https://demo.gin-vue-admin.com/'
    ];

for (const url of TARGETS) {
  console.log(`\n============================================================`);
  console.log(`BLIND TEST TARGET: ${url}`);
  const t0 = performance.now();
  try {
    const res = await analyzeLiveUrl(url, {
      maxChunks: 100,
      concurrency: 12,
      allowCrossOrigin: true
    });
    const ir = mergeCapabilities(res.capabilities, {
      baseUrl: res.baseUrl,
      apiBaseUrls: res.baseUrls,
      unresolved: res.unresolved,
      prefixHints: res.prefixHints,
      staticAuthHints: res.staticAuthHints,
      bundleHash: res.bundleHash,
      chunkCount: res.chunkCount
    });
    const elapsed = Math.round(performance.now() - t0);
    console.log(`Status:   OK (${elapsed} ms)`);
    console.log(`Chunks:   ${res.chunkCount} analyzed, ${res.skippedVendor} vendor skipped`);
    console.log(`Routes:   ${res.routes.length} discovered`);
    console.log(`BaseURLs: ${JSON.stringify(ir.target.apiBaseUrls)}`);
    console.log(`AuthHint: authCaptured=${ir.target.authHints.authCaptured} staticSchemes=${JSON.stringify(ir.target.authHints.detectedStaticSchemes)}`);
    console.log(`Stats:    ${JSON.stringify(ir.stats)}`);
    console.log(`Sample capabilities (up to 25):`);
    for (const c of ir.capabilities.slice(0, 25)) {
      const qKeys = Object.keys(c.queryParams || {});
      const bKeys = Object.keys(c.bodyParams || {});
      const paramsSummary = [...qKeys.map((k) => `?${k}`), ...bKeys.map((k) => `body.${k}`)].slice(0, 5).join(', ');
      const conflictFlag = c.safetyConflict ? ' !CONFLICT' : '';
      console.log(
        `  [${(c.safety + conflictFlag).padEnd(16)}] conf=${c.confidence.toFixed(2)} schema=${c.schemaCompleteness.padEnd(7)} ${c.method.padEnd(6)} ${c.pathTemplate}${c.operationName ? ` #${c.operationName}` : ''}  (${c.id}${paramsSummary ? ` | ${paramsSummary}` : ''})`
      );
    }
    if (ir.unresolved.length > 0) {
      console.log(`Unresolved (${ir.unresolved.length}):`);
      for (const u of ir.unresolved.slice(0, 10)) {
        console.log(`  [UNRESOLVED] ${u.method.padEnd(6)} ${u.rawPath} -> ${u.pathTemplate} (${u.reason})`);
      }
    }
  } catch (err) {
    console.log(`Status:   FAILED (${Math.round(performance.now() - t0)} ms): ${err.message}`);
  }
}
