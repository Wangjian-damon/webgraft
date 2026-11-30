import { analyzeLiveUrl } from '../src/extract/bundle-loader.mjs';
import { mergeCapabilities } from '../src/ir/schema.mjs';

const TARGETS = process.argv.slice(2).length
  ? process.argv.slice(2)
  : [
      'https://preview.pro.ant.design/',
      'https://panjiachen.github.io/vue-element-admin/',
      'https://www.vben.pro/'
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
      bundleHash: res.bundleHash,
      chunkCount: res.chunkCount
    });
    const elapsed = Math.round(performance.now() - t0);
    console.log(`Status:   OK (${elapsed} ms)`);
    console.log(`Chunks:   ${res.chunkCount} analyzed, ${res.skippedVendor} vendor skipped`);
    console.log(`Routes:   ${res.routes.length} discovered`);
    console.log(`BaseURLs: ${JSON.stringify(res.baseUrls)}`);
    console.log(`Stats:    ${JSON.stringify(ir.stats)}`);
    console.log(`Sample capabilities (up to 25):`);
    for (const c of ir.capabilities.slice(0, 25)) {
      const qKeys = Object.keys(c.queryParams || {});
      const bKeys = Object.keys(c.bodyParams || {});
      const paramsSummary = [...qKeys.map((k) => `?${k}`), ...bKeys.map((k) => `body.${k}`)].slice(0, 5).join(', ');
      console.log(
        `  [${c.safety.padEnd(9)}] ${c.method.padEnd(6)} ${c.pathTemplate}${c.operationName ? ` #${c.operationName}` : ''}  (${c.id}${paramsSummary ? ` | ${paramsSummary}` : ''})`
      );
    }
  } catch (err) {
    console.log(`Status:   FAILED (${Math.round(performance.now() - t0)} ms): ${err.message}`);
  }
}
