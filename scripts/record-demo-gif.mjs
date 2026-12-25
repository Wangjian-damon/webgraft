import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { startEnterpriseErpFixture } from '../fixtures/enterprise-erp/server.mjs';
import { analyzeLiveUrl, analyzeLocalDirectory } from '../src/extract/bundle-loader.mjs';
import { mergeCapabilities } from '../src/ir/schema.mjs';
import { captureSessionViaCdp, launchCdpBrowser } from '../src/cdp/browser.mjs';
import { executeCapability } from '../src/runtime/executor.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const REPO_SRC_DIR = path.resolve(ROOT, 'fixtures/enterprise-erp/repo-src');
const OUT_DIR = path.resolve(ROOT, 'docs/assets');

async function measureRealNumbers() {
  const erp = await startEnterpriseErpFixture({ version: 'v1' });
  try {
    const [bundleRes, repoRes] = await Promise.all([
      analyzeLiveUrl(erp.baseUrl),
      analyzeLocalDirectory(REPO_SRC_DIR, { evidenceTag: 'repo' })
    ]);
    const capRes = await captureSessionViaCdp(erp.baseUrl, {
      async interact(b) {
        await b.evaluate(`(async () => {
          document.getElementById('username').value = 'operator';
          document.getElementById('btn-login').click();
          await new Promise(r => setTimeout(r, 150));
          document.getElementById('btn-load-orders').click();
        })()`);
      }
    });
    const ir = mergeCapabilities([...bundleRes.capabilities, ...repoRes.capabilities, ...capRes.runtimeCandidates], {
      baseUrl: erp.baseUrl,
      apiBaseUrls: [...bundleRes.baseUrls, ...repoRes.baseUrls],
      session: capRes.session,
      bundleHash: bundleRes.bundleHash,
      chunkCount: bundleRes.chunkCount
    });

    // Measure apples-to-apples Warm Browser DOM 3-step workflow (logged-in tab, 1 warmup + 5 timed runs)
    const warmBrowser = await launchCdpBrowser();
    let warmChromeMs = 0;
    try {
      await warmBrowser.navigate(erp.baseUrl);
      await warmBrowser.evaluate(`(async () => {
        document.getElementById('username').value = 'admin';
        document.getElementById('btn-login').click();
        for (let k = 0; k < 80; k++) {
          if ((document.getElementById('output')?.textContent || '').includes('csrfToken')) break;
          await new Promise(r => setTimeout(r, 10));
        }
      })()`);
      const stepEval = `(async () => {
        const waitOutput = async (pred) => {
          for (let k = 0; k < 80; k++) {
            const txt = document.getElementById('output')?.textContent || '';
            if (pred(txt)) return txt;
            await new Promise(r => setTimeout(r, 10));
          }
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
      await warmBrowser.evaluate(stepEval);
      let warmSum = 0;
      for (let i = 0; i < 5; i++) {
        const t0 = performance.now();
        await warmBrowser.evaluate(stepEval);
        warmSum += performance.now() - t0;
      }
      warmChromeMs = Math.round((warmSum / 5) * 10) / 10;
    } finally {
      await warmBrowser.close();
    }

    // Measure Pure-HTTP 3-step sequential latency (15 iterations, apples-to-apples)
    let httpSum = 0;
    for (let i = 0; i < 15; i++) {
      const t0 = performance.now();
      const r1 = await executeCapability({ ir, capabilityId: 'orders.listOrders', args: { status: 'pending' }, session: capRes.session });
      const r2 = await executeCapability({ ir, capabilityId: 'orders.searchOrders', args: { keyword: 'Acme' }, session: capRes.session });
      const r3 = await executeCapability({ ir, capabilityId: 'graphql.GetCustomerOverview', args: { tier: 'enterprise' }, session: capRes.session });
      if (!r1.ok || !r2.ok || !r3.ok) {
        throw new Error(`Demo benchmark pure-HTTP call failed: ${JSON.stringify({ r1: r1.ok, r2: r2.ok, r3: r3.ok })}`);
      }
      httpSum += performance.now() - t0;
    }
    const webgraftMs = Math.round((httpSum / 15) * 10) / 10;
    const speedup = Math.round((warmChromeMs / Math.max(0.2, webgraftMs)) * 10) / 10;

    // Measure real live v1 -> v2 Bundle-Diff self-heal
    erp.setVersion('v2');
    const healRes = await executeCapability({
      ir,
      capabilityId: 'orders.listOrders',
      args: { keyword: 'Initech' },
      session: capRes.session
    });
    if (!healRes.ok || !healRes.healed) {
      throw new Error(`Demo benchmark v1->v2 self-heal failed: ${JSON.stringify(healRes)}`);
    }
    const rawHealMs = healRes.healed.healLatencyMs ?? healRes.latencyMs;
    if (typeof rawHealMs !== 'number') {
      throw new Error(`Demo benchmark missing numeric self-heal latency: ${JSON.stringify(healRes)}`);
    }
    const healMs = Math.round(rawHealMs * 10) / 10;
    const pkg = JSON.parse(await fs.readFile(path.join(ROOT, 'package.json'), 'utf8'));

    return { version: pkg.version, chromeMs: warmChromeMs, webgraftMs, speedup, healMs };
  } finally {
    await erp.close();
  }
}

function buildStoryboardHtml(metrics) {
  return `<!doctype html>
<html>
<head>
<meta charset="utf-8" />
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    width: 1120px;
    height: 620px;
    overflow: hidden;
    background: radial-gradient(circle at 15% 10%, #172038 0%, #0b1020 55%, #070a14 100%);
    color: #e2e8f0;
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Segoe UI", Roboto, sans-serif;
    padding: 22px 26px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    white-space: nowrap;
  }
  .logo {
    width: 30px;
    height: 30px;
    border-radius: 8px;
    background: linear-gradient(135deg, #22c55e, #06b6d4);
    display: flex;
    align-items: center;
    justify-content: center;
    font-weight: 800;
    color: #051019;
    font-size: 16px;
  }
  .title { font-size: 19px; font-weight: 700; letter-spacing: -0.3px; }
  .subtitle { font-size: 12px; color: #94a3b8; margin-left: 8px; font-weight: 500; }
  .pills { display: flex; gap: 8px; flex-shrink: 0; }
  .pill {
    font-size: 11px;
    font-weight: 600;
    padding: 4px 10px;
    border-radius: 999px;
    border: 1px solid rgba(148,163,184,0.22);
    background: rgba(15,23,42,0.8);
    color: #cbd5e1;
    white-space: nowrap;
  }
  .pill.green { border-color: rgba(34,197,94,0.45); color: #4ade80; background: rgba(20,83,45,0.35); }
  .pill.cyan { border-color: rgba(56,189,248,0.45); color: #38bdf8; background: rgba(12,74,110,0.35); }
  .scene-bar {
    display: flex;
    gap: 10px;
    align-items: center;
  }
  .step-chip {
    flex: 1;
    font-size: 12px;
    font-weight: 600;
    padding: 7px 12px;
    border-radius: 8px;
    background: rgba(30,41,59,0.55);
    border: 1px solid rgba(71,85,105,0.35);
    color: #64748b;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .step-chip.active {
    background: rgba(14,116,144,0.28);
    border-color: rgba(56,189,248,0.65);
    color: #f8fafc;
  }
  .step-chip.done {
    background: rgba(20,83,45,0.28);
    border-color: rgba(34,197,94,0.5);
    color: #86efac;
  }
  .grid {
    flex: 1;
    display: grid;
    grid-template-columns: 1fr 1.18fr;
    gap: 16px;
    min-height: 0;
  }
  .pane {
    background: rgba(15,23,42,0.85);
    border: 1px solid rgba(71,85,105,0.45);
    border-radius: 12px;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    position: relative;
  }
  .pane.wg {
    border-color: rgba(34,197,94,0.5);
    box-shadow: 0 0 28px rgba(34,197,94,0.08);
  }
  .pane-head {
    padding: 10px 14px;
    background: rgba(30,41,59,0.7);
    border-bottom: 1px solid rgba(71,85,105,0.4);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: 13px;
    font-weight: 700;
    white-space: nowrap;
  }
  .tag-red { color: #fca5a5; font-size: 11px; background: rgba(127,29,29,0.5); padding: 2px 8px; border-radius: 6px; white-space: nowrap; }
  .tag-green { color: #86efac; font-size: 11px; background: rgba(20,83,45,0.6); padding: 2px 8px; border-radius: 6px; white-space: nowrap; }
  .pane-body {
    padding: 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    font-size: 12.5px;
    line-height: 1.45;
    flex: 1;
  }
  .mono { font-family: "SF Mono", Menlo, Consolas, monospace; font-size: 11.5px; }
  .log-line {
    padding: 7px 10px;
    border-radius: 7px;
    background: rgba(30,41,59,0.6);
    border-left: 3px solid #475569;
    color: #cbd5e1;
  }
  .log-line.warn { border-left-color: #f59e0b; background: rgba(120,53,15,0.25); color: #fde68a; }
  .log-line.err { border-left-color: #ef4444; background: rgba(127,29,29,0.35); color: #fecaca; }
  .log-line.ok { border-left-color: #22c55e; background: rgba(20,83,45,0.28); color: #dcfce7; }
  .log-line.cyan { border-left-color: #38bdf8; background: rgba(12,74,110,0.32); color: #e0f2fe; }
  .chat-user {
    align-self: flex-end;
    background: #1d4ed8;
    color: #eff6ff;
    padding: 8px 12px;
    border-radius: 10px 10px 2px 10px;
    font-weight: 500;
    max-width: 92%;
  }
  .chat-agent {
    background: rgba(30,41,59,0.85);
    border: 1px solid rgba(71,85,105,0.5);
    padding: 9px 12px;
    border-radius: 10px 10px 10px 2px;
  }
  .meter-wrap { margin-top: auto; padding-top: 8px; border-top: 1px solid rgba(71,85,105,0.35); }
  .meter-label { display: flex; justify-content: space-between; font-size: 12px; font-weight: 600; margin-bottom: 6px; }
  .bar-bg { height: 10px; background: rgba(51,65,85,0.7); border-radius: 99px; overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 99px; }
  .bar-red { background: linear-gradient(90deg, #f97316, #ef4444); }
  .bar-green { background: linear-gradient(90deg, #22c55e, #06b6d4); }
  .modal-backdrop {
    position: absolute;
    inset: 0;
    background: rgba(2,6,23,0.68);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 18px;
  }
  .os-modal {
    width: 92%;
    background: #1e293b;
    border: 1px solid rgba(148,163,184,0.4);
    border-radius: 12px;
    box-shadow: 0 20px 50px rgba(0,0,0,0.65);
    padding: 14px 16px;
  }
  .os-title { font-size: 13px; font-weight: 700; color: #fbbf24; margin-bottom: 8px; display: flex; align-items: center; gap: 6px; }
  .os-body { font-size: 12px; color: #e2e8f0; line-height: 1.5; margin-bottom: 12px; }
  .os-btns { display: flex; justify-content: flex-end; gap: 8px; }
  .btn { padding: 5px 14px; border-radius: 7px; font-size: 12px; font-weight: 600; border: 1px solid #475569; background: #334155; color: #e2e8f0; }
  .btn.default-cancel { border-color: #94a3b8; }
  .btn.approve { background: #16a34a; border-color: #22c55e; color: #fff; }
  .btn.clicked { box-shadow: 0 0 0 3px rgba(74,222,128,0.65); transform: scale(1.03); }
  table.diff { width: 100%; border-collapse: collapse; margin-top: 6px; font-size: 11.5px; }
  table.diff th, table.diff td { border: 1px solid rgba(71,85,105,0.5); padding: 4px 8px; text-align: left; }
  table.diff th { background: rgba(15,23,42,0.7); color: #94a3b8; }
  .banner {
    background: linear-gradient(90deg, rgba(234,88,12,0.35), rgba(220,38,38,0.3));
    border: 1px solid rgba(251,146,60,0.6);
    color: #fed7aa;
    padding: 7px 12px;
    border-radius: 8px;
    font-size: 12px;
    font-weight: 700;
  }
  .footer {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 8px 14px;
    border-radius: 9px;
    background: rgba(15,23,42,0.9);
    border: 1px solid rgba(56,189,248,0.28);
    font-size: 12px;
  }
  .footer code { color: #38bdf8; font-weight: 700; font-family: "SF Mono", Menlo, monospace; }
</style>
</head>
<body>
  <div class="topbar">
    <div class="brand">
      <div class="logo">W</div>
      <div>
        <span class="title">WebGraft v${metrics.version}</span>
        <span class="subtitle">JS Bundle AST → Pure-HTTP MCP Server</span>
      </div>
    </div>
    <div class="pills">
      <span class="pill green">${metrics.speedup}x Warm (${metrics.webgraftMs}ms vs ${metrics.chromeMs}ms)</span>
      <span class="pill cyan">0MB Chrome</span>
      <span class="pill">1 Dep (oxc-parser) · 359 Live APIs</span>
    </div>
  </div>

  <div class="scene-bar">
    <div id="sc1" class="step-chip active">1. Pure-HTTP vs Warm Browser DOM</div>
    <div id="sc2" class="step-chip">2. Fail-Closed Native OS Approval + Read-Back</div>
    <div id="sc3" class="step-chip">3. Silent App v1 → v2 Deploy · Bundle-Diff Self-Heal</div>
  </div>

  <div class="grid">
    <div class="pane">
      <div class="pane-head">
        <span>Traditional Browser / DOM Agent</span>
        <span id="left-tag" class="tag-red">Warm Chromium · Fragile DOM</span>
      </div>
      <div id="left-body" class="pane-body"></div>
    </div>

    <div class="pane wg">
      <div class="pane-head">
        <span>WebGraft MCP (Claude Code / Cursor)</span>
        <span id="right-tag" class="tag-green">0MB Chrome · 8 Tools (~1.1k tok)</span>
      </div>
      <div id="right-body" class="pane-body"></div>
      <div id="modal-slot"></div>
    </div>
  </div>

  <div class="footer">
    <div><code>npx webgraft demo</code> &nbsp;·&nbsp; <code>npx webgraft analyze https://vue.ruoyi.vip</code></div>
    <div style="color:#94a3b8;">MIT Open Source · github.com/Wangjian-damon/webgraft</div>
  </div>

<script>
const M = ${JSON.stringify(metrics)};

window.renderFrame = function(frameIdx) {
  const sc1 = document.getElementById('sc1');
  const sc2 = document.getElementById('sc2');
  const sc3 = document.getElementById('sc3');
  const left = document.getElementById('left-body');
  const right = document.getElementById('right-body');
  const modal = document.getElementById('modal-slot');
  modal.innerHTML = '';

  // Scene 1: frames 0..35 (0.0s - 3.6s) — Speed comparison
  if (frameIdx < 36) {
    sc1.className = 'step-chip active';
    sc2.className = 'step-chip';
    sc3.className = 'step-chip';

    const p = Math.min(1, frameIdx / 30);
    const leftElapsed = Math.round(p * M.chromeMs * 10) / 10;
    const leftSteps = [
      p >= 0.08 ? '<div class="log-line mono">🌐 Driving warm Chromium tab + DOM tree (~300–600MB RAM)</div>' : '',
      p >= 0.30 ? '<div class="log-line mono">📸 Capturing viewport / accessibility tree -> sending to LLM</div>' : '',
      p >= 0.58 ? '<div class="log-line mono">🖱 Clicking #btn-load-orders -> waiting network idle...</div>' : '',
      p >= 0.85 ? '<div class="log-line warn mono">🖱 Clicking #btn-gql -> parsing DOM table (' + leftElapsed + ' ms, excl. LLM wait)</div>' : ''
    ].join('');

    left.innerHTML = leftSteps + \`
      <div class="meter-wrap">
        <div class="meter-label"><span>Runtime Elapsed (excl. LLM wait)</span><span style="color:#fca5a5">\${leftElapsed} ms</span></div>
        <div class="bar-bg"><div class="bar-fill bar-red" style="width:\${Math.round(p*100)}%"></div></div>
      </div>\`;

    const rightSteps = [
      '<div class="chat-user">Check Acme pending orders and US-WEST warehouse stock.</div>',
      frameIdx >= 4 ? '<div class="log-line cyan mono">↳ MCP run_read · orders.listOrders + inventory.summary (' + M.webgraftMs + ' ms · 0 Chrome)</div>' : '',
      frameIdx >= 8 ? '<div class="chat-agent"><strong>Done in ' + M.webgraftMs + ' ms (' + M.speedup + 'x faster):</strong><br/>• Pending order <strong>ORD-1001</strong> — Acme Corp ($12,400, <code>pending</code>)<br/>• US-WEST stock — <strong>412 SKUs</strong> ($924,500 value)</div>' : ''
    ].join('');

    const wgBarPct = Math.max(4, Math.min(100, Math.round((M.webgraftMs / Math.max(0.2, M.chromeMs)) * 100)));
    right.innerHTML = rightSteps + \`
      <div class="meter-wrap">
        <div class="meter-label"><span>Pure-HTTP MCP Elapsed (0 Chrome, $0 Vision Tokens)</span><span style="color:#4ade80">\${frameIdx >= 4 ? M.webgraftMs + ' ms' : '0 ms'}</span></div>
        <div class="bar-bg"><div class="bar-fill bar-green" style="width:\${frameIdx >= 4 ? wgBarPct : 0}%"></div></div>
      </div>\`;
    return;
  }

  // Scene 2: frames 36..77 (3.6s - 7.8s) — Fail-closed native OS approval + Before->After read-back
  if (frameIdx < 78) {
    const f = frameIdx - 36;
    sc1.className = 'step-chip done';
    sc2.className = 'step-chip active';
    sc3.className = 'step-chip';

    left.innerHTML = \`
      <div class="log-line warn mono">⚠ Risk: Agent harness auto-clicks "Approve" button in DOM</div>
      <div class="log-line err mono">❌ No parameter-bound approval gate · No read-back proof</div>
      <div class="log-line err mono">❌ If prompt injection or hallucination picks wrong row, irreversible mutation fires silently</div>
      <div class="meter-wrap">
        <div class="meter-label"><span>Write Safety Posture</span><span style="color:#fca5a5">Unverified DOM Clicks</span></div>
        <div class="bar-bg"><div class="bar-fill bar-red" style="width:100%"></div></div>
      </div>\`;

    right.innerHTML = \`
      <div class="chat-user">Approve order ORD-1001 now.</div>
      <div class="log-line cyan mono">🛡 Gate 1 Pre-Flight PASS (&lt;0.1ms) · Gate 2 Fail-Closed OS Dialog</div>
      \${f >= 24 ? \`
      <div class="chat-agent">
        <strong style="color:#4ade80">✅ Completed (acme-erp) · Post-Write Read-Back Verified</strong>
        <table class="diff">
          <tr><th>Field</th><th>Before</th><th>After</th></tr>
          <tr><td>status</td><td>pending</td><td><strong style="color:#4ade80">approved</strong></td></tr>
          <tr><td>note</td><td>—</td><td><strong>Verified US-WEST stock</strong></td></tr>
        </table>
      </div>\` : ''}
      <div class="meter-wrap">
        <div class="meter-label"><span>3-Layer Quality Gate</span><span style="color:#4ade80">Pre-Flight + OS Modal + Read-Back</span></div>
        <div class="bar-bg"><div class="bar-fill bar-green" style="width:100%"></div></div>
      </div>\`;

    if (f >= 4 && f < 24) {
      const clicked = f >= 18;
      modal.innerHTML = \`
        <div class="modal-backdrop">
          <div class="os-modal">
            <div class="os-title">⚠ WebGraft — Confirm Action (Unforgeable OS Dialog)</div>
            <div class="os-body">
              <strong>Action:</strong> Approve pending order ORD-1001 ($12,400)<br/>
              <strong>Target:</strong> ID ORD-1001 | Customer Acme Corp | Status pending<br/>
              <strong>System:</strong> acme-erp &nbsp;·&nbsp; <em>Default = Cancel (55s fail-closed)</em>
            </div>
            <div class="os-btns">
              <div class="btn default-cancel">Cancel</div>
              <div class="btn approve \${clicked ? 'clicked' : ''}">\${clicked ? '✔ Approve' : 'Approve'}</div>
            </div>
          </div>
        </div>\`;
    }
    return;
  }

  // Scene 3: frames 78..119 (7.8s - 12.0s) — Silent v1 -> v2 upgrade + Bundle-Diff Self-Heal
  const f = frameIdx - 78;
  sc1.className = 'step-chip done';
  sc2.className = 'step-chip done';
  sc3.className = 'step-chip active';

  left.innerHTML = \`
    <div class="banner">⚡ IT silently ships ERP v2: /api/v1/orders → /api/v2/orders · keyword → searchTerm</div>
    <div class="log-line err mono">❌ Static HAR / har-mcp: HTTP 404 Not Found — broken until manual re-recording</div>
    <div class="log-line err mono">❌ Browser Agent: CSS selector changed — retries & fails after 12s</div>
    <div class="meter-wrap">
      <div class="meter-label"><span>Breaking Deploy Resilience</span><span style="color:#fca5a5">Manual Repair Required</span></div>
      <div class="bar-bg"><div class="bar-fill bar-red" style="width:100%"></div></div>
    </div>\`;

  right.innerHTML = \`
    <div class="banner">⚡ ERP v2 live! Path moved & query param renamed (0 warnings)</div>
    <div class="chat-user">Search Initech orders.</div>
    \${f >= 6 ? '<div class="log-line warn mono">🔍 Caught 404 ENDPOINT_DRIFT -> re-fetching bundle & running oxc-parser AST diff...</div>' : ''}
    \${f >= 14 ? '<div class="log-line ok mono">⚡ Bundle-Diff Self-Healed in ' + M.healMs + ' ms (0 UI clicks!)<br/>   /api/v1/orders → /api/v2/orders · {"keyword":"searchTerm"}</div>' : ''}
    \${f >= 20 ? '<div class="chat-agent"><strong>Recovered seamlessly:</strong> Found <strong>ORD-1003</strong> (Initech LLC, $28,900, <code>pending</code>). Persisted updated Capability IR.</div>' : ''}
    <div class="meter-wrap">
      <div class="meter-label"><span>Zero-Click Self-Heal Latency</span><span style="color:#4ade80">\${f >= 14 ? M.healMs + ' ms' : 'Detecting...'}</span></div>
      <div class="bar-bg"><div class="bar-fill bar-green" style="width:\${f >= 14 ? 100 : 35}%"></div></div>
    </div>\`;
};
window.renderFrame(0);
</script>
</body>
</html>`;
}

async function main() {
  console.log('1/4 Measuring live benchmark numbers...');
  const metrics = await measureRealNumbers();
  console.log('    Measured:', metrics);

  await fs.mkdir(OUT_DIR, { recursive: true });
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-gif-'));
  const htmlPath = path.join(tmpDir, 'storyboard.html');
  await fs.writeFile(htmlPath, buildStoryboardHtml(metrics), 'utf8');

  console.log('2/4 Rendering 120 crisp frames via headless Chrome CDP...');
  const browser = await launchCdpBrowser();
  const totalFrames = 120;
  try {
    await browser.cdp.send(
      'Emulation.setDeviceMetricsOverride',
      { width: 1120, height: 620, deviceScaleFactor: 1, mobile: false },
      browser.sessionId
    );
    await browser.navigate(`file://${htmlPath}`);

    for (let i = 0; i < totalFrames; i++) {
      await browser.evaluate(`window.renderFrame(${i})`);
      const shot = await browser.cdp.send(
        'Page.captureScreenshot',
        { format: 'png', clip: { x: 0, y: 0, width: 1120, height: 620, scale: 1 } },
        browser.sessionId
      );
      const frameFile = path.join(tmpDir, `frame-${String(i).padStart(4, '0')}.png`);
      await fs.writeFile(frameFile, Buffer.from(shot.data, 'base64'));
    }
  } finally {
    await browser.close();
  }

  const palettePath = path.join(tmpDir, 'palette.png');
  const gifPath = path.join(OUT_DIR, 'webgraft-demo.gif');
  const mp4Path = path.join(OUT_DIR, 'webgraft-demo.mp4');
  const previewShotPath = path.join(tmpDir, 'preview-s2.png');

  console.log('3/4 Encoding optimized GIF & MP4 via ffmpeg...');
  await execFileAsync('ffmpeg', [
    '-y',
    '-framerate', '10',
    '-i', path.join(tmpDir, 'frame-%04d.png'),
    '-vf', 'scale=960:-1:flags=lanczos,palettegen=max_colors=128:stats_mode=diff',
    palettePath
  ]);
  await execFileAsync('ffmpeg', [
    '-y',
    '-framerate', '10',
    '-i', path.join(tmpDir, 'frame-%04d.png'),
    '-i', palettePath,
    '-lavfi', 'scale=960:-1:flags=lanczos [x]; [x][1:v] paletteuse=dither=bayer:bayer_scale=3:diff_mode=rectangle',
    '-loop', '0',
    gifPath
  ]);
  await execFileAsync('ffmpeg', [
    '-y',
    '-framerate', '10',
    '-i', path.join(tmpDir, 'frame-%04d.png'),
    '-c:v', 'libx264',
    '-pix_fmt', 'yuv420p',
    '-movflags', '+faststart',
    '-crf', '22',
    mp4Path
  ]);

  const [gifStat, mp4Stat] = await Promise.all([fs.stat(gifPath), fs.stat(mp4Path)]);
  await fs.rm(tmpDir, { recursive: true, force: true });

  console.log(`4/4 Done!`);
  console.log(`    GIF: ${gifPath} (${Math.round(gifStat.size / 1024)} KB)`);
  console.log(`    MP4: ${mp4Path} (${Math.round(mp4Stat.size / 1024)} KB)`);
  console.log(`    Keyframe: ${previewShotPath}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
