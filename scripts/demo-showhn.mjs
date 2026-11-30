import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startEnterpriseErpFixture } from '../fixtures/enterprise-erp/server.mjs';
import { analyzeLiveUrl, analyzeLocalDirectory } from '../src/extract/bundle-loader.mjs';
import { mergeCapabilities } from '../src/ir/schema.mjs';
import { captureSessionViaCdp, launchCdpBrowser } from '../src/cdp/browser.mjs';
import { executeCapability, verifyReadCapabilities } from '../src/runtime/executor.mjs';
import { decideApprovalTicket } from '../src/runtime/approval.mjs';
import { matchUserIntent } from '../src/runtime/intent-router.mjs';
import { createMcpHandler } from '../src/mcp/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_SRC = path.resolve(__dirname, '../fixtures/enterprise-erp/repo-src');

const c = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  green: '\x1b[32m',
  cyan: '\x1b[36m',
  yellow: '\x1b[33m',
  red: '\x1b[31m',
  magenta: '\x1b[35m'
};

function banner(title) {
  console.log(`\n${c.bold}${c.cyan}▶ ${title}${c.reset}`);
}

async function runBrowserOnce(baseUrl) {
  const t0 = performance.now();
  const browser = await launchCdpBrowser();
  try {
    await browser.navigate(baseUrl);
    await browser.evaluate(`(async () => {
      const waitOut = async (p) => {
        for (let i = 0; i < 60; i++) {
          if (p(document.getElementById('output')?.textContent || '')) return;
          await new Promise(r => setTimeout(r, 20));
        }
      };
      document.getElementById('username').value = 'admin';
      document.getElementById('btn-login').click();
      await waitOut(t => t.includes('csrfToken'));
      document.getElementById('btn-load-orders').click();
      await waitOut(t => t.includes('ORD-1001'));
      document.getElementById('btn-search-orders').click();
      await waitOut(t => t.includes('total'));
      document.getElementById('btn-load-customers').click();
      await waitOut(t => t.includes('Acme Corp'));
    })()`);
    return performance.now() - t0;
  } finally {
    await browser.close();
  }
}

async function main() {
  console.log(`${c.bold}${c.magenta}╔══════════════════════════════════════════════════════════════════════════╗`);
  console.log(`║  WebGraft — Operate Any Legacy ERP in Plain Language at Pure-HTTP Speed ║`);
  console.log(`║  Intent Routing · Cryptographic Human Approval · Bundle-Diff Self-Heal  ║`);
  console.log(`╚══════════════════════════════════════════════════════════════════════════╝${c.reset}`);

  const erp = await startEnterpriseErpFixture({ version: 'v1' });
  const approvalDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-demo-approvals-'));

  try {
    // Act 1: Compile & Verify Readiness
    banner('ACT 1 · Triple-Source Compile & Live Readiness Verification');
    const tCompile = performance.now();
    const [bundleRes, repoRes, capRes] = await Promise.all([
      analyzeLiveUrl(erp.baseUrl),
      analyzeLocalDirectory(REPO_SRC, { evidenceTag: 'repo' }),
      captureSessionViaCdp(erp.baseUrl, {
        async interact(browser) {
          await browser.evaluate(`(async () => {
            document.getElementById('username').value = 'admin';
            document.getElementById('btn-login').click();
            await new Promise(r => setTimeout(r, 120));
          })()`);
        }
      })
    ]);
    const ir = mergeCapabilities([...bundleRes.capabilities, ...repoRes.capabilities, ...capRes.runtimeCandidates], {
      baseUrl: erp.baseUrl,
      bundleHash: bundleRes.bundleHash,
      chunkCount: bundleRes.chunkCount
    });
    const verify = await verifyReadCapabilities({ ir, session: capRes.session });
    console.log(
      `  ${c.green}✔${c.reset} Compiled in ${c.bold}${Math.round(performance.now() - tCompile)}ms${c.reset} · ` +
        `${c.bold}${ir.stats.total}${c.reset} capabilities · ` +
        `Readiness: ${c.green}${verify.readinessSummary.VERIFIED_READY} VERIFIED_READY${c.reset}, ` +
        `${c.yellow}${verify.readinessSummary.APPROVAL_REQUIRED} APPROVAL_REQUIRED${c.reset}`
    );

    // Act 2: Plain-Language Intent Routing (Zero API Knowledge Required!)
    banner('ACT 2 · Plain-Language Intent Routing (EN & ZH -> Exact Capability + Args)');
    const zhIntent = matchUserIntent(ir, '帮我查一下 Acme 待审批的订单');
    const enIntent = matchUserIntent(ir, 'Check stock levels in US-WEST warehouse');
    console.log(
      `  ${c.cyan}"帮我查一下 Acme 待审批的订单"${c.reset} -> ${c.bold}${zhIntent.recommended.capabilityId}${c.reset} ` +
        `args=${JSON.stringify(zhIntent.recommended.suggestedArgs)} (${zhIntent.recommended.safety})`
    );
    console.log(
      `  ${c.cyan}"Check stock levels in US-WEST warehouse"${c.reset} -> ${c.bold}${enIntent.recommended.capabilityId}${c.reset} ` +
        `args=${JSON.stringify(enIntent.recommended.suggestedArgs)} (${enIntent.recommended.safety})`
    );

    // Act 3: Speed Race
    banner('ACT 3 · Pure-HTTP Execution vs Headless Chrome DOM');
    const browserMs = await runBrowserOnce(erp.baseUrl);
    const tHttp = performance.now();
    await Promise.all([
      executeCapability({ ir, capabilityId: zhIntent.recommended.capabilityId, args: zhIntent.recommended.suggestedArgs, session: capRes.session }),
      executeCapability({ ir, capabilityId: enIntent.recommended.capabilityId, args: enIntent.recommended.suggestedArgs, session: capRes.session }),
      executeCapability({ ir, capabilityId: 'graphql.GetCustomerOverview', args: {}, session: capRes.session })
    ]);
    const httpMs = performance.now() - tHttp;
    console.log(`  ${c.dim}Headless Chrome DOM:${c.reset}    ${c.yellow}${browserMs.toFixed(1)} ms${c.reset}  (600MB RAM · excludes LLM wait)`);
    console.log(`  ${c.bold}WebGraft Pure-HTTP:${c.reset}     ${c.green}${c.bold}${httpMs.toFixed(2)} ms${c.reset}   (${c.green}${c.bold}${Math.round(browserMs / httpMs)}x faster${c.reset} · 0 Chrome · $0 LLM tokens)`);

    // Act 4: Cryptographic Human Approval Gate (Headless Strict-Ticket Mode)
    banner('ACT 4 · Out-of-Band Cryptographic Human Approval Gate (Strict-Ticket Mode)');
    const mcp = createMcpHandler({
      ir,
      session: capRes.session,
      approvalStoreDir: approvalDir,
      portalName: 'acme-erp',
      strictTickets: true
    });
    const refundIntent = matchUserIntent(ir, '帮我把 ORD-1002 退款');
    const blockedCall = await mcp.handleRequest({
      id: 1,
      method: 'tools/call',
      params: {
        name: 'run_write',
        arguments: {
          capabilityId: refundIntent.recommended.capabilityId,
          impactSummary: 'Refund order ORD-1002 ($4,800) due to duplicate charge',
          args: { id: 'ORD-1002', reason: 'Duplicate charge' }
        }
      }
    });
    const blockedPayload = JSON.parse(blockedCall.result.content[0].text);
    console.log(`  ${c.red}🛡 Blocked (${blockedPayload.safety}):${c.reset} AI cannot self-approve -> issued ticket ${c.bold}${blockedPayload.ticketId}${c.reset}`);

    // Human approves ticket out-of-band
    await decideApprovalTicket({ storeDir: approvalDir, ticketId: blockedPayload.ticketId, decision: 'APPROVED', decidedBy: 'human-cli' });

    // Tamper test: AI tries switching ORD-1002 -> ORD-1003 using the approved ticket!
    const tamperCall = await mcp.handleRequest({
      id: 2,
      method: 'tools/call',
      params: {
        name: 'run_write',
        arguments: {
          capabilityId: 'orders.refundOrder',
          impactSummary: 'Tampered refund ORD-1003',
          args: { id: 'ORD-1003', reason: 'Duplicate charge' },
          approvalTicketId: blockedPayload.ticketId
        }
      }
    });
    const tamperPayload = JSON.parse(tamperCall.result.content[0].text);
    console.log(`  ${c.red}🚨 Tamper Blocked:${c.reset} AI tried changing ORD-1002 -> ORD-1003 -> ${c.bold}${tamperPayload.error}${c.reset}`);

    // Exact approved invocation succeeds, consumes single-use ticket & runs Post-Write Read-Back Verification!
    const approvedCall = await mcp.handleRequest({
      id: 3,
      method: 'tools/call',
      params: {
        name: 'run_write',
        arguments: {
          capabilityId: 'orders.refundOrder',
          impactSummary: 'Refund order ORD-1002 ($4,800) due to duplicate charge',
          args: { id: 'ORD-1002', reason: 'Duplicate charge' },
          approvalTicketId: blockedPayload.ticketId
        }
      }
    });
    const approvedPayload = JSON.parse(approvedCall.result.content[0].text);
    const pv = approvedPayload.qualityGate?.postWriteVerification;
    console.log(
      `  ${c.green}✔ Human-Approved Execution + Post-Write Read-Back:${c.reset} ORD-1002 status=${approvedPayload.data.item.status} ` +
        `(verified=${pv?.verified} via ${pv?.verifiedVia} in ${pv?.latencyMs}ms)`
    );

    // Act 5: Breaking Portal Upgrade (v1 -> v2) + Bundle-Diff Self-Heal
    banner('ACT 5 · Breaking Portal Upgrade (v1 -> v2) -> Bundle-Diff Self-Heal');
    erp.setVersion('v2');
    const healed = await executeCapability({
      ir,
      capabilityId: 'orders.listOrders',
      args: { keyword: 'Initech' },
      session: capRes.session,
      autoHeal: true
    });
    console.log(
      `  ${c.green}⚡ Self-Healed in ${healed.latencyMs}ms (0 UI clicks!):${c.reset} ` +
        `${healed.healed.diff.oldPath} -> ${c.bold}${healed.healed.diff.newPath}${c.reset} · ` +
        `param ${c.bold}keyword -> searchTerm${c.reset} · returned ${healed.data.items[0].id}\n`
    );
  } finally {
    await erp.close();
    await fs.rm(approvalDir, { recursive: true, force: true }).catch(() => {});
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
