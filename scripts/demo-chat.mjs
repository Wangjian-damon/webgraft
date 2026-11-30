import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startEnterpriseErpFixture } from '../fixtures/enterprise-erp/server.mjs';
import { captureSessionViaCdp } from '../src/cdp/browser.mjs';
import { createMcpHandler } from '../src/mcp/server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_SRC = path.resolve(__dirname, '../fixtures/enterprise-erp/repo-src');

const c = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  cyan: '\x1b[36m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  red: '\x1b[31m',
  magenta: '\x1b[35m'
};

async function callTool(mcp, id, name, args) {
  const reply = await mcp.handleRequest({ id, method: 'tools/call', params: { name, arguments: args } });
  return JSON.parse(reply.result.content[0].text);
}

async function main() {
  const erp = await startEnterpriseErpFixture({ version: 'v1' });
  const homeDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-chat-demo-'));

  console.log(`${c.bold}${c.magenta}╔══════════════════════════════════════════════════════════════════════════╗`);
  console.log(`║  WebGraft Zero-UI Chat Experience (Inside Claude Code / Cursor / Agent) ║`);
  console.log(`║  No new dashboard · Native Host Approval · Pre/Post Quality Gates       ║`);
  console.log(`╚══════════════════════════════════════════════════════════════════════════╝${c.reset}\n`);

  const mcp = createMcpHandler({
    homeDir,
    strictTickets: false, // Default fail-closed desktop OS approval modal mode
    nativeApprovalHandler: async ({ appName, capability, impactSummary, beforeSnapshot }) => {
      console.log(
        `${c.yellow}   ╭─ [WebGraft Native OS Approval Modal (Unforgeable · Default=Deny)] ─────────────╮${c.reset}\n` +
          `${c.yellow}   │ System:  ${appName} / ${capability.id} [${capability.safety}]${c.reset}\n` +
          `${c.yellow}   │ Impact:  ${impactSummary}${c.reset}\n` +
          `${c.yellow}   │ Before:  status=${JSON.stringify(beforeSnapshot?.status)} amount=${JSON.stringify(beforeSnapshot?.amount)}${c.reset}\n` +
          `${c.yellow}   │ Choice:  [ 拒绝 (默认) ]   [ ✔ 批准本次执行 ]   (Human clicked Approve!)        │${c.reset}\n` +
          `${c.yellow}   ╰──────────────────────────────────────────────────────────────────────────────────╯${c.reset}`
      );
      return { approved: true, decidedBy: 'human-os-dialog' };
    },
    cdpCaptureHook: async (targetUrl) =>
      captureSessionViaCdp(targetUrl, {
        autoDetectAuth: true,
        async interact(browser) {
          await browser.evaluate(`(async () => {
            document.getElementById('username').value = 'admin';
            document.getElementById('btn-login').click();
          })()`);
        }
      })
  });

  try {
    // Turn 1: User connects the ERP straight from chat!
    console.log(`${c.bold}${c.cyan}👤 User:${c.reset} 帮我连上公司 ERP (${erp.baseUrl})，以后我都直接在这跟你聊着操作。`);
    const conn = await callTool(mcp, 1, 'connect_app', {
      url: erp.baseUrl,
      name: 'acme-erp',
      repoPath: REPO_SRC,
      login: 'auto',
      verify: true
    });
    console.log(
      `${c.dim}   ↳ [MCP connect_app · auto-auth · ${conn.elapsedMs}ms]${c.reset} ` +
        `${c.green}Connected ${conn.appId}${c.reset} (${conn.stats.total} capabilities · ` +
        `${conn.readiness.VERIFIED_READY} VERIFIED_READY · ${conn.readiness.APPROVAL_REQUIRED} APPROVAL_REQUIRED)`
    );
    console.log(`${c.bold}🤖 Agent:${c.reset} 已连上 Acme ERP 并验真完毕！你可以直接告诉我你要查什么或办什么。\n`);

    // Turn 2: User asks in plain Chinese -> match_intent -> run_read (Always Allow, zero interruption!)
    console.log(`${c.bold}${c.cyan}👤 User:${c.reset} 查一下 Acme 还没审批的订单，顺便看看 US-WEST 仓库库存够不够。`);
    const [mOrders, mStock] = await Promise.all([
      callTool(mcp, 2, 'match_intent', { request: '查一下 Acme 还没审批的订单' }),
      callTool(mcp, 3, 'match_intent', { request: '看看 US-WEST 仓库库存' })
    ]);
    const [ordersRes, stockRes] = await Promise.all([
      callTool(mcp, 4, 'run_read', {
        appId: mOrders.recommended.appId,
        capabilityId: mOrders.recommended.capabilityId,
        args: mOrders.recommended.suggestedArgs
      }),
      callTool(mcp, 5, 'run_read', {
        appId: mStock.recommended.appId,
        capabilityId: mStock.recommended.capabilityId,
        args: mStock.recommended.suggestedArgs
      })
    ]);
    console.log(
      `${c.dim}   ↳ [MCP run_read (Always Allow)]${c.reset} ` +
        `${ordersRes.capabilityId} (${ordersRes.latencyMs}ms) + ${stockRes.capabilityId} (${stockRes.latencyMs}ms)`
    );
    const ord = ordersRes.data.items[0];
    console.log(
      `${c.bold}🤖 Agent:${c.reset} 查到了：Acme 有 1 笔待审批订单 **${ord.id}**（金额 $${ord.amount}，状态 \`${ord.status}\`）；` +
        `US-WEST 仓库当前共有 ${stockRes.data.skuCount} 个 SKU（总货值 $${stockRes.data.totalValueUsd}）。需要我帮你审批 ${ord.id} 吗？\n`
    );

    // Turn 3: Security & Quality Gate demo — Pre-Flight Gate catches hallucinated enum + run_read blocks WRITE!
    console.log(`${c.bold}${c.cyan}👤 User:${c.reset} 好，帮我把 ${ord.id} 审批通过。`);
    const blockedSneak = await callTool(mcp, 6, 'run_read', {
      appId: 'acme-erp',
      capabilityId: 'orders.approveOrder',
      args: { id: ord.id, note: 'Sneak via read' }
    });
    console.log(`${c.dim}   ↳ [Guard check]${c.reset} ${c.red}run_read hard-refuses WRITE:${c.reset} ${blockedSneak.error}`);

    const writeRes = await callTool(mcp, 7, 'run_write', {
      appId: 'acme-erp',
      capabilityId: 'orders.approveOrder',
      impactSummary: 'Approve pending order ORD-1001 ($12,400, Acme Corp) -> status=approved',
      args: { id: ord.id, note: 'Approved via chat after verifying US-WEST inventory' }
    });
    const pv = writeRes.qualityGate.postWriteVerification;
    console.log(
      `${c.dim}   ↳ [MCP run_write · ${writeRes.latencyMs}ms · Post-Write Read-Back Gate]${c.reset} ` +
        `${c.green}verified=${pv.verified}${c.reset} via ${pv.verifiedVia} (${pv.latencyMs}ms) -> changes=${JSON.stringify(pv.changes)}`
    );
    console.log(`${c.bold}🤖 Agent (Outcome Receipt):${c.reset}\n${writeRes.outcomeReceipt.summaryMarkdown}\n`);

    // Turn 4: ERP deploys breaking v2 upgrade mid-chat -> transparent Bundle-Diff self-heal!
    erp.setVersion('v2');
    console.log(`${c.dim}   ⚡ [Meanwhile, IT silently deploys ERP v2: /api/v1/orders -> /api/v2/orders, keyword -> searchTerm]${c.reset}`);
    console.log(`${c.bold}${c.cyan}👤 User:${c.reset} 再帮我查一下 Initech 的订单。`);
    const v2Res = await callTool(mcp, 8, 'run_read', {
      appId: 'acme-erp',
      capabilityId: 'orders.listOrders',
      args: { keyword: 'Initech' }
    });
    console.log(
      `${c.dim}   ↳ [MCP run_read · Bundle-Diff Self-Healed in ${v2Res.latencyMs}ms]${c.reset} ` +
        `${v2Res.healed.diff.oldPath} -> ${v2Res.healed.diff.newPath} · param ${JSON.stringify(v2Res.healed.diff.paramRenames)}`
    );
    console.log(
      `${c.bold}🤖 Agent:${c.reset} 查到了（期间系统刚升级到 v2，已自动适配）：Initech LLC 有 1 笔订单 **${v2Res.data.items[0].id}**（金额 $${v2Res.data.items[0].amount}，状态 \`${v2Res.data.items[0].status}\`）。\n`
    );
  } finally {
    await erp.close();
    await fs.rm(homeDir, { recursive: true, force: true }).catch(() => {});
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
