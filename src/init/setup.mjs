import fs from 'node:fs/promises';
import path from 'node:path';

export function renderAgentSkillMarkdown({ portalName = 'webgraft', cliEntryPath }) {
  return `---
name: ${portalName}
description: Act as the user's invisible enterprise executive assistant via WebGraft MCP (connect_app, harvest_app, list_apps, match_intent, describe_capability, run_read, run_write, run_workflow). Keep the permission-scoped Personal Capability Graph internal; prefer compiled Composite Business Workflows via run_workflow for multi-step OA/ERP flows; focus on whether the user's task can be completed, call harvest_app when sub-app schemas are missing, execute cleanly with fail-closed confirmation, and always provide actionable unblock options when blocked.
---

# WebGraft — Invisible Enterprise Executive Assistant Skill

## Golden Rules for Operating Connected Web Apps

1. **Task Completion First · Capability Graph Stays Internal**:
   - NEVER dump a long list of backend endpoints/capabilities unprompted. Use \`personalCapabilityGraph\` as your internal cognitive map.
   - Start every user task with \`match_intent(request)\` to assess feasibility within the user's exact permission boundary.
2. **Outcome-First Delivery (NEVER Deliver Scripts or Plumbing)**:
   - NEVER create, edit, or deliver \`.mjs\`/\`.js\`/\`.py\` scripts, HTTP URLs, raw JSON dumps, or latency benchmarks when operating a connected portal.
   - Deliver purely **what was achieved**, **verified Before → After change**, and **where to see it** (\`outcomeReceipt.portalUrl\`).
3. **Never Stop at a Dead-End Refusal ("What Can I Do Instead?")**:
   - If \`feasibility.verdict === "BLOCKED_PERMISSION"\`, NEVER trigger \`run_write\` or pop an approval modal. First silently run \`feasibility.unblockOptions.prepAction\` (if available) to gather real facts, then tell the user clearly why it is blocked + provide ready-to-send handover drafts / account-switch / in-scope alternatives.
   - If \`feasibility.verdict === "AUTO_RESOLVE_THEN_ACT"\`, run the lookup \`run_read\` automatically before asking for confirmation.
4. **Strict Read vs Write & Composite-First Execution**:
   - Use **\`run_workflow\`** whenever \`match_intent\` recommends a compiled multi-step Composite Business Workflow (\`recommendedTool === "run_workflow"\`) — pre-flight reads, hidden tokens, and data bindings run automatically while multi-step writes collapse into **1** human confirmation.
   - Use **\`run_read\`** for all atomic \`READ\` and \`READ_POST\` queries (hard-locked read-only; silent & instant).
   - Use **\`run_write\`** for atomic \`WRITE\` and \`DANGEROUS_WRITE\` actions with a plain-language \`impactSummary\`. WebGraft enforces a fail-closed desktop human confirmation modal (or single-use cryptographic ticket in headless environments).
   - If \`run_write\` or \`run_workflow\` returns \`deniedByHuman: true\`, stop immediately without retrying and confirm zero data changed.
`;
}

export async function runInitSetup({ targetDir, portalName = 'webgraft', cliEntryPath, strictTickets = false }) {
  const root = path.resolve(targetDir || process.cwd());
  const skillDir = path.join(root, '.agents', 'skills', `${portalName}-bridge`);
  const skillPath = path.join(skillDir, 'SKILL.md');
  await fs.mkdir(skillDir, { recursive: true });
  await fs.writeFile(
    skillPath,
    renderAgentSkillMarkdown({ portalName, cliEntryPath }),
    'utf8'
  );

  // Ensure .webgraft/ is gitignored if .gitignore exists
  const gitignorePath = path.join(root, '.gitignore');
  let gitignoreUpdated = false;
  try {
    const existing = await fs.readFile(gitignorePath, 'utf8');
    if (!existing.includes('.webgraft/')) {
      await fs.appendFile(gitignorePath, '\n# Local private WebGraft sessions & audit logs\n.webgraft/\n', 'utf8');
      gitignoreUpdated = true;
    }
  } catch {
    // no .gitignore in targetDir
  }

  const mcpArgs = [cliEntryPath, 'mcp', ...(strictTickets ? ['--strict-tickets'] : [])];
  const mcpConfig = {
    mcpServers: {
      webgraft: {
        command: 'node',
        args: mcpArgs
      }
    }
  };

  const claudeCodeCmd = `claude mcp add webgraft -- node "${cliEntryPath}" mcp${strictTickets ? ' --strict-tickets' : ''}`;

  return {
    ok: true,
    skillPath,
    gitignoreUpdated,
    claudeCodeCmd,
    mcpConfig,
    recommendedHarnessPermissions: {
      alwaysAllow: ['connect_app', 'harvest_app', 'list_apps', 'match_intent', 'describe_capability', 'run_read'],
      askEveryTime: ['run_write', 'run_workflow']
    }
  };
}
