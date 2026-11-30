import fs from 'node:fs/promises';
import path from 'node:path';

export function renderAgentSkillMarkdown({ portalName = 'webgraft', cliEntryPath }) {
  return `---
name: ${portalName}
description: Connect and operate any internal admin portal, legacy ERP, or authorized web app directly inside your AI Agent chat at 100x pure-HTTP speed — with Pre-Flight validation, native host approval on writes, Post-Write Read-Back verification, and Bundle-Diff self-healing.
---

# WebGraft — Zero-UI Enterprise Web Bridge Skill

## Golden Rules for Operating Connected Web Apps

1. **Connect once, stay in chat**:
   - If the user mentions a new web portal URL, call \`connect_app(url, name, login="auto")\` directly in chat — never make the user switch to a separate dashboard or manually copy API docs.
   - Use \`list_apps\` to see all portals already connected in \`~/.webgraft/apps/\`.
2. **Always route plain language first**:
   - Call \`match_intent(request)\` to map English or Chinese user requests to the exact \`appId\`, \`capabilityId\`, and extracted parameters across all connected portals.
   - If \`missingRequired\` is non-empty, ask the user for those exact fields before executing.
3. **Strict Read vs Write Separation**:
   - Use **\`run_read\`** for all \`READ\` and \`READ_POST\` queries (hard-locked read-only; safe to auto-allow).
   - Use **\`run_write\`** for all \`WRITE\` and \`DANGEROUS_WRITE\` actions, ALWAYS providing a crystal-clear \`impactSummary\` (target entity, exact changes, risk level) so the Agent harness displays a trustworthy native Approve/Deny dialog right in chat.
   - In headless bot environments (\`--strict-tickets\`), present the generated \`approvalTicketId\` to the user and wait for explicit out-of-band approval before retrying.
4. **Always report Quality Gate verification**:
   - When \`run_write\` returns \`qualityGate.postWriteVerification.verified === true\`, report the verified post-write state snapshot clearly to the user.
   - If \`AUTH_EXPIRED\` occurs, call \`connect_app\` with \`login="headed"\` so the user can re-authenticate in one click and continue seamlessly.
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
      alwaysAllow: ['connect_app', 'list_apps', 'match_intent', 'describe_capability', 'run_read'],
      askEveryTime: ['run_write']
    }
  };
}
