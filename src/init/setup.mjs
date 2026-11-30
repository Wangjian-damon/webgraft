import fs from 'node:fs/promises';
import path from 'node:path';

export function renderAgentSkillMarkdown({ portalName, irPath, sessionPath, cliEntryPath }) {
  return `---
name: ${portalName}-webgraft
description: Operate the grafted "${portalName}" web application via fast pure-HTTP MCP tools (100x faster than browser clicking), with inherited user RBAC, mandatory write dry-run confirmation, and Bundle-Diff self-healing.
---

# ${portalName} — WebGraft Agent Skill

## Execution Rules for AI Coding Agents

1. **Route user intent first, never guess endpoints**:
   - When the user states a goal in plain language (English or Chinese), call \`match_intent\` first (or read \`webgraft://playbook\`) to map their intent to verified capabilities and extract parameter hints.
   - Call \`describe_capability\` before invoking any parameterized endpoint to inspect exact \`pathParams\`, \`queryParams\`, \`bodyParams\`, and \`readiness\`.
2. **Respect Cryptographic Human Authorization**:
   - \`READ\` and \`READ_POST\` capabilities execute directly via pure HTTP (<150ms, 0 browser).
   - \`WRITE\` and \`DANGEROUS_WRITE\` capabilities **cannot be self-approved by AI**.
   - Calling \`invoke_capability\` on a mutating action creates a 5-minute single-use \`approvalTicketId\` bound cryptographically to the exact parameters. Present the preview and \`ticketId\` clearly to the user, wait for them to approve via \`webgraft approve <ticketId>\` or \`webgraft approve-ui\`, and only then retry with \`approvalTicketId\`.
3. **Never leak session secrets**:
   - Auth cookies, Bearer tokens, and CSRF tokens live strictly in \`${sessionPath}\` (gitignored).
   - Never copy cookies or tokens into source files, prompts, or \`capabilities.json\`.
4. **Honest self-healing & auth expiry**:
   - If the target portal upgrades (\`404\` / parameter rename), WebGraft triggers **Bundle-Diff Self-Healing** automatically.
   - If the runtime reports \`AUTH_EXPIRED\`, ask the user to refresh their session with:
     \`npx webgraft capture <portal-url> --headed --ir ${irPath} --session ${sessionPath}\`
`;
}

export async function runInitSetup({ targetDir, portalName, irPath, sessionPath, cliEntryPath }) {
  const root = path.resolve(targetDir || process.cwd());
  const skillDir = path.join(root, '.agents', 'skills', `${portalName}-webgraft`);
  const skillPath = path.join(skillDir, 'SKILL.md');
  await fs.mkdir(skillDir, { recursive: true });
  await fs.writeFile(
    skillPath,
    renderAgentSkillMarkdown({ portalName, irPath, sessionPath, cliEntryPath }),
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

  const mcpConfig = {
    mcpServers: {
      [portalName]: {
        command: 'node',
        args: [cliEntryPath, 'mcp', '--ir', irPath, '--session', sessionPath]
      }
    }
  };

  const claudeCodeCmd = `claude mcp add ${portalName} -- node "${cliEntryPath}" mcp --ir "${irPath}" --session "${sessionPath}"`;

  return {
    ok: true,
    skillPath,
    gitignoreUpdated,
    claudeCodeCmd,
    mcpConfig
  };
}
