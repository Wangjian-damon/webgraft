import fs from 'node:fs/promises';
import path from 'node:path';

export function renderAgentSkillMarkdown({ portalName, irPath, sessionPath, cliEntryPath }) {
  return `---
name: ${portalName}-webgraft
description: Operate the grafted "${portalName}" web application via fast pure-HTTP MCP tools (100x faster than browser clicking), with inherited user RBAC, mandatory write dry-run confirmation, and Bundle-Diff self-healing.
---

# ${portalName} — WebGraft Agent Skill

## Execution Rules for AI Coding Agents

1. **Discover first, never guess endpoints**:
   - Call \`search_capabilities\` to find relevant READ/WRITE tools.
   - Call \`describe_capability\` before invoking any parameterized endpoint to inspect exact \`pathParams\`, \`queryParams\`, \`bodyParams\`, and \`safety\` tier.
2. **Respect the Write Safety Gate**:
   - \`READ\` and \`READ_POST\` capabilities execute directly via pure HTTP (<200ms, 0 browser).
   - \`WRITE\` capabilities default to **safe dry-run preview** (\`confirm: false\`).
   - **NEVER set \`confirm: true\` on destructive or state-mutating \`WRITE\` operations without explicit human approval** after showing the dry-run preview.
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
