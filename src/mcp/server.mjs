import fs from 'node:fs/promises';
import path from 'node:path';
import readline from 'node:readline';
import { executeCapability } from '../runtime/executor.mjs';
import { loadSession } from '../runtime/session-store.mjs';
import { matchUserIntent } from '../runtime/intent-router.mjs';
import { renderCapabilitiesPlaybook } from '../runtime/playbook.mjs';

const PROGRESSIVE_TOOLS = [
  {
    name: 'match_intent',
    description:
      'Match a plain-language user request (English or Chinese) to the best compiled capabilities, returning suggested parameters, missing required fields, and whether human approval is required.',
    inputSchema: {
      type: 'object',
      required: ['request'],
      properties: {
        request: { type: 'string', description: 'User goal in natural language, e.g. "list pending orders for Acme" or "帮我查库存"' },
        limit: { type: 'number', description: 'Max candidate matches to return (default 5)' }
      }
    }
  },
  {
    name: 'search_capabilities',
    description: 'Search compiled web app capabilities by keyword or safety tier (READ / READ_POST / WRITE / DANGEROUS_WRITE).',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Optional keyword filter' },
        safety: { type: 'string', enum: ['READ', 'READ_POST', 'WRITE', 'DANGEROUS_WRITE'] }
      }
    }
  },
  {
    name: 'describe_capability',
    description: 'Return exact parameter schema, readiness status, evidence sources, and risk tier for one capability ID.',
    inputSchema: {
      type: 'object',
      required: ['capabilityId'],
      properties: {
        capabilityId: { type: 'string' }
      }
    }
  },
  {
    name: 'invoke_capability',
    description:
      'Invoke a compiled pure-HTTP capability. READ actions run immediately. WRITE/DANGEROUS_WRITE actions cannot be self-approved by AI: calling without approvalTicketId creates a pending human approval ticket; retry only after the human approves that exact ticketId.',
    inputSchema: {
      type: 'object',
      required: ['capabilityId'],
      properties: {
        capabilityId: { type: 'string' },
        args: { type: 'object', additionalProperties: true },
        reason: { type: 'string', description: 'Plain-language reason shown to the human in the approval prompt' },
        approvalTicketId: {
          type: 'string',
          description: 'Single-use ticketId explicitly approved by the human via `webgraft approve <ticketId>` or `webgraft approve-ui`'
        }
      }
    }
  }
];

export function createMcpHandler({
  ir,
  irPath = null,
  sessionPath = null,
  session = null,
  approvalStoreDir = path.resolve('.webgraft/approvals'),
  auditLogPath = null,
  portalName = 'portal'
}) {
  async function handleRequest(msg) {
    const { id, method, params = {} } = msg;

    if (method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2024-11-05',
          capabilities: { tools: {}, resources: {}, prompts: {} },
          serverInfo: { name: 'webgraft', version: '0.1.0' }
        }
      };
    }

    if (method === 'notifications/initialized') {
      return null;
    }

    if (method === 'resources/list') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          resources: [
            {
              uri: 'webgraft://playbook',
              name: `${portalName} Capability Playbook`,
              description: 'Human & AI guide to all grafted capabilities, readiness states, parameters, and approval rules.',
              mimeType: 'text/markdown'
            }
          ]
        }
      };
    }

    if (method === 'resources/read') {
      if (params.uri === 'webgraft://playbook') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [
              {
                uri: 'webgraft://playbook',
                mimeType: 'text/markdown',
                text: renderCapabilitiesPlaybook(ir, { portalName })
              }
            ]
          }
        };
      }
      return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown resource URI: ${params.uri}` } };
    }

    if (method === 'prompts/list') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          prompts: [
            {
              name: 'operate_portal',
              description: 'Guide an AI assistant to translate natural-language user goals into verified WebGraft capabilities with human approval on writes.',
              arguments: [{ name: 'goal', description: 'What the user wants to accomplish', required: true }]
            }
          ]
        }
      };
    }

    if (method === 'prompts/get') {
      if (params.name === 'operate_portal') {
        const goal = String(params.arguments?.goal || '');
        const match = matchUserIntent(ir, goal);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            description: 'Structured plan for operating the grafted web portal safely',
            messages: [
              {
                role: 'user',
                content: {
                  type: 'text',
                  text:
                    `User goal: "${goal}"\n` +
                    `Suggested WebGraft intent match:\n${JSON.stringify(match, null, 2)}\n\n` +
                    `Rules: Run READ capabilities directly. Before any WRITE or DANGEROUS_WRITE action, call invoke_capability once to generate a pending human approval ticket, show the preview and ticketId clearly to the user, and wait for the user to approve it before retrying with approvalTicketId.`
                }
              }
            ]
          }
        };
      }
      return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown prompt: ${params.name}` } };
    }

    if (method === 'tools/list') {
      return {
        jsonrpc: '2.0',
        id,
        result: { tools: PROGRESSIVE_TOOLS }
      };
    }

    if (method === 'tools/call') {
      const toolName = params.name;
      const toolArgs = params.arguments || {};
      let payload;

      if (toolName === 'match_intent') {
        payload = matchUserIntent(ir, toolArgs.request || '', { limit: toolArgs.limit || 5 });
      } else if (toolName === 'search_capabilities') {
        const q = String(toolArgs.query || '').toLowerCase();
        const safety = toolArgs.safety || '';
        const list = (ir.capabilities || [])
          .filter((c) => {
            if (safety && c.safety !== safety) return false;
            if (!q) return true;
            return `${c.id} ${c.pathTemplate} ${c.description || ''} ${c.operationName || ''}`
              .toLowerCase()
              .includes(q);
          })
          .map((c) => ({
            id: c.id,
            method: c.method,
            path: c.pathTemplate,
            operation: c.operationName,
            safety: c.safety,
            readiness: c.readiness || undefined,
            confidence: c.confidence,
            description: c.description || undefined
          }));
        payload = { total: list.length, capabilities: list.slice(0, 30) };
      } else if (toolName === 'describe_capability') {
        const cap = (ir.capabilities || []).find((c) => c.id === toolArgs.capabilityId);
        payload = cap
          ? {
              id: cap.id,
              method: cap.method,
              pathTemplate: cap.pathTemplate,
              protocol: cap.protocol,
              operationName: cap.operationName,
              safety: cap.safety,
              readiness: cap.readiness || undefined,
              requiresCsrf: cap.requiresCsrf,
              confidence: cap.confidence,
              evidence: cap.evidence,
              description: cap.description,
              pathParams: cap.pathParams,
              queryParams: cap.queryParams,
              bodyParams: cap.bodyParams
            }
          : { error: 'NOT_FOUND', capabilityId: toolArgs.capabilityId };
      } else if (toolName === 'invoke_capability') {
        const activeSession = session || (sessionPath ? await loadSession(sessionPath) : null);
        // STRICT SECURITY BOUNDARY: MCP mode ALWAYS enforces approvalMode='ticket' — raw confirm=true is ignored!
        payload = await executeCapability({
          ir,
          capabilityId: toolArgs.capabilityId,
          args: toolArgs.args || {},
          session: activeSession,
          approvalMode: 'ticket',
          approvalTicketId: String(toolArgs.approvalTicketId || ''),
          approvalStoreDir,
          reason: String(toolArgs.reason || ''),
          auditLogPath,
          onPersistIr: irPath ? async (updated) => fs.writeFile(irPath, JSON.stringify(updated, null, 2)) : null
        });
      } else {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Unknown tool: ${toolName}` }
        };
      }

      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
          isError: payload?.ok === false && !payload?.approvalRequired
        }
      };
    }

    if (id === undefined) return null;
    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` }
    };
  }

  return { handleRequest, tools: PROGRESSIVE_TOOLS };
}

export async function startStdioMcpServer({ irPath, sessionPath, approvalStoreDir, auditLogPath, portalName }) {
  const ir = JSON.parse(await fs.readFile(irPath, 'utf8'));
  const { handleRequest } = createMcpHandler({
    ir,
    irPath,
    sessionPath,
    approvalStoreDir,
    auditLogPath,
    portalName
  });
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const msg = JSON.parse(trimmed);
      const reply = await handleRequest(msg);
      if (reply) process.stdout.write(JSON.stringify(reply) + '\n');
    } catch (err) {
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } }) + '\n'
      );
    }
  });
}
