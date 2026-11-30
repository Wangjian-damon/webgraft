import fs from 'node:fs/promises';
import readline from 'node:readline';
import { executeCapability } from '../runtime/executor.mjs';
import { loadSession } from '../runtime/session-store.mjs';

const PROGRESSIVE_TOOLS = [
  {
    name: 'search_capabilities',
    description: 'Search compiled web app capabilities by keyword, safety tier (READ/WRITE), or protocol.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Optional keyword filter' },
        safety: { type: 'string', enum: ['READ', 'READ_POST', 'WRITE'] }
      }
    }
  },
  {
    name: 'describe_capability',
    description: 'Return exact parameter schema, evidence sources, and safety tier for one capability ID.',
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
    description: 'Invoke a compiled pure-HTTP capability. WRITE actions default to dry-run unless confirm=true.',
    inputSchema: {
      type: 'object',
      required: ['capabilityId'],
      properties: {
        capabilityId: { type: 'string' },
        args: { type: 'object', additionalProperties: true },
        confirm: { type: 'boolean', description: 'Set true only after explicit human confirmation for WRITE actions' }
      }
    }
  }
];

export function createMcpHandler({ ir, irPath = null, sessionPath = null, session = null, auditLogPath = null }) {
  async function handleRequest(msg) {
    const { id, method, params = {} } = msg;

    if (method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2024-11-05',
          capabilities: { tools: {} },
          serverInfo: { name: 'webgraft', version: '0.1.0' }
        }
      };
    }

    if (method === 'notifications/initialized') {
      return null;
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

      if (toolName === 'search_capabilities') {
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
        payload = await executeCapability({
          ir,
          capabilityId: toolArgs.capabilityId,
          args: toolArgs.args || {},
          session: activeSession,
          confirm: Boolean(toolArgs.confirm),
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
          isError: payload?.ok === false && !payload?.dryRun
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

export async function startStdioMcpServer({ irPath, sessionPath, auditLogPath }) {
  const ir = JSON.parse(await fs.readFile(irPath, 'utf8'));
  const { handleRequest } = createMcpHandler({ ir, irPath, sessionPath, auditLogPath });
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
