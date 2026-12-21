import fs from 'node:fs/promises';
import path from 'node:path';
import readline from 'node:readline';
import { captureSessionViaCdp, createPageFetchPool } from '../cdp/browser.mjs';
import { executeCapability } from '../runtime/executor.mjs';
import { executeWorkflow } from '../runtime/workflow-runner.mjs';
import { loadSession, mergeSessions, redactSession, saveSession } from '../runtime/session-store.mjs';
import { renderCapabilitiesPlaybook } from '../runtime/playbook.mjs';
import { canUseNativeOsDialog } from '../runtime/approval.mjs';
import { applyPersonalScopeToIr, buildPersonalCapabilityGraph } from '../runtime/capability-graph.mjs';
import {
  listRegisteredApps,
  loadRegisteredApp,
  matchIntentAcrossApps,
  resolveWebGraftHome,
  slugifyAppId
} from '../runtime/registry.mjs';
import { buildCompactCapabilityIndex } from '../runtime/intent-router.mjs';
import { runConnectWorkflow, runHarvestWorkflow } from '../core/workflows.mjs';

const BRIDGE_TOOLS = [
  {
    name: 'connect_app',
    description: 'Compile and register a web app or multi-host site via JS bundle AST (+ optional repo/OpenAPI, permission audit & login capture).',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Portal URL or dist/ path (omit if siteProfilePath set)' },
        siteProfilePath: { type: 'string', description: 'Multi-host site profile JSON path' },
        extraUrls: { type: 'array', items: { type: 'string' }, description: 'Extra entry URLs' },
        name: { type: 'string', description: 'Short app ID' },
        repoPath: { type: 'string' },
        openApiPath: { type: 'string' },
        prefixes: { type: 'object', additionalProperties: { type: 'string' }, description: 'Prefix map' },
        expectedPermissions: { oneOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }], description: 'Permission codes or file' },
        diffFromPath: { type: 'string', description: 'Prior IR JSON path' },
        login: { type: 'string', enum: ['none', 'auto', 'headed', 'attach'] },
        attachPort: { type: 'number' },
        waitMs: { type: 'number' },
        forcePageLevel: { type: 'boolean' },
        mergeExisting: { type: 'boolean' },
        verify: { type: 'boolean' }
      }
    }
  },
  {
    name: 'harvest_app',
    description: 'Incrementally capture live XHR traffic, sub-app endpoints, schemas & principal via Chrome CDP or offline HAR 1.2.',
    inputSchema: {
      type: 'object',
      properties: {
        appId: { type: 'string' },
        url: { type: 'string' },
        name: { type: 'string' },
        mode: { type: 'string', enum: ['attach', 'headed', 'har'] },
        harPath: { type: 'string', description: 'Local .har path for offline import' },
        attachPort: { type: 'number' },
        waitMs: { type: 'number' },
        navigateUrl: { type: 'string' },
        extraUrls: { type: 'array', items: { type: 'string' } },
        prefixes: { type: 'object', additionalProperties: { type: 'string' } },
        expectedPermissions: { oneOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }] },
        diffFromPath: { type: 'string' },
        allowCrossOrigin: { type: 'boolean' },
        forcePageLevel: { type: 'boolean' },
        verify: { type: 'boolean' }
      }
    }
  },
  {
    name: 'list_apps',
    description: 'List connected apps and return the unified, role-scoped Personal Capability Graph (what this user can query, act on, or lacks permission for).',
    inputSchema: { type: 'object', properties: {} }
  },
  {
    name: 'match_intent',
    description: 'Assess whether a user task can be completed within their permission boundary, returning logical steps, auto-resolution paths, or actionable unblock options.',
    inputSchema: {
      type: 'object',
      required: ['request'],
      properties: {
        request: { type: 'string' },
        appId: { type: 'string' },
        limit: { type: 'number' }
      }
    }
  },
  {
    name: 'describe_capability',
    description: 'Return exact param schema, enums, readiness, and safety tier for one capability.',
    inputSchema: {
      type: 'object',
      required: ['capabilityId'],
      properties: {
        appId: { type: 'string' },
        capabilityId: { type: 'string' }
      }
    }
  },
  {
    name: 'run_read',
    description: 'Execute a READ/READ_POST capability via pure HTTP (<150ms) and return a business outcomeReceipt. Strictly read-only (refuses writes).',
    inputSchema: {
      type: 'object',
      required: ['capabilityId'],
      properties: {
        appId: { type: 'string' },
        capabilityId: { type: 'string' },
        args: { type: 'object', additionalProperties: true }
      }
    }
  },
  {
    name: 'run_write',
    description: 'Execute a WRITE/DANGEROUS_WRITE capability with Pre-Flight check, fail-closed human approval (native desktop modal or ticket), and Post-Write Read-Back before->after outcomeReceipt.',
    inputSchema: {
      type: 'object',
      required: ['capabilityId', 'impactSummary'],
      properties: {
        appId: { type: 'string' },
        capabilityId: { type: 'string' },
        impactSummary: { type: 'string', description: 'Plain-language impact shown to user in the approval modal' },
        args: { type: 'object', additionalProperties: true },
        approvalTicketId: { type: 'string' }
      }
    }
  },
  {
    name: 'run_workflow',
    description: 'Execute a compiled multi-step Composite Workflow (runs pre-flight reads & token bindings silently, collapses writes into 1 human approval).',
    inputSchema: {
      type: 'object',
      required: ['workflowId'],
      properties: {
        appId: { type: 'string' },
        workflowId: { type: 'string' },
        impactSummary: { type: 'string' },
        args: { type: 'object', additionalProperties: true },
        approvalTicketId: { type: 'string' }
      }
    }
  }
];

export function createMcpHandler({
  homeDir = null,
  ir = null,
  irPath = null,
  sessionPath = null,
  session = null,
  approvalStoreDir = null,
  auditLogPath = null,
  portalName = 'portal',
  strictTickets = false,
  trustHostPrompt = false,
  allowInteractiveReauth = false,
  nativeApprovalHandler = null, // optional test hook for os-dialog mode
  cdpCaptureHook = null, // optional hook for fast automated tests
  allowedUploadDirs = [], // opt-in local upload directories for MCP multipart filePath
  allowedDownloadDirs = null // defaults to [<homeDir>/downloads]
} = {}) {
  const effectiveHome = homeDir ? path.resolve(homeDir) : resolveWebGraftHome();
  const effectiveApprovalsDir = approvalStoreDir || path.join(effectiveHome, 'approvals');
  const effectiveAuditPath = auditLogPath || path.join(effectiveHome, 'audit.jsonl');
  const effectiveAllowedReadDirs = Array.isArray(allowedUploadDirs) ? allowedUploadDirs : [];
  const effectiveAllowedWriteDirs = Array.isArray(allowedDownloadDirs)
    ? allowedDownloadDirs
    : [path.join(effectiveHome, 'downloads')];
  const mcpPageFetchPool = createPageFetchPool({ idleTtlMs: 45000 });

  // Optional single-app pinned mode (when caller passes an explicit ir object)
  const pinnedApp = ir
    ? {
        meta: {
          appId: slugifyAppId(portalName),
          name: portalName,
          baseUrl: ir.target?.baseUrl || '',
          stats: ir.stats || {}
        },
        ir,
        session,
        paths: {
          irPath,
          sessionPath
        }
      }
    : null;

  async function resolveAllApps() {
    const registered = await listRegisteredApps({ homeDir: effectiveHome });
    if (pinnedApp) {
      return [pinnedApp, ...registered.filter((a) => a.meta.appId !== pinnedApp.meta.appId)];
    }
    return registered;
  }

  async function resolveTargetApp(appId, capabilityId = '') {
    if (appId) {
      if (pinnedApp && pinnedApp.meta.appId === appId) {
        const s = pinnedApp.session || (pinnedApp.paths.sessionPath ? await loadSession(pinnedApp.paths.sessionPath) : null);
        return { ...pinnedApp, session: s };
      }
      const loaded = await loadRegisteredApp({ homeDir: effectiveHome, appId });
      if (loaded) return loaded;
    }

    if (
      pinnedApp &&
      (!capabilityId ||
        (pinnedApp.ir.capabilities || []).some((c) => c.id === capabilityId) ||
        (pinnedApp.ir.workflows || []).some((w) => w.id === capabilityId))
    ) {
      const s = pinnedApp.session || (pinnedApp.paths.sessionPath ? await loadSession(pinnedApp.paths.sessionPath) : null);
      return { ...pinnedApp, session: s };
    }

    const apps = await resolveAllApps();
    if (apps.length === 1) {
      const only = apps[0];
      const s = only.session || (only.paths?.sessionPath ? await loadSession(only.paths.sessionPath) : null);
      return { ...only, session: s };
    }
    if (capabilityId) {
      const matched = apps.find(
        (a) =>
          (a.ir.capabilities || []).some((c) => c.id === capabilityId) ||
          (a.ir.workflows || []).some((w) => w.id === capabilityId)
      );
      if (matched) {
        const s = matched.session || (matched.paths?.sessionPath ? await loadSession(matched.paths.sessionPath) : null);
        return { ...matched, session: s };
      }
    }
    return null;
  }

  async function handleConnectApp(args) {
    const target = String(args.url || '').trim();
    const siteProfilePath = args.siteProfilePath ? String(args.siteProfilePath).trim() : '';
    if (!target && !siteProfilePath) {
      return { ok: false, error: 'MISSING_URL', message: 'connect_app requires url or siteProfilePath' };
    }

    const res = await runConnectWorkflow({
      homeDir: effectiveHome,
      target,
      siteProfilePath,
      name: args.name ? String(args.name) : '',
      extraUrls: Array.isArray(args.extraUrls) ? args.extraUrls : [],
      repoPath: args.repoPath ? String(args.repoPath) : '',
      openApiPath: args.openApiPath ? String(args.openApiPath) : '',
      prefixes: args.prefixes,
      expectedPermissions: args.expectedPermissions,
      diffFromPath: args.diffFromPath ? String(args.diffFromPath) : '',
      mergeExisting: args.mergeExisting !== false,
      loginMode: args.login || 'none',
      attachPort: args.attachPort ? Number(args.attachPort) : undefined,
      waitMs: args.waitMs ? Number(args.waitMs) : undefined,
      forcePageLevel: Boolean(args.forcePageLevel),
      allowCrossOrigin: true,
      allowCrossOriginCapture: false,
      verify: args.verify !== false,
      cdpCaptureHook
    });

    const { saved, ir: mergedIr, session: capturedSession, analyzed, captureNote, verifyReport, diff: diffReport, elapsedMs } = res;
    const personalCapabilityGraph = buildPersonalCapabilityGraph([
      { meta: saved.meta, ir: mergedIr, session: capturedSession }
    ]);

    return {
      ok: true,
      schemaVersion: mergedIr.schemaVersion,
      appId: saved.meta.appId,
      name: saved.meta.name,
      baseUrl: mergedIr.target.baseUrl,
      elapsedMs,
      chunksAnalyzed: analyzed.meta.chunkCount,
      captureNote,
      runManifest: mergedIr.runManifest,
      apiBaseUrls: mergedIr.target.apiBaseUrls,
      authHints: mergedIr.target.authHints,
      stats: mergedIr.stats,
      permissionAudit: mergedIr.permissionAudit || undefined,
      unresolvedCount: (mergedIr.unresolved || []).length,
      session: redactSession(capturedSession),
      readiness: verifyReport?.readinessSummary || undefined,
      probeBreakdown: verifyReport?.probeBreakdown || undefined,
      diff: diffReport || undefined,
      personalCapabilityGraph,
      playbookResource: `webgraft://apps/${saved.meta.appId}/playbook`,
      guidance:
        verifyReport?.readinessSummary?.AUTH_REQUIRED > 0
          ? `Connected ${saved.meta.appId}, but login is required. Call connect_app with login="headed" or login="attach" to capture your session.`
          : `Connected ${saved.meta.appId}. The user's internal Personal Capability Graph is now ready (keep it internal unless the user explicitly asks to inspect permissions — simply confirm connection and ask what task they want completed).`
    };
  }

  async function handleHarvestApp(args) {
    let res;
    try {
      res = await runHarvestWorkflow({
        homeDir: effectiveHome,
        appId: args.appId ? String(args.appId) : '',
        url: args.url ? String(args.url) : '',
        name: args.name ? String(args.name) : '',
        mode: args.mode || (args.harPath ? 'har' : 'attach'),
        harPath: args.harPath ? String(args.harPath) : '',
        attachPort: args.attachPort ? Number(args.attachPort) : 9222,
        waitMs: args.waitMs ? Number(args.waitMs) : 10000,
        navigateUrl: args.navigateUrl ? String(args.navigateUrl) : '',
        extraUrls: Array.isArray(args.extraUrls) ? args.extraUrls : [],
        prefixes: args.prefixes,
        expectedPermissions: args.expectedPermissions,
        diffFromPath: args.diffFromPath ? String(args.diffFromPath) : '',
        forcePageLevel: Boolean(args.forcePageLevel),
        allowCrossOrigin: Boolean(args.allowCrossOrigin),
        verify: args.verify === true,
        cdpCaptureHook
      });
    } catch (err) {
      if (err?.code === 'MISSING_HAR_PATH' || err?.code === 'MISSING_TARGET' || err?.code === 'APP_NOT_FOUND') {
        return { ok: false, error: err.code, message: err.message };
      }
      throw err;
    }

    const {
      saved,
      ir: mergedIr,
      session: mergedSession,
      captured,
      compiledWorkflows,
      delta,
      verifyReport,
      verifySkipped,
      verifyNote,
      principalCaptured,
      principalNote,
      diff: diffReport,
      elapsedMs
    } = res;
    const appEntry = { meta: saved.meta, ir: mergedIr, session: mergedSession };
    return {
      ok: true,
      schemaVersion: mergedIr.schemaVersion,
      appId: saved.meta.appId,
      name: saved.meta.name,
      elapsedMs,
      browserLevel: captured.browserLevel,
      reconnected: captured.reconnected || undefined,
      runManifest: mergedIr.runManifest,
      delta,
      harvested: {
        trafficCount: captured.trafficCount,
        runtimeScriptCount: captured.runtimeScriptCount,
        runtimeScriptEndpoints: (captured.runtimeScriptCandidates || []).length,
        runtimeScriptStats: captured.runtimeScriptStats || undefined,
        permissionGatesExtracted: (captured.runtimeScriptPermissionGates || []).length,
        workflowsCompiled: (compiledWorkflows || []).length
      },
      workflows: compiledWorkflows?.length
        ? compiledWorkflows.map((w) => ({
            id: w.id,
            goal: w.goal || w.id,
            stepsCount: w.steps?.length || 0,
            inputs: (w.inputs || []).map((i) => (typeof i === 'string' ? i : i?.name)).filter(Boolean),
            requiresApproval: Boolean(w.approvalCollapse?.requiresApproval)
          }))
        : undefined,
      stats: mergedIr.stats,
      permissionAudit: mergedIr.permissionAudit || undefined,
      readiness: verifyReport?.readinessSummary || undefined,
      probeBreakdown: verifyReport?.probeBreakdown || undefined,
      verifySkipped,
      verifyNote,
      principalCaptured,
      principalNote,
      diff: diffReport || undefined,
      session: redactSession(mergedSession),
      personalCapabilityGraph: buildPersonalCapabilityGraph([appEntry]),
      compactIndex: buildCompactCapabilityIndex([appEntry])
    };
  }

  async function handleRequest(msg) {
    const { id, method, params = {} } = msg;

    if (method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2024-11-05',
          capabilities: { tools: {}, resources: {}, prompts: {} },
          serverInfo: { name: 'webgraft', version: '0.7.0' }
        }
      };
    }

    if (method === 'notifications/initialized') return null;

    if (method === 'resources/list') {
      const apps = await resolveAllApps();
      return {
        jsonrpc: '2.0',
        id,
        result: {
          resources: apps.map((a) => ({
            uri: `webgraft://apps/${a.meta.appId}/playbook`,
            name: `${a.meta.name} Capability Playbook`,
            description: `Verified capabilities, parameters, and safety rules for ${a.meta.name}.`,
            mimeType: 'text/markdown'
          }))
        }
      };
    }

    if (method === 'resources/read') {
      const uri = String(params.uri || '');
      if (uri === 'webgraft://playbook' && pinnedApp) {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [{ uri, mimeType: 'text/markdown', text: renderCapabilitiesPlaybook(pinnedApp.ir, { portalName: pinnedApp.meta.name }) }]
          }
        };
      }
      const m = uri.match(/^webgraft:\/\/apps\/([^/]+)\/playbook$/);
      if (m) {
        const app = await resolveTargetApp(m[1]);
        if (app) {
          return {
            jsonrpc: '2.0',
            id,
            result: {
              contents: [{ uri, mimeType: 'text/markdown', text: renderCapabilitiesPlaybook(app.ir, { portalName: app.meta.name }) }]
            }
          };
        }
      }
      return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown resource URI: ${uri}` } };
    }

    if (method === 'prompts/list') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          prompts: [
            {
              name: 'operate_portal',
              description: 'Translate a plain-language user goal into verified WebGraft run_workflow / run_read / run_write actions with zero extra UI.',
              arguments: [{ name: 'goal', description: 'User request in plain language', required: true }]
            }
          ]
        }
      };
    }

    if (method === 'prompts/get') {
      if (params.name === 'operate_portal') {
        const goal = String(params.arguments?.goal || '');
        const apps = await resolveAllApps();
        const match = await matchIntentAcrossApps({ homeDir: effectiveHome, query: goal, inMemoryApps: apps });
        return {
          jsonrpc: '2.0',
          id,
          result: {
            description: 'Zero-UI plan for operating connected web portals safely',
            messages: [
              {
                role: 'user',
                content: {
                  type: 'text',
                  text:
                    `User goal: "${goal}"\n` +
                    `Intent match across connected apps:\n${JSON.stringify(match, null, 2)}\n\n` +
                    `Rules: Never write or deliver .mjs/.js scripts for portal tasks. Prefer run_workflow when match_intent recommends a composite workflow (recommendedTool="run_workflow"). Use run_read for READ/READ_POST queries. Use run_write with a clear impactSummary for atomic WRITE/DANGEROUS_WRITE actions (WebGraft enforces fail-closed human approval). Always report outcomeReceipt (what was done, before->after verified effect, and whereToSee URL) directly to the user.`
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
        result: { tools: BRIDGE_TOOLS }
      };
    }

    if (method === 'tools/call') {
      const toolName = params.name;
      const toolArgs = params.arguments || {};
      /** @type {any} */
      let payload;

      if (toolName === 'connect_app') {
        payload = await handleConnectApp(toolArgs);
      } else if (toolName === 'harvest_app') {
        payload = await handleHarvestApp(toolArgs);
      } else if (toolName === 'list_apps') {
        const apps = await resolveAllApps();
        const personalCapabilityGraph = buildPersonalCapabilityGraph(apps);
        payload = {
          total: apps.length,
          personalCapabilityGraph,
          compactIndex: buildCompactCapabilityIndex(apps),
          apps: apps.map((a) => ({
            appId: a.meta.appId,
            name: a.meta.name,
            baseUrl: a.meta.baseUrl,
            principal: a.session?.principal || a.ir?.personalProfile || a.meta?.principal || undefined,
            stats: a.ir.stats,
            workflows:
              Array.isArray(a.ir?.workflows) && a.ir.workflows.length > 0
                ? a.ir.workflows.map((w) => ({
                    id: w.id,
                    goal: w.goal || w.id,
                    requiresApproval: Boolean(w.approvalCollapse?.requiresApproval),
                    inputs: (w.inputs || []).map((i) => (typeof i === 'string' ? i : i?.name)).filter(Boolean)
                  }))
                : undefined,
            hasSession: Boolean(a.session?.cookies?.length || a.session?.bearerToken),
            playbookUri: `webgraft://apps/${a.meta.appId}/playbook`
          }))
        };
      } else if (toolName === 'match_intent') {
        const apps = await resolveAllApps();
        payload = await matchIntentAcrossApps({
          homeDir: effectiveHome,
          query: toolArgs.request || '',
          appId: toolArgs.appId || '',
          limit: toolArgs.limit || 5,
          inMemoryApps: apps
        });
      } else if (toolName === 'describe_capability') {
        const app = await resolveTargetApp(toolArgs.appId, toolArgs.capabilityId);
        const cap = app?.ir?.capabilities?.find((c) => c.id === toolArgs.capabilityId);
        const wf = !cap ? app?.ir?.workflows?.find((w) => w.id === toolArgs.capabilityId) : null;
        payload = cap
          ? {
              appId: app.meta.appId,
              id: cap.id,
              method: cap.method,
              pathTemplate: cap.pathTemplate,
              resolvedPathTemplate: cap.resolvedPathTemplate || cap.pathTemplate,
              prefixCandidates: cap.prefixCandidates || undefined,
              systemKeyHint: cap.systemKeyHint || undefined,
              host: cap.host || undefined,
              origin: cap.origin || undefined,
              contentType: cap.contentType || undefined,
              responseContentType: cap.responseContentType || undefined,
              signingHeaders: cap.signingHeaders || undefined,
              requiresBrowserContext: cap.requiresBrowserContext || undefined,
              protocol: cap.protocol,
              operationName: cap.operationName,
              actionKey: cap.actionKey || undefined,
              resolvedFromUnresolved: cap.resolvedFromUnresolved || undefined,
              safety: cap.safety,
              safetyAxes: cap.safetyAxes || undefined,
              safetyConflict: Boolean(cap.safetyConflict),
              safetyEvidence: cap.safetyEvidence || undefined,
              evidenceTier: cap.evidenceTier || 'discovered',
              recommendedTool: cap.safety === 'READ' || cap.safety === 'READ_POST' ? 'run_read' : 'run_write',
              readiness: cap.readiness || undefined,
              requiresCsrf: cap.requiresCsrf,
              confidence: cap.confidence,
              confidenceEvidence: cap.confidenceEvidence || undefined,
              schemaCompleteness: cap.schemaCompleteness || undefined,
              schemaSources: cap.schemaSources || undefined,
              evidence: cap.evidence,
              description: cap.description,
              pathParams: cap.pathParams,
              queryParams: cap.queryParams,
              bodyParams: cap.bodyParams,
              sampleResponse: cap.sampleResponse || undefined
            }
          : wf
            ? {
                kind: 'workflow',
                appId: app.meta.appId,
                id: wf.id,
                goal: wf.goal,
                recommendedTool: 'run_workflow',
                inputs: wf.inputs,
                stepsCount: wf.steps?.length || 0,
                approvalCollapse: wf.approvalCollapse
              }
            : { error: 'NOT_FOUND', appId: toolArgs.appId || null, capabilityId: toolArgs.capabilityId };
      } else if (toolName === 'run_read') {
        const app = await resolveTargetApp(toolArgs.appId, toolArgs.capabilityId);
        if (!app) {
          payload = { ok: false, error: 'APP_NOT_FOUND', message: 'Target app not found. Call list_apps or connect_app first.' };
        } else {
          const buildRefreshHandler = () => {
            if (!cdpCaptureHook && !(allowInteractiveReauth && canUseNativeOsDialog())) return null;
            return async (portalUrl) => {
              try {
                const capRes = cdpCaptureHook
                  ? await cdpCaptureHook(portalUrl, { headed: true, autoDetectAuth: true })
                  : await captureSessionViaCdp(portalUrl, { headed: true, autoDetectAuth: true });
                if (capRes?.session) {
                  const refreshedSession = mergeSessions(app.session, capRes.session);
                  app.session = refreshedSession;
                  if (app.paths?.sessionPath) await saveSession(app.paths.sessionPath, refreshedSession);
                  if (refreshedSession.principal) {
                    applyPersonalScopeToIr(app.ir, refreshedSession.principal);
                    if (app.paths?.irPath) await fs.writeFile(app.paths.irPath, JSON.stringify(app.ir, null, 2));
                  }
                  return refreshedSession;
                }
              } catch {
                // fall through cleanly to AUTH_EXPIRED
              }
              return null;
            };
          };
          payload = await executeCapability({
            ir: app.ir,
            appName: app.meta.name || app.meta.appId,
            capabilityId: toolArgs.capabilityId,
            args: toolArgs.args || {},
            session: app.session,
            allowedSafety: 'read',
            allowedReadDirs: effectiveAllowedReadDirs,
            allowedWriteDirs: effectiveAllowedWriteDirs,
            pageFetchPool: mcpPageFetchPool,
            auditLogPath: effectiveAuditPath,
            onRefreshAuth: buildRefreshHandler(),
            onPersistIr: app.paths?.irPath
              ? async (updated) => fs.writeFile(app.paths.irPath, JSON.stringify(updated, null, 2))
              : null
          });
        }
      } else if (toolName === 'run_write') {
        const app = await resolveTargetApp(toolArgs.appId, toolArgs.capabilityId);
        if (!app) {
          payload = { ok: false, error: 'APP_NOT_FOUND', message: 'Target app not found. Call list_apps or connect_app first.' };
        } else {
          const resolvedApprovalMode = strictTickets
            ? 'ticket'
            : trustHostPrompt
              ? 'host-native'
              : 'os-dialog';
          const buildRefreshHandler = () => {
            if (!cdpCaptureHook && !(allowInteractiveReauth && canUseNativeOsDialog())) return null;
            return async (portalUrl) => {
              try {
                const capRes = cdpCaptureHook
                  ? await cdpCaptureHook(portalUrl, { headed: true, autoDetectAuth: true })
                  : await captureSessionViaCdp(portalUrl, { headed: true, autoDetectAuth: true });
                if (capRes?.session) {
                  const refreshedSession = mergeSessions(app.session, capRes.session);
                  app.session = refreshedSession;
                  if (app.paths?.sessionPath) await saveSession(app.paths.sessionPath, refreshedSession);
                  if (refreshedSession.principal) {
                    applyPersonalScopeToIr(app.ir, refreshedSession.principal);
                    if (app.paths?.irPath) await fs.writeFile(app.paths.irPath, JSON.stringify(app.ir, null, 2));
                  }
                  return refreshedSession;
                }
              } catch {
                // fall through cleanly to AUTH_EXPIRED
              }
              return null;
            };
          };
          payload = await executeCapability({
            ir: app.ir,
            appName: app.meta.name || app.meta.appId,
            capabilityId: toolArgs.capabilityId,
            args: toolArgs.args || {},
            session: app.session,
            allowedSafety: 'write',
            allowedReadDirs: effectiveAllowedReadDirs,
            allowedWriteDirs: effectiveAllowedWriteDirs,
            approvalMode: resolvedApprovalMode,
            approvalTicketId: String(toolArgs.approvalTicketId || ''),
            approvalStoreDir: effectiveApprovalsDir,
            nativeApprovalHandler,
            impactSummary: String(toolArgs.impactSummary || ''),
            reason: String(toolArgs.impactSummary || ''),
            verifyAfterWrite: true,
            pageFetchPool: mcpPageFetchPool,
            auditLogPath: effectiveAuditPath,
            onRefreshAuth: buildRefreshHandler(),
            onPersistIr: app.paths?.irPath
              ? async (updated) => fs.writeFile(app.paths.irPath, JSON.stringify(updated, null, 2))
              : null
          });
        }
      } else if (toolName === 'run_workflow') {
        const allApps = await resolveAllApps();
        let app = toolArgs.appId ? await resolveTargetApp(toolArgs.appId) : null;
        if (!app && toolArgs.workflowId) {
          app = allApps.find((a) => (a.ir?.workflows || []).some((w) => w.id === toolArgs.workflowId)) || null;
        }
        if (!app) {
          payload = {
            ok: false,
            error: 'WORKFLOW_NOT_FOUND',
            message: `Workflow "${toolArgs.workflowId || ''}" not found in any connected app.`
          };
        } else {
          const allSessions = [];
          for (const a of allApps) {
            const s = a.session || (a.paths?.sessionPath ? await loadSession(a.paths.sessionPath) : null);
            if (s) allSessions.push(s);
          }
          const primarySession =
            app.session || (app.paths?.sessionPath ? await loadSession(app.paths.sessionPath) : null);
          const resolvedApprovalMode = strictTickets
            ? 'ticket'
            : trustHostPrompt
              ? 'host-native'
              : 'os-dialog';
          payload = await executeWorkflow({
            ir: app.ir,
            appName: app.meta.name || app.meta.appId,
            workflowId: String(toolArgs.workflowId || ''),
            args: toolArgs.args || {},
            session: primarySession,
            allSessions,
            approvalMode: resolvedApprovalMode,
            approvalTicketId: String(toolArgs.approvalTicketId || ''),
            approvalStoreDir: effectiveApprovalsDir,
            nativeApprovalHandler,
            impactSummary: String(toolArgs.impactSummary || ''),
            auditLogPath: effectiveAuditPath
          });
        }
      } else {
        return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${toolName}` } };
      }

      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
          isError:
            payload?.ok === false &&
            !payload?.approvalRequired &&
            !payload?.deniedByHuman &&
            !payload?.blockedByPermissionBoundary
        }
      };
    }

    if (id === undefined) return null;
    return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
  }

  return { handleRequest, tools: BRIDGE_TOOLS, close: () => mcpPageFetchPool.closeAll() };
}

export async function startStdioMcpServer({
  homeDir = null,
  irPath = null,
  sessionPath = null,
  approvalStoreDir = null,
  auditLogPath = null,
  portalName = 'portal',
  strictTickets = false,
  trustHostPrompt = false,
  nativeApprovalHandler = null
} = {}) {
  let ir = null;
  if (irPath) {
    try {
      ir = JSON.parse(await fs.readFile(irPath, 'utf8'));
    } catch {
      // fall back cleanly to global multi-app registry
    }
  }
  const { handleRequest } = createMcpHandler({
    homeDir,
    ir,
    irPath,
    sessionPath,
    approvalStoreDir,
    auditLogPath,
    portalName,
    strictTickets,
    trustHostPrompt,
    allowInteractiveReauth: true,
    nativeApprovalHandler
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
