import fs from 'node:fs/promises';
import path from 'node:path';
import readline from 'node:readline';
import { analyzeLiveUrl, analyzeLocalDirectory } from '../extract/bundle-loader.mjs';
import { findOpenApiInRepo, loadOpenApiSource } from '../extract/openapi-loader.mjs';
import { mergeCapabilities } from '../ir/schema.mjs';
import { captureSessionViaCdp, createPageFetchPool } from '../cdp/browser.mjs';
import { executeCapability, verifyReadCapabilities } from '../runtime/executor.mjs';
import { loadSession, redactSession, saveSession } from '../runtime/session-store.mjs';
import { renderCapabilitiesPlaybook } from '../runtime/playbook.mjs';
import { canUseNativeOsDialog } from '../runtime/approval.mjs';
import { applyPersonalScopeToIr, buildPersonalCapabilityGraph } from '../runtime/capability-graph.mjs';
import {
  getAppPaths,
  listRegisteredApps,
  loadRegisteredApp,
  matchIntentAcrossApps,
  resolveWebGraftHome,
  saveRegisteredApp,
  slugifyAppId
} from '../runtime/registry.mjs';
import { buildCompactCapabilityIndex } from '../runtime/intent-router.mjs';

const BRIDGE_TOOLS = [
  {
    name: 'connect_app',
    description: 'Compile and register an authorized web app / ERP into ~/.webgraft/apps/ via JS bundle AST (+ optional repo/OpenAPI & auto-login capture).',
    inputSchema: {
      type: 'object',
      required: ['url'],
      properties: {
        url: { type: 'string', description: 'Portal URL or local dist/ path' },
        extraUrls: { type: 'array', items: { type: 'string' }, description: 'Optional extra entry URLs (e.g. separate OSS login origin or sub-app)' },
        name: { type: 'string', description: 'Short app ID (e.g. acme-erp)' },
        repoPath: { type: 'string' },
        openApiPath: { type: 'string' },
        login: { type: 'string', enum: ['none', 'auto', 'headed', 'attach'] },
        attachPort: { type: 'number' },
        waitMs: { type: 'number', description: 'Capture window in ms when harvesting business-page traffic via attach/headed' },
        mergeExisting: { type: 'boolean', description: 'Preserve and merge previously captured runtime endpoints (default true)' },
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
  cdpCaptureHook = null // optional hook for fast automated tests
} = {}) {
  const effectiveHome = homeDir ? path.resolve(homeDir) : resolveWebGraftHome();
  const effectiveApprovalsDir = approvalStoreDir || path.join(effectiveHome, 'approvals');
  const effectiveAuditPath = auditLogPath || path.join(effectiveHome, 'audit.jsonl');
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

    if (pinnedApp && (!capabilityId || (pinnedApp.ir.capabilities || []).some((c) => c.id === capabilityId))) {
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
      const matched = apps.find((a) => (a.ir.capabilities || []).some((c) => c.id === capabilityId));
      if (matched) {
        const s = matched.session || (matched.paths?.sessionPath ? await loadSession(matched.paths.sessionPath) : null);
        return { ...matched, session: s };
      }
    }
    return null;
  }

  async function handleConnectApp(args) {
    const target = String(args.url || '').trim();
    if (!target) return { ok: false, error: 'MISSING_URL', message: 'connect_app requires url' };

    const isUrl = /^https?:\/\//i.test(target);
    const appId = slugifyAppId(args.name || target);
    const paths = getAppPaths(effectiveHome, appId);
    const existingApp = args.mergeExisting === false ? null : await loadRegisteredApp({ homeDir: effectiveHome, appId });
    const t0 = performance.now();

    const bundleRes = isUrl
      ? await analyzeLiveUrl(target, { maxChunks: 100, allowCrossOrigin: true })
      : await analyzeLocalDirectory(target, { evidenceTag: 'bundle' });

    const allCandidates = [...bundleRes.capabilities];
    const allUnresolved = [...(bundleRes.unresolved || [])];
    const allPrefixHints = [...(bundleRes.prefixHints || [])];
    const apiBaseUrls = new Set(bundleRes.baseUrls || []);
    const existingResolvedPrefixes = existingApp?.ir?.target?.resolvedPrefixes
      ? { ...existingApp.ir.target.resolvedPrefixes }
      : undefined;

    if (existingApp?.ir?.capabilities?.length) {
      for (const prevCap of existingApp.ir.capabilities) {
        if ((prevCap.evidence || []).includes('runtime') || prevCap.resolvedFromUnresolved) {
          allCandidates.push({ ...prevCap, url: prevCap.pathTemplate });
        }
      }
      if (existingApp.ir.unresolved?.length) {
        allUnresolved.push(...existingApp.ir.unresolved);
      }
      for (const b of existingApp.ir.target?.apiBaseUrls || []) apiBaseUrls.add(b);
    }
    const staticAuthHeaders = new Set(bundleRes.staticAuthHints?.detectedHeaders || []);
    const staticTokenKeys = new Set(bundleRes.staticAuthHints?.detectedTokenKeys || []);
    let usesCredentials = Boolean(bundleRes.staticAuthHints?.usesCredentials);

    if (Array.isArray(args.extraUrls)) {
      for (const extraTarget of args.extraUrls) {
        const extraStr = String(extraTarget || '').trim();
        if (!extraStr) continue;
        const extraIsUrl = /^https?:\/\//i.test(extraStr);
        const extraRes = extraIsUrl
          ? await analyzeLiveUrl(extraStr, { maxChunks: 100, allowCrossOrigin: true })
          : await analyzeLocalDirectory(extraStr, { evidenceTag: 'bundle' });
        const extraOrigin = extraIsUrl ? extraRes.baseUrl : '';
        for (const c of extraRes.capabilities || []) {
          allCandidates.push(
            extraOrigin && extraOrigin !== bundleRes.baseUrl && !c.origin ? { ...c, origin: extraOrigin } : c
          );
        }
        allUnresolved.push(...(extraRes.unresolved || []));
        allPrefixHints.push(...(extraRes.prefixHints || []));
        for (const b of extraRes.baseUrls || []) apiBaseUrls.add(b);
        if (extraOrigin && extraOrigin !== bundleRes.baseUrl) apiBaseUrls.add(extraOrigin);
        for (const h of extraRes.staticAuthHints?.detectedHeaders || []) staticAuthHeaders.add(h);
        for (const k of extraRes.staticAuthHints?.detectedTokenKeys || []) staticTokenKeys.add(k);
        if (extraRes.staticAuthHints?.usesCredentials) usesCredentials = true;
      }
    }

    if (args.repoPath) {
      const repoRes = await analyzeLocalDirectory(path.resolve(String(args.repoPath)), { evidenceTag: 'repo' });
      allCandidates.push(...repoRes.capabilities);
      allUnresolved.push(...(repoRes.unresolved || []));
      allPrefixHints.push(...(repoRes.prefixHints || []));
      for (const b of repoRes.baseUrls || []) apiBaseUrls.add(b);
      for (const h of repoRes.staticAuthHints?.detectedHeaders || []) staticAuthHeaders.add(h);
      for (const k of repoRes.staticAuthHints?.detectedTokenKeys || []) staticTokenKeys.add(k);
      if (repoRes.staticAuthHints?.usesCredentials) usesCredentials = true;
      const autoOa = await findOpenApiInRepo(path.resolve(String(args.repoPath)));
      allCandidates.push(...autoOa.capabilities);
      for (const b of autoOa.baseUrls || []) apiBaseUrls.add(b);
    }
    if (args.openApiPath) {
      const oaRes = await loadOpenApiSource(String(args.openApiPath));
      allCandidates.push(...oaRes.capabilities);
      for (const b of oaRes.baseUrls || []) apiBaseUrls.add(b);
    }

    const staticAuthHints = {
      detectedHeaders: [...staticAuthHeaders],
      usesCredentials,
      detectedTokenKeys: [...staticTokenKeys]
    };

    let capturedSession = await loadSession(paths.sessionPath);
    const loginMode = args.login || 'none';

    async function runCapture(opts) {
      const enrichedOpts = {
        ...opts,
        apiBaseUrls: [...apiBaseUrls],
        tokenKeys: staticAuthHints.detectedTokenKeys,
        staticAuthHeaders: staticAuthHints.detectedHeaders
      };
      const cap = cdpCaptureHook
        ? await cdpCaptureHook(target, enrichedOpts)
        : await captureSessionViaCdp(target, enrichedOpts);
      // Freshly observed principal replaces old user identity (prevents role bleed on account switch);
      // preserve previous principal only when an incremental capture didn't hit the user/home endpoint.
      capturedSession = cap.session
        ? {
            ...(capturedSession || {}),
            ...cap.session,
            cookies: cap.session.cookies?.length ? cap.session.cookies : capturedSession?.cookies || [],
            csrfToken: cap.session.csrfToken || capturedSession?.csrfToken || '',
            bearerToken: cap.session.bearerToken || capturedSession?.bearerToken || '',
            principal: cap.session.principal || capturedSession?.principal || undefined
          }
        : capturedSession;
      allCandidates.push(...(cap.runtimeCandidates || []));
      allCandidates.push(...(cap.runtimeScriptCandidates || []));
      allUnresolved.push(...(cap.runtimeScriptUnresolved || []));
      allPrefixHints.push(...(cap.runtimeScriptPrefixHints || []));
      for (const b of cap.runtimeScriptBaseUrls || []) apiBaseUrls.add(b);
      return cap;
    }

    if (isUrl && (loginMode === 'headed' || loginMode === 'attach')) {
      await runCapture({
        headed: loginMode === 'headed',
        autoDetectAuth: loginMode === 'headed',
        attachPort: loginMode === 'attach' ? Number(args.attachPort || 9222) : undefined,
        waitMs: args.waitMs ? Number(args.waitMs) : undefined
      });
    }

    let mergedIr = mergeCapabilities(allCandidates, {
      baseUrl: isUrl ? bundleRes.baseUrl : '',
      apiBaseUrls: [...apiBaseUrls],
      unresolved: allUnresolved,
      prefixHints: allPrefixHints,
      resolvedPrefixes: existingResolvedPrefixes,
      staticAuthHints,
      session: capturedSession,
      bundleHash: bundleRes.bundleHash,
      chunkCount: bundleRes.chunkCount,
      repoPath: args.repoPath ? path.resolve(String(args.repoPath)) : undefined
    });

    let verifyReport = null;
    if (isUrl && args.verify !== false) {
      verifyReport = await verifyReadCapabilities({ ir: mergedIr, session: capturedSession });
      // Auto-auth flow: if login="auto" and portal returned AUTH_REQUIRED, pop headed login window with auto-close!
      if (loginMode === 'auto' && verifyReport.readinessSummary.AUTH_REQUIRED > 0) {
        await runCapture({ headed: true, autoDetectAuth: true });
        mergedIr = mergeCapabilities(allCandidates, {
          baseUrl: bundleRes.baseUrl,
          apiBaseUrls: [...apiBaseUrls],
          unresolved: allUnresolved,
          prefixHints: allPrefixHints,
          resolvedPrefixes: existingResolvedPrefixes,
          staticAuthHints,
          session: capturedSession,
          bundleHash: bundleRes.bundleHash,
          chunkCount: bundleRes.chunkCount,
          repoPath: args.repoPath ? path.resolve(String(args.repoPath)) : undefined
        });
        verifyReport = await verifyReadCapabilities({ ir: mergedIr, session: capturedSession });
      }
    }

    const saved = await saveRegisteredApp({
      homeDir: effectiveHome,
      appId,
      name: args.name || appId,
      ir: mergedIr,
      session: capturedSession
    });

    const personalCapabilityGraph = buildPersonalCapabilityGraph([
      { meta: saved.meta, ir: mergedIr, session: capturedSession }
    ]);

    return {
      ok: true,
      appId: saved.meta.appId,
      name: saved.meta.name,
      baseUrl: mergedIr.target.baseUrl,
      elapsedMs: Math.round(performance.now() - t0),
      chunksAnalyzed: bundleRes.chunkCount,
      apiBaseUrls: mergedIr.target.apiBaseUrls,
      authHints: mergedIr.target.authHints,
      stats: mergedIr.stats,
      unresolvedCount: (mergedIr.unresolved || []).length,
      session: redactSession(capturedSession),
      readiness: verifyReport?.readinessSummary || undefined,
      personalCapabilityGraph,
      playbookResource: `webgraft://apps/${saved.meta.appId}/playbook`,
      guidance:
        verifyReport?.readinessSummary?.AUTH_REQUIRED > 0
          ? `Connected ${saved.meta.appId}, but login is required. Call connect_app with login="headed" or login="attach" to capture your session.`
          : `Connected ${saved.meta.appId}. The user's internal Personal Capability Graph is now ready (keep it internal unless the user explicitly asks to inspect permissions — simply confirm connection and ask what task they want completed).`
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
          serverInfo: { name: 'webgraft', version: '0.5.0' }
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
              description: 'Translate a plain-language user goal into verified WebGraft run_read / run_write actions with zero extra UI.',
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
                    `Rules: Never write or deliver .mjs/.js scripts for portal tasks. Use run_read for READ/READ_POST queries. Use run_write with a clear impactSummary for WRITE/DANGEROUS_WRITE actions (WebGraft enforces fail-closed human approval). Always report outcomeReceipt (what was done, before->after verified effect, and whereToSee URL) directly to the user.`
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
      let payload;

      if (toolName === 'connect_app') {
        payload = await handleConnectApp(toolArgs);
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
        payload = cap
          ? {
              appId: app.meta.appId,
              id: cap.id,
              method: cap.method,
              pathTemplate: cap.pathTemplate,
              origin: cap.origin || undefined,
              contentType: cap.contentType || undefined,
              responseContentType: cap.responseContentType || undefined,
              signingHeaders: cap.signingHeaders || undefined,
              requiresBrowserContext: cap.requiresBrowserContext || undefined,
              protocol: cap.protocol,
              operationName: cap.operationName,
              resolvedFromUnresolved: cap.resolvedFromUnresolved || undefined,
              safety: cap.safety,
              safetyConflict: Boolean(cap.safetyConflict),
              safetyEvidence: cap.safetyEvidence || undefined,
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
              bodyParams: cap.bodyParams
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
                  if (app.paths?.sessionPath) await saveSession(app.paths.sessionPath, capRes.session);
                  if (capRes.session.principal) {
                    applyPersonalScopeToIr(app.ir, capRes.session.principal);
                    if (app.paths?.irPath) await fs.writeFile(app.paths.irPath, JSON.stringify(app.ir, null, 2));
                  }
                  return capRes.session;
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
                  if (app.paths?.sessionPath) await saveSession(app.paths.sessionPath, capRes.session);
                  if (capRes.session.principal) {
                    applyPersonalScopeToIr(app.ir, capRes.session.principal);
                    if (app.paths?.irPath) await fs.writeFile(app.paths.irPath, JSON.stringify(app.ir, null, 2));
                  }
                  return capRes.session;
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
