/**
 * Shared Core Discovery & Capture Workflows (Single Source of Truth for CLI & MCP).
 * Centralizes multi-host site profiles, static bundle/repo/OpenAPI analysis,
 * live CDP capture, offline HAR 1.2 import, session/principal merging,
 * read-probe verification, permission auditing, runManifest.elapsedMs, and diffing.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { analyzeLiveUrl, analyzeLocalDirectory, analyzeSiteProfile } from '../extract/bundle-loader.mjs';
import { findOpenApiInRepo, loadOpenApiSource } from '../extract/openapi-loader.mjs';
import { mergeCapabilities } from '../ir/schema.mjs';
import { captureSessionViaCdp } from '../cdp/browser.mjs';
import { compileWorkflowFromHar } from '../extract/workflow-compiler.mjs';
import { importHarFile } from '../runtime/har-importer.mjs';
import { verifyReadCapabilities } from '../runtime/executor.mjs';
import { loadSession, mergeSessions, redactSession } from '../runtime/session-store.mjs';
import { renderCapabilitiesPlaybook } from '../runtime/playbook.mjs';
import { applyPersonalScopeToIr } from '../runtime/capability-graph.mjs';
import { diffCapabilityGraphs } from '../runtime/diff.mjs';
import { getAppPaths, loadRegisteredApp, saveRegisteredApp, slugifyAppId } from '../runtime/registry.mjs';

export function extractStaticHeadersFromAuthHints(authHints) {
  if (!authHints || typeof authHints !== 'object') return [];
  const raw = [
    ...(Array.isArray(authHints.detectedHeaders) ? authHints.detectedHeaders : []),
    ...(Array.isArray(authHints.detectedStaticSchemes) ? authHints.detectedStaticSchemes : []),
    ...(Array.isArray(authHints.headerNames) ? authHints.headerNames : [])
  ];
  return [
    ...new Set(
      raw
        .map((h) => String(h || '').trim().toLowerCase())
        .filter((h) => h && h !== 'cookie' && h !== 'bearer' && h !== 'csrf')
    )
  ];
}

export const OFFLINE_HAR_VERIFY_NOTE =
  'Offline HAR import does not probe live endpoints (readiness reflects HAR-observed 2xx/403 only). Pass --verify (or verify=true) to probe remaining READ endpoints for authenticated_reachable.';
export const MISSING_HAR_PRINCIPAL_NOTE =
  'No user principal/identity payload was found in HAR response bodies. To capture principal (username, roles, menus, systems), enable DevTools Network "Preserve log", refresh the portal home/bootstrap page (e.g. /api/v1/home or /me), and export via "Save all as HAR with content".';
export const IDLE_ATTACH_CAPTURE_NOTE =
  'Attached to an already-loaded tab with 0 new XHR/Fetch requests during the wait window (cookies/session were still captured). Pass --navigate <url> or run `webgraft harvest <appId> --attach` while browsing pages to collect runtime traffic.';

/**
 * Parse prefix mappings from either "k=v,k2=v2" string or plain { k: v } object.
 * @param {string | Record<string, string> | null | undefined} raw
 * @returns {Record<string, string>}
 */
export function parsePrefixMappings(raw) {
  /** @type {Record<string, string>} */
  const out = {};
  if (!raw) return out;
  if (typeof raw === 'object' && !Array.isArray(raw)) {
    for (const [k, v] of Object.entries(raw)) {
      const ck = String(k || '').trim();
      const cv = String(v || '').trim();
      if (ck && cv) out[ck] = cv;
    }
    return out;
  }
  if (typeof raw === 'string') {
    for (const part of raw.split(',')) {
      const eq = part.indexOf('=');
      if (eq <= 0) continue;
      const k = part.slice(0, eq).trim();
      const v = part.slice(eq + 1).trim();
      if (k && v) out[k] = v;
    }
  }
  return out;
}

/**
 * Normalize expected permission codes from an array or local file path (JSON array/object or newline/comma list).
 * @param {string[] | string | null | undefined} input
 * @returns {Promise<string[] | undefined>}
 */
export async function loadExpectedPermissionCodes(input) {
  if (!input) return undefined;
  if (Array.isArray(input)) {
    const cleaned = input.map((x) => String(x || '').trim()).filter(Boolean);
    return cleaned.length > 0 ? cleaned : undefined;
  }
  if (typeof input !== 'string' || !input.trim()) return undefined;
  const raw = await fs.readFile(path.resolve(input.trim()), 'utf8');
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) return parsed.map((x) => String(x || '').trim()).filter(Boolean);
    if (Array.isArray(parsed?.permissions)) return parsed.permissions.map((x) => String(x || '').trim()).filter(Boolean);
    if (Array.isArray(parsed?.codes)) return parsed.codes.map((x) => String(x || '').trim()).filter(Boolean);
    if (Array.isArray(parsed?.keys)) return parsed.keys.map((x) => String(x || '').trim()).filter(Boolean);
  } catch {
    // plain newline/comma separated list
  }
  const list = raw
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  return list.length > 0 ? list : undefined;
}

/**
 * Load a previous IR JSON snapshot and compute a manifest-aware diff against `nextIr`.
 * @param {string | null | undefined} diffFromPath
 * @param {any} nextIr
 */
export async function computeOptionalDiff(diffFromPath, nextIr) {
  if (!diffFromPath || typeof diffFromPath !== 'string' || !diffFromPath.trim()) return undefined;
  const prevIr = JSON.parse(await fs.readFile(path.resolve(diffFromPath.trim()), 'utf8'));
  return diffCapabilityGraphs(prevIr, nextIr);
}

/**
 * Merge live CDP or HAR capture results into a mutable analysis accumulator.
 * @param {{ allCandidates: any[], meta: any }} analyzed
 * @param {any} captured
 */
export function mergeCapturedIntoAnalysis(analyzed, captured) {
  if (!captured) return;
  analyzed.allCandidates.push(...(captured.runtimeCandidates || []));
  analyzed.allCandidates.push(...(captured.runtimeScriptCandidates || []));
  if (captured.runtimeScriptUnresolved?.length) {
    analyzed.meta.unresolved = [...(analyzed.meta.unresolved || []), ...captured.runtimeScriptUnresolved];
  }
  if (captured.runtimeScriptPermissionGates?.length) {
    analyzed.meta.permissionGates = [...(analyzed.meta.permissionGates || []), ...captured.runtimeScriptPermissionGates];
  }
  if (captured.runtimeScriptPrefixHints?.length) {
    analyzed.meta.prefixHints = [...(analyzed.meta.prefixHints || []), ...captured.runtimeScriptPrefixHints];
  }
  if (captured.runtimeScriptBaseUrls?.length) {
    analyzed.meta.apiBaseUrls = [...new Set([...(analyzed.meta.apiBaseUrls || []), ...captured.runtimeScriptBaseUrls])];
  }
}

function normalizeExtraUrls(extraUrls) {
  if (!extraUrls) return [];
  if (Array.isArray(extraUrls)) return extraUrls.map((s) => String(s || '').trim()).filter(Boolean);
  if (typeof extraUrls === 'string') {
    return extraUrls
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return [];
}

/**
 * Run the shared static analysis pipeline (single URL / local dist / multi-host --site + extraUrls + repo + OpenAPI).
 * @param {Record<string, any>} [opts]
 */
export async function runStaticAnalysisPipeline({
  target = '',
  siteProfilePath = '',
  extraUrls = [],
  repoPath = '',
  openApiPath = '',
  baseUrl = '',
  prefixes = null,
  expectedPermissions = null,
  maxChunks = 100,
  allowCrossOrigin = undefined
} = {}) {
  const cleanTarget = String(target || '').trim();
  const absSitePath = siteProfilePath ? path.resolve(String(siteProfilePath)) : '';
  if (!cleanTarget && !absSitePath) {
    throw new Error('Static analysis requires target (<url-or-dist-dir>) or siteProfilePath');
  }

  let siteProfile = null;
  let isUrl = false;
  let bundleRes;
  if (absSitePath) {
    siteProfile = JSON.parse(await fs.readFile(absSitePath, 'utf8'));
    isUrl = true;
    bundleRes = await analyzeSiteProfile(siteProfile, {
      maxChunks,
      allowCrossOrigin: true,
      profileDir: path.dirname(absSitePath)
    });
  } else {
    isUrl = /^https?:\/\//i.test(cleanTarget);
    bundleRes = isUrl
      ? await analyzeLiveUrl(cleanTarget, { maxChunks, allowCrossOrigin })
      : await analyzeLocalDirectory(cleanTarget, { evidenceTag: 'bundle' });
  }

  const allCandidates = [...bundleRes.capabilities];
  const allUnresolved = [...(bundleRes.unresolved || [])];
  const allPermissionGates = [...(bundleRes.permissionGates || [])];
  const allPrefixHints = [...(bundleRes.prefixHints || [])];
  const apiBaseUrls = new Set(bundleRes.baseUrls || []);
  const staticAuthHeaders = new Set(bundleRes.staticAuthHints?.detectedHeaders || []);
  const staticTokenKeys = new Set(bundleRes.staticAuthHints?.detectedTokenKeys || []);
  let usesCredentials = Boolean(bundleRes.staticAuthHints?.usesCredentials);
  let totalChunks = bundleRes.chunkCount || 0;
  const chunkHashes = { ...(bundleRes.chunkHashes || {}) };
  let resolvedRepoPath;

  for (const extraTarget of normalizeExtraUrls(extraUrls)) {
    const extraIsUrl = /^https?:\/\//i.test(extraTarget);
    const extraRes = extraIsUrl
      ? await analyzeLiveUrl(extraTarget, { maxChunks, allowCrossOrigin: true })
      : await analyzeLocalDirectory(extraTarget, { evidenceTag: 'bundle' });
    const extraOrigin = extraIsUrl ? extraRes.baseUrl : '';
    for (const c of extraRes.capabilities || []) {
      allCandidates.push(
        extraOrigin && extraOrigin !== bundleRes.baseUrl && !c.origin ? { ...c, origin: extraOrigin } : c
      );
    }
    allUnresolved.push(...(extraRes.unresolved || []));
    allPermissionGates.push(...(extraRes.permissionGates || []));
    allPrefixHints.push(...(extraRes.prefixHints || []));
    for (const b of extraRes.baseUrls || []) apiBaseUrls.add(b);
    if (extraOrigin && extraOrigin !== bundleRes.baseUrl) apiBaseUrls.add(extraOrigin);
    for (const h of extraRes.staticAuthHints?.detectedHeaders || []) staticAuthHeaders.add(h);
    for (const k of extraRes.staticAuthHints?.detectedTokenKeys || []) staticTokenKeys.add(k);
    if (extraRes.staticAuthHints?.usesCredentials) usesCredentials = true;
    Object.assign(chunkHashes, extraRes.chunkHashes || {});
    totalChunks += extraRes.chunkCount || 0;
  }

  if (repoPath) {
    resolvedRepoPath = path.resolve(String(repoPath));
    const repoRes = await analyzeLocalDirectory(resolvedRepoPath, { evidenceTag: 'repo' });
    allCandidates.push(...repoRes.capabilities);
    allUnresolved.push(...(repoRes.unresolved || []));
    allPermissionGates.push(...(repoRes.permissionGates || []));
    allPrefixHints.push(...(repoRes.prefixHints || []));
    for (const b of repoRes.baseUrls || []) apiBaseUrls.add(b);
    for (const h of repoRes.staticAuthHints?.detectedHeaders || []) staticAuthHeaders.add(h);
    for (const k of repoRes.staticAuthHints?.detectedTokenKeys || []) staticTokenKeys.add(k);
    if (repoRes.staticAuthHints?.usesCredentials) usesCredentials = true;
    Object.assign(chunkHashes, repoRes.chunkHashes || {});
    const autoOpenApi = await findOpenApiInRepo(resolvedRepoPath);
    allCandidates.push(...autoOpenApi.capabilities);
    for (const b of autoOpenApi.baseUrls || []) apiBaseUrls.add(b);
  }

  if (openApiPath) {
    const oaRes = await loadOpenApiSource(String(openApiPath));
    allCandidates.push(...oaRes.capabilities);
    for (const b of oaRes.baseUrls || []) apiBaseUrls.add(b);
  }

  const explicitPerms = await loadExpectedPermissionCodes(expectedPermissions);
  const expectedPermissionCodes = explicitPerms || bundleRes.expectedPermissionCodes;
  const mergedResolvedPrefixes = {
    ...(bundleRes.resolvedPrefixes || {}),
    ...parsePrefixMappings(prefixes)
  };

  return {
    isUrl,
    siteProfile,
    bundleRes,
    allCandidates,
    meta: {
      baseUrl: isUrl ? bundleRes.baseUrl : String(baseUrl || ''),
      apiBaseUrls: [...apiBaseUrls],
      unresolved: allUnresolved,
      permissionGates: allPermissionGates,
      expectedPermissionCodes,
      prefixHints: allPrefixHints,
      staticAuthHints: {
        detectedHeaders: [...staticAuthHeaders],
        usesCredentials,
        detectedTokenKeys: [...staticTokenKeys]
      },
      bundleHash: bundleRes.bundleHash,
      chunkHashes,
      chunkCount: totalChunks,
      hosts: bundleRes.hosts || undefined,
      resolvedPrefixes: Object.keys(mergedResolvedPrefixes).length > 0 ? mergedResolvedPrefixes : undefined,
      repoPath: resolvedRepoPath
    }
  };
}

/**
 * Shared Cold Static Analyze Workflow (`webgraft analyze`).
 * @param {Record<string, any>} [opts]
 */
export async function runAnalyzeWorkflow({
  target = '',
  siteProfilePath = '',
  extraUrls = [],
  repoPath = '',
  openApiPath = '',
  baseUrl = '',
  prefixes = null,
  expectedPermissions = null,
  maxChunks = 100,
  allowCrossOrigin = undefined,
  diffFromPath = '',
  outPath = '',
  playbookPath = '',
  portalName = ''
} = {}) {
  const t0 = performance.now();
  const analyzed = await runStaticAnalysisPipeline({
    target,
    siteProfilePath,
    extraUrls,
    repoPath,
    openApiPath,
    baseUrl,
    prefixes,
    expectedPermissions,
    maxChunks,
    allowCrossOrigin
  });

  const ir = mergeCapabilities(analyzed.allCandidates, {
    ...analyzed.meta,
    session: null,
    authReason:
      'Cold static analysis (`webgraft analyze`) does not capture browser authentication. This does NOT imply the target has no auth.'
  });
  const elapsedMs = Math.round(performance.now() - t0);
  if (ir.runManifest) ir.runManifest.elapsedMs = elapsedMs;

  if (outPath) {
    const absOut = path.resolve(String(outPath));
    const absPlaybook = path.resolve(path.dirname(absOut), String(playbookPath || 'CAPABILITIES.md'));
    const md = renderCapabilitiesPlaybook(ir, { portalName: String(portalName || analyzed.siteProfile?.name || 'portal') });
    await fs.writeFile(absOut, JSON.stringify(ir, null, 2), 'utf8');
    await fs.writeFile(absPlaybook, md, 'utf8');
  }

  const diff = await computeOptionalDiff(diffFromPath, ir);
  return { ir, analyzed, elapsedMs, diff };
}

/**
 * Shared Connect Workflow (powers both CLI `webgraft connect` and MCP `connect_app`).
 * @param {Record<string, any>} [opts]
 */
export async function runConnectWorkflow({
  homeDir = '',
  target = '',
  siteProfilePath = '',
  name = '',
  extraUrls = [],
  repoPath = '',
  openApiPath = '',
  baseUrl = '',
  prefixes = null,
  expectedPermissions = null,
  diffFromPath = '',
  mergeExisting = true,
  loginMode = 'none', // 'none' | 'auto' | 'headed' | 'attach'
  attachPort = undefined,
  browserUrl = '',
  waitMs = undefined,
  forcePageLevel = false,
  allowCrossOrigin = undefined,
  allowCrossOriginCapture = false,
  verify = true,
  maxChunks = 100,
  cdpCaptureHook = null
} = {}) {
  const t0 = performance.now();
  const analyzed = await runStaticAnalysisPipeline({
    target,
    siteProfilePath,
    extraUrls,
    repoPath,
    openApiPath,
    baseUrl,
    prefixes,
    expectedPermissions,
    maxChunks,
    allowCrossOrigin
  });

  const cleanTarget = String(target || '').trim();
  const effectiveTarget = cleanTarget || analyzed.meta.baseUrl || analyzed.siteProfile?.name || 'site';
  const appId = slugifyAppId(name ? String(name) : analyzed.siteProfile?.name || effectiveTarget);
  const paths = getAppPaths(homeDir, appId);
  const existingApp = mergeExisting === false ? null : await loadRegisteredApp({ homeDir, appId });

  if (existingApp?.ir?.capabilities?.length) {
    for (const prevCap of existingApp.ir.capabilities) {
      if ((prevCap.evidence || []).includes('runtime') || (prevCap.evidence || []).includes('har') || prevCap.resolvedFromUnresolved) {
        analyzed.allCandidates.push({ ...prevCap, url: prevCap.pathTemplate });
      }
    }
    if (existingApp.ir.unresolved?.length) {
      analyzed.meta.unresolved = [...(analyzed.meta.unresolved || []), ...existingApp.ir.unresolved];
    }
    if (existingApp.ir.permissionGates?.length) {
      analyzed.meta.permissionGates = [...(analyzed.meta.permissionGates || []), ...existingApp.ir.permissionGates];
    }
    if (existingApp.ir.target?.resolvedPrefixes) {
      analyzed.meta.resolvedPrefixes = {
        ...existingApp.ir.target.resolvedPrefixes,
        ...(analyzed.meta.resolvedPrefixes || {})
      };
    }
    if (existingApp.ir.target?.apiBaseUrls?.length) {
      analyzed.meta.apiBaseUrls = [...new Set([...(analyzed.meta.apiBaseUrls || []), ...existingApp.ir.target.apiBaseUrls])];
    }
    if (
      existingApp.ir.runManifest?.chunkHashes &&
      (!analyzed.meta.chunkHashes || Object.keys(analyzed.meta.chunkHashes).length === 0)
    ) {
      analyzed.meta.chunkHashes = { ...existingApp.ir.runManifest.chunkHashes };
    }
  }
  if (existingApp?.ir?.workflows?.length) {
    analyzed.meta.workflows = [...(analyzed.meta.workflows || []), ...existingApp.ir.workflows];
  }

  let session = existingApp?.session || (mergeExisting === false ? null : await loadSession(paths.sessionPath));
  /** @type {any} */
  let captured = null;
  const captureTargetUrl = /^https?:\/\//i.test(cleanTarget) ? cleanTarget : analyzed.meta.baseUrl;

  async function runCapture(opts) {
    const enrichedOpts = {
      ...opts,
      apiBaseUrls: analyzed.meta.apiBaseUrls,
      tokenKeys: analyzed.meta.staticAuthHints?.detectedTokenKeys,
      staticAuthHeaders: analyzed.meta.staticAuthHints?.detectedHeaders
    };
    const cap = cdpCaptureHook
      ? await cdpCaptureHook(captureTargetUrl, enrichedOpts)
      : await captureSessionViaCdp(captureTargetUrl, enrichedOpts);
    session = mergeSessions(session, cap.session);
    mergeCapturedIntoAnalysis(analyzed, cap);
    captured = cap;
    return cap;
  }

  if (analyzed.isUrl && captureTargetUrl && (loginMode === 'headed' || loginMode === 'attach')) {
    await runCapture({
      headed: loginMode === 'headed',
      autoDetectAuth: loginMode === 'headed',
      attachPort: loginMode === 'attach' ? normalizeWorkflowAttachPort(attachPort, browserUrl) : undefined,
      browserUrl: loginMode === 'attach' ? String(browserUrl || '') : '',
      waitMs: waitMs ? Number(waitMs) : undefined,
      forcePageLevel: Boolean(forcePageLevel),
      allowCrossOrigin: Boolean(allowCrossOriginCapture)
    });
  }

  let ir = mergeCapabilities(analyzed.allCandidates, { ...analyzed.meta, session });
  if (session?.principal) {
    applyPersonalScopeToIr(ir, session.principal);
  } else if (existingApp?.ir?.personalProfile && !ir.personalProfile) {
    ir.personalProfile = existingApp.ir.personalProfile;
  }

  let verifyReport = null;
  if (analyzed.isUrl && verify !== false) {
    verifyReport = await verifyReadCapabilities({ ir, session });
    if (loginMode === 'auto' && verifyReport.readinessSummary.AUTH_REQUIRED > 0 && captureTargetUrl) {
      await runCapture({
        headed: true,
        autoDetectAuth: true,
        waitMs: waitMs ? Number(waitMs) : undefined,
        forcePageLevel: Boolean(forcePageLevel),
        allowCrossOrigin: Boolean(allowCrossOriginCapture)
      });
      ir = mergeCapabilities(analyzed.allCandidates, { ...analyzed.meta, session });
      if (session?.principal) {
        applyPersonalScopeToIr(ir, session.principal);
      } else if (existingApp?.ir?.personalProfile && !ir.personalProfile) {
        ir.personalProfile = existingApp.ir.personalProfile;
      }
      verifyReport = await verifyReadCapabilities({ ir, session });
    }
  }

  const elapsedMs = Math.round(performance.now() - t0);
  if (ir.runManifest) ir.runManifest.elapsedMs = elapsedMs;

  if (mergeExisting === false && !session) {
    await fs.rm(paths.sessionPath, { force: true }).catch(() => {});
  }

  const saved = await saveRegisteredApp({
    homeDir,
    appId,
    name: name ? String(name) : analyzed.siteProfile?.name || appId,
    ir,
    session
  });
  const diff = await computeOptionalDiff(diffFromPath, ir);

  const captureNote =
    captured && loginMode === 'attach' && (captured.trafficCount || 0) === 0 ? IDLE_ATTACH_CAPTURE_NOTE : undefined;

  return {
    appId: saved.meta.appId,
    saved,
    ir,
    session,
    analyzed,
    captured,
    captureNote,
    verifyReport,
    diff,
    elapsedMs
  };
}

function taggedError(message, code) {
  /** @type {Error & { code?: string }} */
  const err = new Error(message);
  err.code = code;
  return err;
}

function normalizeWorkflowAttachPort(attachPort, browserUrl) {
  if (attachPort === undefined || attachPort === null || attachPort === '') {
    return browserUrl ? undefined : 9222;
  }
  if (typeof attachPort === 'string' && attachPort.trim().toLowerCase() === 'auto') {
    return 'auto';
  }
  const n = Number(attachPort);
  if (Number.isInteger(n) && n > 0 && n < 65536) return n;
  throw taggedError(
    `Invalid attachPort ${JSON.stringify(attachPort)}: expected integer 1-65535 or "auto"`,
    'INVALID_ATTACH_PORT'
  );
}

/**
 * Shared Incremental Harvest & Offline HAR 1.2 Import Workflow
 * (powers CLI `webgraft harvest`, CLI `webgraft import har`, and MCP `harvest_app`).
 * @param {Record<string, any>} [opts]
 */
export async function runHarvestWorkflow({
  homeDir = '',
  appId: rawAppId = '',
  url = '',
  name = '',
  mode = 'attach', // 'attach' | 'headed' | 'har'
  harPath = '',
  baseUrl = '',
  attachPort = undefined,
  browserUrl = '',
  waitMs = undefined,
  interactiveWait = false,
  navigateUrl = '',
  extraUrls = [],
  prefixes = null,
  expectedPermissions = null,
  diffFromPath = '',
  forcePageLevel = false,
  allowCrossOrigin = false,
  verify = false,
  maxChunks = 100,
  outPath = '',
  playbookPath = '',
  recordWorkflow = false,
  recordReportPath = '',
  workflowGoal = '',
  workflowId = '',
  onTrafficEvent = null,
  cdpCaptureHook = null
} = {}) {
  const t0 = performance.now();
  const useHar = Boolean(harPath || mode === 'har');
  const rawTarget = String(rawAppId || url || '').trim();

  if (useHar && !harPath) {
    throw taggedError('HAR import mode requires harPath', 'MISSING_HAR_PATH');
  }
  if (!useHar && !rawTarget) {
    throw taggedError('harvest requires appId or url (or harPath for HAR import)', 'MISSING_TARGET');
  }

  const isDirectUrl = /^https?:\/\//i.test(rawTarget);
  let appId = rawAppId ? slugifyAppId(String(rawAppId)) : name ? slugifyAppId(String(name)) : rawTarget ? slugifyAppId(rawTarget) : '';
  let existingApp = appId ? await loadRegisteredApp({ homeDir, appId }) : null;

  let captured = null;
  let absHarPath = '';
  if (useHar) {
    absHarPath = path.resolve(String(harPath));
    captured = await importHarFile(absHarPath, {
      baseUrl: baseUrl ? String(baseUrl) : url ? String(url) : existingApp?.meta?.baseUrl || undefined,
      apiBaseUrls: existingApp?.ir?.target?.apiBaseUrls || [],
      allowCrossOrigin: Boolean(allowCrossOrigin),
      workflowGoal: workflowGoal ? String(workflowGoal) : '',
      workflowId: workflowId ? String(workflowId) : ''
    });
    if (!appId) {
      appId = slugifyAppId(
        name ? String(name) : captured.origin || path.basename(absHarPath, path.extname(absHarPath))
      );
      existingApp = await loadRegisteredApp({ homeDir, appId });
    }
  }

  const targetUrl = String(
    baseUrl ||
      url ||
      (isDirectUrl ? rawTarget : '') ||
      existingApp?.meta?.baseUrl ||
      existingApp?.ir?.target?.baseUrl ||
      captured?.origin ||
      ''
  ).trim();
  let parsedTargetOrigin = '';
  if (targetUrl && /^https?:\/\//i.test(targetUrl)) {
    try {
      parsedTargetOrigin = new URL(targetUrl).origin;
    } catch {
      parsedTargetOrigin = '';
    }
  }
  if (!parsedTargetOrigin) {
    throw taggedError(
      `App "${rawTarget || harPath}" not found or has no valid HTTP baseUrl. Call connect first or pass url/baseUrl.`,
      'APP_NOT_FOUND'
    );
  }

  const beforeTotal = existingApp?.ir?.capabilities?.length || 0;
  const beforeRuntime = existingApp?.ir?.stats?.withRuntimeEvidence || 0;
  const beforeUnresolved = existingApp?.ir?.unresolved?.length || 0;

  const allCandidates = (existingApp?.ir?.capabilities || []).map((c) => ({ ...c, url: c.pathTemplate }));
  const prevTarget = existingApp?.ir?.target || {};
  const chunkHashes = { ...(existingApp?.ir?.runManifest?.chunkHashes || {}) };
  const apiBaseUrls = new Set(prevTarget.apiBaseUrls || []);
  const staticAuthHeaders = new Set(extractStaticHeadersFromAuthHints(prevTarget.authHints));
  const staticTokenKeys = new Set([
    ...(prevTarget.authHints?.detectedTokenKeys || []),
    ...(existingApp?.session?.storageTokenKeys || []).map((k) => String(k).replace(/^(localStorage|sessionStorage):/i, ''))
  ]);
  let usesCredentials = Boolean(
    prevTarget.authHints?.usesCredentials ||
      (prevTarget.authHints?.detectedStaticSchemes || []).includes('cookie')
  );
  let bundleHash = prevTarget.bundleHash;
  let chunkCount = prevTarget.chunkCount || 0;

  const analyzed = {
    allCandidates,
    meta: {
      baseUrl: targetUrl,
      apiBaseUrls: [...apiBaseUrls],
      bundleHash,
      chunkCount,
      repoPath: prevTarget.repoPath,
      captureMode: useHar ? 'har-import' : undefined,
      unresolved: [...(existingApp?.ir?.unresolved || [])],
      permissionGates: [...(existingApp?.ir?.permissionGates || [])],
      expectedPermissionCodes: await loadExpectedPermissionCodes(expectedPermissions),
      prefixHints: [],
      hosts: existingApp?.ir?.runManifest?.hosts || undefined,
      chunkHashes: Object.keys(chunkHashes).length > 0 ? chunkHashes : undefined,
      resolvedPrefixes: {
        ...(prevTarget.resolvedPrefixes || {}),
        ...parsePrefixMappings(prefixes)
      }
    }
  };

  if (!useHar && !existingApp) {
    const bundleRes = await analyzeLiveUrl(targetUrl, { maxChunks, allowCrossOrigin: true });
    allCandidates.push(...bundleRes.capabilities);
    analyzed.meta.unresolved.push(...(bundleRes.unresolved || []));
    analyzed.meta.permissionGates.push(...(bundleRes.permissionGates || []));
    analyzed.meta.prefixHints.push(...(bundleRes.prefixHints || []));
    Object.assign(chunkHashes, bundleRes.chunkHashes || {});
    for (const b of bundleRes.baseUrls || []) apiBaseUrls.add(b);
    for (const h of bundleRes.staticAuthHints?.detectedHeaders || []) staticAuthHeaders.add(h);
    for (const k of bundleRes.staticAuthHints?.detectedTokenKeys || []) staticTokenKeys.add(k);
    if (bundleRes.staticAuthHints?.usesCredentials) usesCredentials = true;
    if (!bundleHash) bundleHash = bundleRes.bundleHash;
    if (!chunkCount) chunkCount = bundleRes.chunkCount;
  }

  for (const extraTarget of normalizeExtraUrls(extraUrls)) {
    if (!/^https?:\/\//i.test(extraTarget)) continue;
    const extraRes = await analyzeLiveUrl(extraTarget, { maxChunks, allowCrossOrigin: true });
    const targetOrigin = new URL(targetUrl).origin;
    for (const c of extraRes.capabilities || []) {
      allCandidates.push(
        extraRes.baseUrl && extraRes.baseUrl !== targetOrigin && !c.origin ? { ...c, origin: extraRes.baseUrl } : c
      );
    }
    analyzed.meta.unresolved.push(...(extraRes.unresolved || []));
    analyzed.meta.permissionGates.push(...(extraRes.permissionGates || []));
    analyzed.meta.prefixHints.push(...(extraRes.prefixHints || []));
    Object.assign(chunkHashes, extraRes.chunkHashes || {});
    chunkCount += extraRes.chunkCount || 0;
    for (const b of extraRes.baseUrls || []) apiBaseUrls.add(b);
    if (extraRes.baseUrl) apiBaseUrls.add(extraRes.baseUrl);
    for (const h of extraRes.staticAuthHints?.detectedHeaders || []) staticAuthHeaders.add(h);
    for (const k of extraRes.staticAuthHints?.detectedTokenKeys || []) staticTokenKeys.add(k);
    if (extraRes.staticAuthHints?.usesCredentials) usesCredentials = true;
  }

  analyzed.meta.apiBaseUrls = [...apiBaseUrls];
  analyzed.meta.bundleHash = bundleHash;
  analyzed.meta.chunkCount = chunkCount;
  analyzed.meta.chunkHashes = Object.keys(chunkHashes).length > 0 ? chunkHashes : undefined;
  analyzed.meta.staticAuthHints = {
    detectedHeaders: [...staticAuthHeaders],
    usesCredentials,
    detectedTokenKeys: [...staticTokenKeys].filter(Boolean)
  };
  if (Object.keys(analyzed.meta.resolvedPrefixes).length === 0) {
    analyzed.meta.resolvedPrefixes = undefined;
  }

  if (!useHar) {
    const captureMode = mode === 'headed' ? 'headed' : 'attach';
    const captureOpts = {
      headed: captureMode === 'headed',
      attachPort: captureMode === 'attach' ? normalizeWorkflowAttachPort(attachPort, browserUrl) : undefined,
      browserUrl: captureMode === 'attach' ? String(browserUrl || '') : '',
      forcePageLevel: Boolean(forcePageLevel),
      navigateUrl: navigateUrl ? String(navigateUrl) : undefined,
      interactiveWait: Boolean(interactiveWait),
      waitMs: waitMs ? Number(waitMs) : interactiveWait ? undefined : 10000,
      allowCrossOrigin: Boolean(allowCrossOrigin),
      recordWorkflow: Boolean(recordWorkflow),
      apiBaseUrls: analyzed.meta.apiBaseUrls,
      tokenKeys: [...staticTokenKeys].filter(Boolean),
      staticAuthHeaders: [...staticAuthHeaders].filter(Boolean),
      ...(onTrafficEvent ? { onTrafficEvent } : {})
    };
    captured = cdpCaptureHook
      ? await cdpCaptureHook(targetUrl, captureOpts)
      : await captureSessionViaCdp(targetUrl, captureOpts);
  }

  mergeCapturedIntoAnalysis(analyzed, captured);
  const mergedSession = mergeSessions(existingApp?.session, captured.session);
  const newlyCompiledWorkflows = Array.isArray(captured?.workflows) ? [...captured.workflows] : [];
  if (!useHar && recordWorkflow && captured?.recordedHar) {
    const wf = compileWorkflowFromHar(captured.recordedHar, {
      baseUrl: parsedTargetOrigin,
      apiBaseUrls: analyzed.meta.apiBaseUrls || [],
      allowCrossOrigin: Boolean(allowCrossOrigin),
      goal: workflowGoal ? String(workflowGoal) : '',
      workflowId: workflowId ? String(workflowId) : ''
    });
    if (wf && wf.steps.length >= 1) {
      newlyCompiledWorkflows.push(wf);
    }
  }
  const mergedWorkflows = [
    ...(Array.isArray(existingApp?.ir?.workflows) ? existingApp.ir.workflows : []),
    ...newlyCompiledWorkflows
  ];
  const ir = mergeCapabilities(analyzed.allCandidates, {
    ...analyzed.meta,
    baseUrl: parsedTargetOrigin,
    session: mergedSession,
    workflows: mergedWorkflows.length > 0 ? mergedWorkflows : undefined
  });
  if (mergedSession?.principal) {
    applyPersonalScopeToIr(ir, mergedSession.principal);
  } else if (existingApp?.ir?.personalProfile && !ir.personalProfile) {
    ir.personalProfile = existingApp.ir.personalProfile;
  }

  let verifyReport = null;
  if (verify === true) {
    verifyReport = await verifyReadCapabilities({ ir, session: mergedSession });
  }
  const elapsedMs = Math.round(performance.now() - t0);
  if (ir.runManifest) ir.runManifest.elapsedMs = elapsedMs;

  const saved = await saveRegisteredApp({
    homeDir,
    appId,
    name: existingApp?.meta?.name || (name ? String(name) : appId),
    ir,
    session: mergedSession
  });

  let writtenRecordReportPath;
  if (!useHar && recordWorkflow) {
    const absReport = recordReportPath
      ? path.resolve(String(recordReportPath))
      : path.join(saved.paths.appDir, 'record-report.json');
    const recordedEntriesCount = Array.isArray(captured?.recordedHar?.log?.entries)
      ? captured.recordedHar.log.entries.length
      : 0;
    const recordReport = {
      schemaVersion: ir.schemaVersion,
      generatedAt: new Date().toISOString(),
      appId: saved.meta.appId,
      mode: mode === 'headed' ? 'headed' : 'attach',
      elapsedMs,
      browserLevel: Boolean(captured?.browserLevel),
      reconnected: captured?.reconnected || undefined,
      trafficCaptured: captured?.trafficCount || 0,
      recordedEntriesCount,
      compiledWorkflows: (newlyCompiledWorkflows || []).map((w) => ({
        id: w.id,
        goal: w.goal || '',
        stepsCount: w.steps?.length || 0,
        totalDataFlowEdges: w.totalDataFlowEdges || 0,
        sessionBindingsCount: (w.steps || []).reduce((n, s) => n + (s.sessionBindings?.length || 0), 0),
        inputs: (w.inputs || []).map((i) => (typeof i === 'string' ? i : i?.name)).filter(Boolean),
        approvalCollapse: w.approvalCollapse || null
      })),
      totalWorkflowsInApp: (ir.workflows || []).length,
      session: redactSession(mergedSession)
    };
    await fs.mkdir(path.dirname(absReport), { recursive: true, mode: 0o700 });
    await fs.writeFile(absReport, JSON.stringify(recordReport, null, 2), { encoding: 'utf8', mode: 0o600 });
    writtenRecordReportPath = absReport;
  }

  if (outPath) {
    const absOut = path.resolve(String(outPath));
    const absPlaybook = path.resolve(path.dirname(absOut), String(playbookPath || 'CAPABILITIES.md'));
    const md = renderCapabilitiesPlaybook(ir, { portalName: saved.meta.name });
    await fs.writeFile(absOut, JSON.stringify(ir, null, 2), 'utf8');
    await fs.writeFile(absPlaybook, md, 'utf8');
  }

  const diff = await computeOptionalDiff(diffFromPath, ir);
  const delta = {
    capabilitiesBefore: beforeTotal,
    capabilitiesAfter: ir.stats.total,
    addedCapabilities: Math.max(0, ir.stats.total - beforeTotal),
    runtimeEvidenceBefore: beforeRuntime,
    runtimeEvidenceAfter: ir.stats.withRuntimeEvidence,
    unresolvedBefore: beforeUnresolved,
    unresolvedAfter: ir.stats.unresolved,
    resolvedFromUnresolved: ir.stats.resolvedFromUnresolved
  };

  const principalCaptured = useHar ? Boolean(mergedSession?.principal) : undefined;
  const principalNote = useHar && !mergedSession?.principal ? MISSING_HAR_PRINCIPAL_NOTE : undefined;

  return {
    appId: saved.meta.appId,
    saved,
    ir,
    session: mergedSession,
    captured,
    compiledWorkflows: newlyCompiledWorkflows,
    recordReportPath: writtenRecordReportPath,
    useHar,
    harFile: absHarPath || undefined,
    delta,
    verifyReport,
    verifySkipped: useHar && !verifyReport ? true : undefined,
    verifyNote: useHar && !verifyReport ? OFFLINE_HAR_VERIFY_NOTE : undefined,
    principalCaptured,
    principalNote,
    diff,
    elapsedMs
  };
}
