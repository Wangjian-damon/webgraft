import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { loadSession, saveSession } from './session-store.mjs';
import { buildCompactCapabilityIndex, matchUserIntent } from './intent-router.mjs';
import { renderCapabilitiesPlaybook } from './playbook.mjs';
import { applyPersonalScopeToIr, buildTaskFeasibilityAdvisory } from './capability-graph.mjs';

/**
 * mtime + size-validated in-memory cache for registered apps so long-lived MCP servers
 * never re-read and re-parse megabytes of capabilities.json from disk on every tool call,
 * while preserving the exact same IR object identity for WeakMap router index hits.
 * @type {Map<string, { metaSig: string, irSig: string, sessionSig: string, entry: any }>}
 */
const APP_DISK_CACHE = new Map();
const MAX_CACHED_APPS = 128;

async function statFileSig(filePath) {
  try {
    const st = await fs.stat(filePath);
    return `${st.ino}:${st.mtimeMs}:${st.ctimeMs}:${st.size}`;
  } catch {
    return 'missing';
  }
}

export function clearRegisteredAppCache() {
  APP_DISK_CACHE.clear();
}

export function resolveWebGraftHome(overrideHome = '') {
  return path.resolve(overrideHome || process.env.WEBGRAFT_HOME || path.join(os.homedir(), '.webgraft'));
}

export function slugifyAppId(input) {
  const raw = String(input || 'portal').trim();
  let base = raw;
  if (/^https?:\/\//i.test(raw)) {
    try {
      const u = new URL(raw);
      base = u.port ? `${u.hostname}-${u.port}` : u.hostname;
    } catch {
      base = raw;
    }
  }
  const slug = base
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return slug || 'portal';
}

export function getAppPaths(homeDir, appId) {
  const safeId = slugifyAppId(appId);
  const appDir = path.join(homeDir, 'apps', safeId);
  return {
    appId: safeId,
    appDir,
    metaPath: path.join(appDir, 'meta.json'),
    irPath: path.join(appDir, 'capabilities.json'),
    playbookPath: path.join(appDir, 'CAPABILITIES.md'),
    sessionPath: path.join(appDir, 'session.json'),
    approvalsDir: path.join(homeDir, 'approvals'),
    auditLogPath: path.join(homeDir, 'audit.jsonl')
  };
}

export async function saveRegisteredApp({ homeDir, appId, name, ir, session = null }) {
  const paths = getAppPaths(homeDir, appId || name || ir?.target?.baseUrl || 'portal');
  await fs.mkdir(paths.appDir, { recursive: true, mode: 0o700 });

  applyPersonalScopeToIr(ir, session?.principal || ir?.personalProfile || null);

  const meta = {
    appId: paths.appId,
    name: name || paths.appId,
    baseUrl: ir?.target?.baseUrl || '',
    apiBaseUrls: ir?.target?.apiBaseUrls || [],
    bundleHash: ir?.target?.bundleHash || '',
    principal: ir?.personalProfile
      ? {
          username: ir.personalProfile.username,
          displayName: ir.personalProfile.displayName !== ir.personalProfile.username ? ir.personalProfile.displayName : undefined,
          roles: ir.personalProfile.roles || [],
          permissions: ir.personalProfile.permissions || [],
          menus: Array.isArray(ir.personalProfile.menus) && ir.personalProfile.menus.length > 0 ? ir.personalProfile.menus : undefined,
          systems: Array.isArray(ir.personalProfile.systems) && ir.personalProfile.systems.length > 0 ? ir.personalProfile.systems : undefined,
          merchantCode: ir.personalProfile.merchantCode || undefined,
          permissionLevel: ir.personalProfile.permissionLevel !== undefined ? ir.personalProfile.permissionLevel : undefined,
          isSuper: ir.personalProfile.isSuper || undefined,
          detectedFrom: ir.personalProfile.detectedFrom || undefined,
          updatedAt: ir.personalProfile.updatedAt || undefined
        }
      : undefined,
    stats: ir?.stats || {},
    updatedAt: new Date().toISOString()
  };

  await fs.writeFile(paths.metaPath, JSON.stringify(meta, null, 2), 'utf8');
  await fs.writeFile(paths.irPath, JSON.stringify(ir, null, 2), 'utf8');
  await fs.writeFile(paths.playbookPath, renderCapabilitiesPlaybook(ir, { portalName: meta.name }), 'utf8');
  if (session) {
    await saveSession(paths.sessionPath, session);
  }
  APP_DISK_CACHE.delete(paths.appDir);
  return { meta, paths };
}

export async function loadRegisteredApp({ homeDir, appId }) {
  const paths = getAppPaths(homeDir, appId);
  try {
    const [metaSig, irSig, sessionSig] = await Promise.all([
      statFileSig(paths.metaPath),
      statFileSig(paths.irPath),
      statFileSig(paths.sessionPath)
    ]);
    if (metaSig === 'missing' || irSig === 'missing') {
      APP_DISK_CACHE.delete(paths.appDir);
      return null;
    }
    const cached = APP_DISK_CACHE.get(paths.appDir);
    if (cached && cached.metaSig === metaSig && cached.irSig === irSig && cached.sessionSig === sessionSig) {
      return cached.entry;
    }
    const [metaRaw, irRaw, session] = await Promise.all([
      fs.readFile(paths.metaPath, 'utf8'),
      fs.readFile(paths.irPath, 'utf8'),
      sessionSig === 'missing' ? Promise.resolve(null) : loadSession(paths.sessionPath)
    ]);
    const entry = {
      meta: JSON.parse(metaRaw),
      ir: JSON.parse(irRaw),
      session,
      paths
    };
    if (APP_DISK_CACHE.size >= MAX_CACHED_APPS) {
      const oldestKey = APP_DISK_CACHE.keys().next().value;
      if (oldestKey) APP_DISK_CACHE.delete(oldestKey);
    }
    APP_DISK_CACHE.set(paths.appDir, { metaSig, irSig, sessionSig, entry });
    return entry;
  } catch {
    APP_DISK_CACHE.delete(paths.appDir);
    return null;
  }
}

export async function listRegisteredApps({ homeDir }) {
  const appsRoot = path.join(homeDir, 'apps');
  let entries;
  try {
    entries = await fs.readdir(appsRoot, { withFileTypes: true });
  } catch {
    return [];
  }
  const dirNames = entries.filter((e) => e.isDirectory()).map((e) => e.name);
  const loaded = await Promise.all(dirNames.map((name) => loadRegisteredApp({ homeDir, appId: name })));
  return loaded.filter(Boolean).sort((a, b) => a.meta.appId.localeCompare(b.meta.appId));
}

/**
 * Route a plain-language user request across ALL connected apps in the global registry
 * (or scope to a specific appId if provided).
 */
export async function matchIntentAcrossApps({ homeDir, query, appId = '', limit = 5, inMemoryApps = null }) {
  let apps;
  if (inMemoryApps) {
    apps = appId ? inMemoryApps.filter((a) => a.meta.appId === appId) : inMemoryApps;
  } else if (appId) {
    const one = await loadRegisteredApp({ homeDir, appId });
    apps = one ? [one] : [];
  } else {
    apps = await listRegisteredApps({ homeDir });
  }

  if (apps.length === 0) {
    return {
      query,
      connectedApps: 0,
      recommended: null,
      candidates: [],
      guidance: 'No web apps connected yet. Call connect_app(url) first to graft a portal.'
    };
  }

  const allCandidates = [];
  const concepts = new Set();
  const qLower = String(query || '').toLowerCase();
  let writeIntentDetected = false;
  let fallbackFeasibility = null;

  for (const app of apps) {
    const principal = app.session?.principal || app.ir?.personalProfile || app.meta?.principal || null;
    const res = matchUserIntent(app.ir, query, {
      limit,
      principal,
      appId: app.meta.appId,
      appName: app.meta.name
    });
    if (res.writeIntentDetected) writeIntentDetected = true;
    if (!fallbackFeasibility && res.feasibility && !res.recommended) {
      fallbackFeasibility = res.feasibility;
    }
    for (const c of res.detectedConcepts || []) concepts.add(c);
    // Boost if the user explicitly named this app (e.g. "in crm" / "在 ERP 里")
    const nameTokens = `${app.meta.appId} ${app.meta.name}`.toLowerCase().split(/[^a-z0-9]+/).filter((t) => t.length >= 2);
    const appMentioned = nameTokens.some((t) => qLower.includes(t));

    for (const cand of res.candidates || []) {
      const blockedForExec =
        cand.outOfScope ||
        cand.access === 'DISCOVERED_UNVERIFIED' ||
        cand.access === 'AUTH_REQUIRED' ||
        cand.feasibility?.canComplete === false;
      allCandidates.push({
        appId: app.meta.appId,
        appName: app.meta.name,
        ...cand,
        score: cand.score + (appMentioned ? 22 : 0),
        recommendedTool: blockedForExec
          ? null
          : cand.kind === 'workflow'
            ? 'run_workflow'
            : cand.requiresHumanApproval
              ? 'run_write'
              : 'run_read'
      });
    }
  }

  allCandidates.sort((a, b) => b.score - a.score);
  const top = allCandidates.slice(0, limit);
  const bestCand = top[0] || null;
  const best = bestCand && !bestCand.ambiguous ? bestCand : null;
  const feasibility = best
    ? best.feasibility
    : fallbackFeasibility || buildTaskFeasibilityAdvisory({ cap: null, apps });
  const compactIndex = !best || best.score < 36 || best.bm25Score === 0 ? buildCompactCapabilityIndex(apps) : undefined;

  return {
    query,
    status: feasibility?.verdict || 'UNKNOWN',
    recommendedTool: best ? best.recommendedTool : null,
    connectedApps: apps.length,
    writeIntentDetected: writeIntentDetected || undefined,
    detectedConcepts: [...concepts],
    feasibility,
    recommended: best,
    candidates: top,
    compactIndex,
    guidance: !best
      ? writeIntentDetected
        ? '检测到写操作意图但未命中高置信度写能力（安全策略禁止降级路由到只读接口）。请先对照 compactIndex 中的写能力向用户确认，切勿调用 run_read 替代写操作。'
        : '未命中高置信度确定性快捷路由。请先检查 compactIndex 是否有语义匹配的业务能力（如有，直接调用 describe_capability 确认参数后执行）；若确无直接能力，请基于 feasibility.unblockOptions 告诉用户为什么目前做不了以及可以提供哪些替代帮助。'
      : best.outOfScope
        ? `任务卡在权限边界：当前账号在 ${best.appName} 中无权办理「${best.businessTitle}」（${best.outOfScopeReason || '权限不足'}）。切勿弹出审批！优先调用 feasibility.unblockOptions.prepAction 查清目标记录事实，再直接向用户说明卡点 + 给出「接下来可以怎么办」的实用出路（如现成的管理员转交摘要、切号路径或权限内替代操作）。`
        : best.access === 'DISCOVERED_UNVERIFIED' || best.feasibility?.unverifiedColdScan
          ? `未验证，不可直接执行：「${best.businessTitle}」仅来自未登录冷扫描（evidenceTier=discovered），尚未确认当前账号权限边界。请先调用 connect_app(login="headed" | "attach") 或 harvest_app(mode="har") 完成登录验权，切勿直接调用 run_read / run_write。`
          : best.access === 'AUTH_REQUIRED' || best.feasibility?.verdict === 'BLOCKED_AUTH'
            ? `需要先登录：请先调用 connect_app(login="auto") 建立或刷新 ${best.appName} 登录态，再推进「${best.businessTitle}」。`
            : best.kind === 'workflow'
              ? best.missingRequired.length > 0
                ? `已匹配组合业务流「${best.businessTitle}」（${best.stepsCount} 步），先向用户确认缺失入参（${best.missingRequired.join('、')}），再直接调用 run_workflow(appId="${best.appId}", workflowId="${best.workflowId}")。`
                : best.requiresHumanApproval
                  ? `已匹配组合业务流「${best.businessTitle}」（${best.stepsCount} 步，前置读取与令牌自动解析，合并 1 次人工确认）：用一句话说明方案并调用 run_workflow(appId="${best.appId}", workflowId="${best.workflowId}", impactSummary=...)。`
                  : `已匹配只读组合业务流「${best.businessTitle}」（${best.stepsCount} 步）：立即调用 run_workflow(appId="${best.appId}", workflowId="${best.workflowId}") 一次性自动汇总并交付结论。`
              : best.resolutionPlan
                ? `任务可完成：按 feasibility.logicalSteps 先自动调用 ${best.resolutionPlan.lookupCapabilityId} 查出目标记录，再推进「${best.businessTitle}」。`
                : best.requiresHumanApproval
                  ? `任务可完成：用一句话说明逻辑上将如何办理「${best.businessTitle}」，并调用 run_write（传入人话 impactSummary）经用户确认后执行并核验结果。`
                  : best.missingRequired.length > 0
                    ? `任务可完成，仅需向用户澄清缺失信息：${best.missingRequired.join('、')}。`
                    : `任务可直接完成：立即调用 run_read（appId="${best.appId}", capabilityId="${best.capabilityId}"）并只交付业务结论。`
  };
}
