import { computeEvidenceTier, isMutatingSafety } from '../ir/schema.mjs';

const AUTH_PLUMBING_RE = /\/(login|signin|logout|signout|session|refresh|csrf|token|captcha|oauth|sso)(\/|$)/i;
const PRINCIPAL_ENDPOINT_RE =
  /\/(auth\/login|auth\/session|session|me|whoami|profile|user\/info|userinfo|current[-_]?user|account|permissions?|menus?|routes?|home|init|initial[-_]?data|bootstrap|context|portal)(\/|$)/i;

const DOMAIN_ZH = {
  orders: '订单',
  order: '订单',
  inventory: '库存',
  stock: '库存',
  warehouse: '仓库',
  customers: '客户',
  customer: '客户',
  merchants: '机构/商户',
  merchant: '机构/商户',
  graphql: '业务数据',
  users: '用户',
  user: '用户',
  accounts: '账号',
  account: '账号',
  invoices: '账单',
  invoice: '账单',
  payments: '付款',
  payment: '付款',
  tickets: '工单',
  ticket: '工单',
  products: '商品',
  product: '商品',
  depts: '部门',
  dept: '部门',
  roles: '角色',
  role: '角色',
  menus: '菜单',
  articles: '文章',
  tasks: '任务',
  task: '任务',
  projects: '项目',
  project: '项目',
  home: '门户首页',
  common: '通用基础'
};

function normalizeStringArray(val) {
  if (!val) return [];
  if (typeof val === 'string') return val.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
  if (Array.isArray(val)) {
    return val
      .map((item) => {
        if (typeof item === 'string') return item.trim();
        if (item && typeof item === 'object') {
          return String(
            item.name ||
              item.title ||
              item.label ||
              item.code ||
              item.systemKey ||
              item.pageCode ||
              item.permission ||
              item.role ||
              item.path ||
              ''
          ).trim();
        }
        return '';
      })
      .filter(Boolean);
  }
  return [];
}

function extractAuthorizedSystems(raw) {
  if (!raw) return [];
  const arr = Array.isArray(raw) ? raw : typeof raw === 'object' ? Object.values(raw) : [];
  const out = [];
  for (const item of arr) {
    if (typeof item === 'string' && item.trim()) {
      out.push({ code: item.trim(), name: item.trim() });
    } else if (item && typeof item === 'object' && !Array.isArray(item)) {
      const code = String(item.code || item.systemKey || item.key || item.appCode || item.id || '').trim();
      const name = String(item.name || item.title || item.label || item.systemName || code || '').trim();
      const entry = String(item.entry || item.url || item.href || '').trim() || undefined;
      if (code || name) {
        out.push({ code: code || name, name: name || code, ...(entry ? { entry } : {}) });
      }
    }
  }
  const seen = new Set();
  return out
    .filter((s) => {
      const k = `${s.code}|${s.name}`;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    })
    .slice(0, 60);
}

function dedupeLower(arr) {
  return [...new Set((arr || []).map((s) => String(s).trim().toLowerCase()).filter(Boolean))];
}

function dedupeRaw(arr) {
  return [...new Set((arr || []).map((s) => String(s).trim()).filter(Boolean))];
}

/**
 * Extract non-secret user identity, roles, permissions, authorized systems, and accessible menus from
 * typical enterprise /home, /session, /me, /login, /user/info, /init, or /menus JSON payloads
 * (including ACF/lowcode `data.user` + `data.system` + `data.authorized_menu` envelopes).
 * Strictly ignores tokens, passwords, cookies, and CSRF secrets.
 */
export function extractPrincipalFromPayload(urlPath = '', payload = null, { extraEndpointPatterns = [] } = {}) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return null;

  const explicitUserObj =
    (payload.data?.user && typeof payload.data.user === 'object' && !Array.isArray(payload.data.user) ? payload.data.user : null) ||
    (payload.data?.currentUser && typeof payload.data.currentUser === 'object' && !Array.isArray(payload.data.currentUser)
      ? payload.data.currentUser
      : null) ||
    (payload.user && typeof payload.user === 'object' && !Array.isArray(payload.user) ? payload.user : null) ||
    (payload.currentUser && typeof payload.currentUser === 'object' && !Array.isArray(payload.currentUser) ? payload.currentUser : null);

  const hasExplicitIdentityKeys = Boolean(
    explicitUserObj &&
      (explicitUserObj.userName ||
        explicitUserObj.username ||
        explicitUserObj.loginName ||
        explicitUserObj.isSuper !== undefined ||
        explicitUserObj.permissionLevel !== undefined ||
        explicitUserObj.merchantCode ||
        explicitUserObj.roles ||
        explicitUserObj.role ||
        explicitUserObj.permissions)
  );

  const matchesCustomEndpoint = (extraEndpointPatterns || []).some((p) => {
    try {
      return new RegExp(p, 'i').test(urlPath || '');
    } catch {
      return false;
    }
  });

  if (urlPath && !PRINCIPAL_ENDPOINT_RE.test(urlPath) && !matchesCustomEndpoint && !hasExplicitIdentityKeys) {
    return null;
  }

  const dataObj = payload.data && typeof payload.data === 'object' && !Array.isArray(payload.data) ? payload.data : null;
  const container =
    explicitUserObj ||
    (payload.account && typeof payload.account === 'object' ? payload.account : null) ||
    (payload.profile && typeof payload.profile === 'object' ? payload.profile : null) ||
    (dataObj?.account && typeof dataObj.account === 'object' ? dataObj.account : null) ||
    (dataObj?.profile && typeof dataObj.profile === 'object' ? dataObj.profile : null) ||
    dataObj ||
    payload;

  const username = String(
    container.username ||
      container.userName ||
      container.loginName ||
      container.login ||
      container.accountName ||
      container.email ||
      container.name ||
      payload.username ||
      ''
  ).trim();

  const displayName = String(
    container.displayName || container.nickname || container.realName || container.name || username || ''
  ).trim();

  const isSuper = Boolean(
    container.isSuper === true ||
      container.isSuper === 1 ||
      container.isAdmin === true ||
      container.superAdmin === true ||
      dataObj?.isSuper === true
  );

  const roles = dedupeLower([
    ...normalizeStringArray(container.role),
    ...normalizeStringArray(container.roles),
    ...normalizeStringArray(container.roleCode),
    ...normalizeStringArray(container.roleCodes),
    ...normalizeStringArray(container.roleName),
    ...normalizeStringArray(dataObj?.role),
    ...normalizeStringArray(dataObj?.roles),
    ...normalizeStringArray(payload.role),
    ...normalizeStringArray(payload.roles),
    ...(isSuper ? ['superadmin', 'admin'] : [])
  ]);

  const permissions = dedupeLower([
    ...normalizeStringArray(container.permissions),
    ...normalizeStringArray(container.perms),
    ...normalizeStringArray(container.authorities),
    ...normalizeStringArray(container.scopes),
    ...normalizeStringArray(container.permissionKeys),
    ...normalizeStringArray(dataObj?.permissions),
    ...normalizeStringArray(dataObj?.perms),
    ...normalizeStringArray(dataObj?.permissionKeys),
    ...normalizeStringArray(payload.permissions),
    ...normalizeStringArray(payload.perms),
    ...normalizeStringArray(payload.authorities)
  ]);

  const menus = dedupeRaw([
    ...normalizeStringArray(container.menus),
    ...normalizeStringArray(container.authorized_menu),
    ...normalizeStringArray(container.authorizedMenu),
    ...normalizeStringArray(dataObj?.menus),
    ...normalizeStringArray(dataObj?.authorized_menu),
    ...normalizeStringArray(dataObj?.authorizedMenu),
    ...normalizeStringArray(dataObj?.routes),
    ...normalizeStringArray(payload.menus),
    ...normalizeStringArray(payload.routes)
  ]).slice(0, 80);

  const systems = extractAuthorizedSystems(
    dataObj?.system || dataObj?.systems || container.system || container.systems || payload.system || payload.systems
  );

  const merchantCode = String(container.merchantCode || dataObj?.merchantCode || '').trim() || undefined;
  const permissionLevel =
    container.permissionLevel !== undefined
      ? container.permissionLevel
      : dataObj?.permissionLevel !== undefined
        ? dataObj.permissionLevel
        : undefined;

  if (
    !username &&
    roles.length === 0 &&
    permissions.length === 0 &&
    menus.length === 0 &&
    systems.length === 0 &&
    !merchantCode &&
    permissionLevel === undefined
  ) {
    return null;
  }

  return {
    username: username || undefined,
    displayName: displayName || undefined,
    roles,
    permissions,
    menus,
    systems: systems.length > 0 ? systems : undefined,
    merchantCode,
    permissionLevel,
    isSuper: isSuper || undefined,
    detectedFrom: urlPath || 'runtime',
    updatedAt: new Date().toISOString()
  };
}

export function mergePrincipals(prev = null, next = null) {
  if (!prev) return next ? { ...next } : null;
  if (!next) return { ...prev };
  const mergedSystems = extractAuthorizedSystems([...(prev.systems || []), ...(next.systems || [])]);
  return {
    username: next.username || prev.username,
    displayName: next.displayName || prev.displayName,
    roles: dedupeLower([...(prev.roles || []), ...(next.roles || [])]),
    permissions: dedupeLower([...(prev.permissions || []), ...(next.permissions || [])]),
    menus: dedupeRaw([...(prev.menus || []), ...(next.menus || [])]).slice(0, 80),
    systems: mergedSystems.length > 0 ? mergedSystems : undefined,
    merchantCode: next.merchantCode || prev.merchantCode,
    permissionLevel: next.permissionLevel !== undefined ? next.permissionLevel : prev.permissionLevel,
    isSuper: Boolean(prev.isSuper || next.isSuper) || undefined,
    detectedFrom: next.detectedFrom || prev.detectedFrom,
    updatedAt: next.updatedAt || new Date().toISOString()
  };
}

export function isSystemPlumbingCapability(cap) {
  if (!cap) return false;
  if (AUTH_PLUMBING_RE.test(cap.pathTemplate || '')) return true;
  if (/^(auth|session)\./i.test(cap.id || '')) return true;
  return false;
}

function inferLogicalDomain(cap) {
  const rawDomain = (cap.id.split('.')[0] || 'general').toLowerCase();
  if (rawDomain !== 'graphql' && rawDomain !== 'trpc') return rawDomain;
  const text = `${cap.operationName || ''} ${cap.symbolName || ''} ${cap.description || ''}`.toLowerCase();
  for (const key of ['customer', 'order', 'inventory', 'invoice', 'user', 'product', 'ticket', 'task']) {
    if (text.includes(key)) return key.endsWith('s') ? key : `${key}s`;
  }
  return rawDomain;
}

function inferLogicalAction(cap) {
  const text = `${cap.id} ${cap.pathTemplate} ${cap.operationName || ''} ${cap.symbolName || ''}`.toLowerCase();
  if (/refund|chargeback/.test(text)) return 'refund';
  if (/approve|pass|confirm/.test(text)) return 'approve';
  if (/reject|deny/.test(text)) return 'reject';
  if (/delete|remove|purge|destroy|cancel|terminate/.test(text)) return 'delete';
  if (/start|launch|resume/.test(text)) return 'start';
  if (/stop|pause|halt/.test(text)) return 'stop';
  if (/create|add|new|insert|submit/.test(text)) return 'create';
  if (/update|edit|modify|set|upgrade|patch|escalate/.test(text)) return 'update';
  if (!isMutatingSafety(cap.safety)) return 'read';
  return 'write';
}

export function inferCapabilityRequirements(cap) {
  const domain = inferLogicalDomain(cap);
  const action = inferLogicalAction(cap);
  const requiredRoles = new Set(dedupeLower(cap.requiredRoles || []));
  const requiredPermissions = new Set(dedupeLower(cap.requiredPermissions || []));

  const hintText = `${cap.description || ''} ${cap.symbolName || ''} ${cap.pathTemplate || ''}`;
  if (/\b(admin[-_\s]?only|requires?\s+admin|super[-_\s]?admin|仅管理员|管理员专属)\b/i.test(hintText)) {
    requiredRoles.add('admin');
  }
  const roleMatch = hintText.match(/roles?\s*[:=]\s*\[?\s*['"]?([a-z0-9_-]+)/i);
  if (roleMatch && roleMatch[1]) {
    requiredRoles.add(roleMatch[1].toLowerCase());
  }

  return {
    domain,
    action,
    inferredPermCode: `${domain}:${action}`,
    requiredRoles: [...requiredRoles],
    requiredPermissions: [...requiredPermissions]
  };
}

/**
 * Translate a technical capability into a clear, jargon-free Chinese business task label.
 */
export function humanizeCapability(cap) {
  if (isSystemPlumbingCapability(cap)) {
    return {
      title: /login|signin/i.test(cap.pathTemplate || cap.id) ? '系统登录' : '会话状态检查',
      category: 'system',
      riskLabel: '系统内部'
    };
  }

  const domain = inferLogicalDomain(cap);
  const noun = DOMAIN_ZH[domain] || DOMAIN_ZH[domain.replace(/s$/, '')] || domain;
  const text = `${cap.id} ${cap.pathTemplate} ${cap.operationName || ''} ${cap.symbolName || ''}`.toLowerCase();
  const isWrite = isMutatingSafety(cap.safety);

  let title;
  if (!isWrite) {
    if (/support[-_]?envs?/.test(text)) title = '查询支持的环境列表';
    else if (/\/envs?(\/|$)|\.envs?\b/.test(text)) title = `查看${noun}环境列表`;
    else if (/\/home(\/|$)|^home\./.test(text)) title = '查看当前账号可访问后台与门户首页';
    else if (/summary|overview|stats|dashboard|report/.test(text)) title = `查看${noun}概览`;
    else if (/detail|by_id/.test(text) || Object.keys(cap.pathParams || {}).length > 0) title = `查看单个${noun}详情`;
    else if (/search|filter|query/.test(text)) title = `按条件检索${noun}`;
    else title = `查询${noun}列表`;
  } else {
    if (/pwd|password|passwd/.test(text)) {
      if (/verify|check|validate/.test(text)) {
        title = /pay|payment/.test(text) ? '校验支付密码' : '校验密码';
      } else if (/reset/.test(text)) {
        title = '重置密码';
      } else {
        title = /pay|payment/.test(text) ? '修改支付密码' : '修改密码';
      }
    } else if (/refund/.test(text)) title = `办理${noun}退款`;
    else if (/approve/.test(text)) title = `审批通过${noun}`;
    else if (/reject/.test(text)) title = `驳回${noun}`;
    else if (/delete|remove|purge/.test(text)) title = `删除${noun}`;
    else if (/cancel/.test(text)) title = `取消${noun}`;
    else if (/tier|level/.test(text)) title = `调整${noun}等级`;
    else if (/create|add|new/.test(text)) title = `新建${noun}`;
    else if (/update|edit|modify|set/.test(text)) title = `更新${noun}信息`;
    else title = `办理${noun}变更`;
  }

  return {
    title,
    category: isWrite ? 'action' : 'query',
    riskLabel:
      cap.safety === 'DANGEROUS_WRITE'
        ? '高危敏感（须本人确认）'
        : isWrite
          ? '常规办理（须本人确认）'
          : '只读查询'
  };
}

/**
 * Evaluate whether a capability falls inside or outside the current principal's permission boundary.
 */
export function evaluateCapabilityAccess(cap, principal = null, { authCaptured = false } = {}) {
  const req = inferCapabilityRequirements(cap);
  const userRoles = dedupeLower(principal?.roles || []);
  const userPerms = new Set(dedupeLower(principal?.permissions || []));
  const isSuper = userRoles.includes('admin') || userRoles.includes('superadmin') || userPerms.has('*');
  const activeRoleSig = userRoles.join(',') || principal?.username || '';
  const hasRuntimeProof = (cap.evidence || []).includes('runtime') || (cap.evidence || []).includes('har');

  // 1. Respect runtime-observed 403 self-pruning if it belongs to the same logged-in role/user
  if (cap.access?.source === 'runtime-403' || cap.access?.source === 'read-probe-403') {
    if (!activeRoleSig || !cap.access.forRole || cap.access.forRole === activeRoleSig) {
      return cap.access;
    }
  }

  // 2. Live READ probe results
  if (cap.readiness === 'FORBIDDEN') {
    return {
      status: 'OUT_OF_SCOPE',
      source: 'read-probe-403',
      forRole: activeRoleSig || undefined,
      reason: '当前账号无权访问此查询能力'
    };
  }
  if (cap.readiness === 'AUTH_REQUIRED') {
    return {
      status: 'AUTH_REQUIRED',
      source: 'read-probe-401',
      reason: '需要先登录以确认个人权限范围'
    };
  }

  // 2.5. Cold unauthenticated static scan guard: NEVER falsely claim mutating/unverified endpoints are AVAILABLE!
  // A single public unauthenticated 200 GET during auto-verify must NOT upgrade a cold scan to authenticated!
  const hasAuthenticatedContext = Boolean(authCaptured || principal || hasRuntimeProof);
  if (!hasAuthenticatedContext) {
    const isHighRiskWrite = cap.safety === 'DANGEROUS_WRITE' || (isMutatingSafety(cap.safety) && cap.safetyAxes?.blastRadius === 'high');
    return {
      status: 'DISCOVERED_UNVERIFIED',
      source: 'cold-static',
      reason: isHighRiskWrite
        ? '未验证，不可执行（冷扫描发现，尚未登录鉴权与 403 剪枝）'
        : '冷扫描静态发现，尚未登录验证当前账号权限边界'
    };
  }

  // 3. Explicit role requirement mismatch (e.g. admin-only while logged in as operator)
  if (req.requiredRoles.length > 0 && userRoles.length > 0 && !isSuper) {
    const matched = req.requiredRoles.some((r) => userRoles.includes(r));
    if (!matched) {
      return {
        status: 'OUT_OF_SCOPE',
        source: 'role-policy',
        forRole: activeRoleSig,
        requiredRoles: req.requiredRoles,
        reason: `仅限 ${req.requiredRoles.join('/')} 角色（当前身份：${userRoles.join('/')}）`
      };
    }
  }

  // 4. Explicit permission-code check when portal exposes user permissions
  if (userPerms.size > 0 && !isSuper) {
    if (req.requiredPermissions.length > 0) {
      const hasAny = req.requiredPermissions.some((p) => userPerms.has(p));
      if (!hasAny) {
        return {
          status: 'OUT_OF_SCOPE',
          source: 'permission-policy',
          forRole: activeRoleSig,
          reason: `缺少权限 ${req.requiredPermissions.join(' / ')}`
        };
      }
    }

    const domainPrefix = `${req.domain}:`;
    const hasDomainScopedPerms = [...userPerms].some((p) => p.startsWith(domainPrefix));
    if (
      hasDomainScopedPerms &&
      !userPerms.has(`${req.domain}:*`) &&
      !userPerms.has(req.inferredPermCode) &&
      !isSystemPlumbingCapability(cap)
    ) {
      return {
        status: 'OUT_OF_SCOPE',
        source: 'permission-policy',
        forRole: activeRoleSig,
        reason: `当前权限范围未包含 ${req.inferredPermCode}`
      };
    }
  }

  if (cap.readiness === 'VERIFIED_READY' || isSuper || userPerms.has(req.inferredPermCode)) {
    return {
      status: 'AVAILABLE',
      source: cap.readiness === 'VERIFIED_READY' ? 'verified' : 'permission-policy',
      forRole: activeRoleSig || undefined
    };
  }

  return {
    status: isMutatingSafety(cap.safety) ? 'AVAILABLE' : 'UNKNOWN',
    source: 'default',
    forRole: activeRoleSig || undefined
  };
}

/**
 * Per-IR domain lookup index so buildResolutionPlan runs in O(1) instead of O(N) per candidate.
 * @type {WeakMap<object, { len: number, firstId: string, lastId: string, healLen: number, byDomain: Map<string, any[]> }>}
 */
const DOMAIN_LOOKUP_CACHE = new WeakMap();

function getDomainReadLookups(ir, domain) {
  const caps = ir?.capabilities || [];
  const len = caps.length;
  const firstId = caps[0]?.id || '';
  const lastId = caps[len - 1]?.id || '';
  const healLen = ir?.healHistory?.length || 0;
  let cached = ir && typeof ir === 'object' ? DOMAIN_LOOKUP_CACHE.get(ir) : null;
  if (!cached || cached.len !== len || cached.firstId !== firstId || cached.lastId !== lastId || cached.healLen !== healLen) {
    /** @type {Map<string, any[]>} */
    const byDomain = new Map();
    for (let i = 0; i < len; i++) {
      const c = caps[i];
      if (isMutatingSafety(c.safety) || isSystemPlumbingCapability(c)) continue;
      if (Object.keys(c.pathParams || {}).length > 0) continue;
      const d = inferLogicalDomain(c);
      let arr = byDomain.get(d);
      if (!arr) {
        arr = [];
        byDomain.set(d, arr);
      }
      arr.push(c);
    }
    cached = { len, firstId, lastId, healLen, byDomain };
    if (ir && typeof ir === 'object') DOMAIN_LOOKUP_CACHE.set(ir, cached);
  }
  return cached.byDomain.get(domain) || [];
}

/**
 * Find companion READ lookup capabilities in the same domain that can auto-resolve a missing ID
 * (e.g. before orders.approveOrder(id), suggest orders.listOrders / orders.searchOrders).
 */
export function buildResolutionPlan(ir, cap, missingRequired = []) {
  if (!cap || !Array.isArray(missingRequired) || missingRequired.length === 0) return null;
  const pathKeys = Object.keys(cap.pathParams || {});
  const missingPathKey = missingRequired.find((k) => pathKeys.includes(k));
  if (!missingPathKey) return null;

  const domain = inferLogicalDomain(cap);
  const domainReadCaps = getDomainReadLookups(ir, domain);
  const lookupCaps = domainReadCaps.filter((c) => c.id !== cap.id && c.access?.status !== 'OUT_OF_SCOPE');

  if (lookupCaps.length === 0) return null;
  const primary = lookupCaps.find((c) => c.method === 'GET') || lookupCaps[0];
  const primaryTitle = primary.businessTitle || humanizeCapability(primary).title;
  const targetTitle = cap.businessTitle || humanizeCapability(cap).title;

  return {
    missingParam: missingPathKey,
    lookupCapabilityId: primary.id,
    steps: [primary.id, cap.id],
    summary: `缺少 ${missingPathKey} 时，可先通过「${primaryTitle}」(${primary.id}) 定位目标记录，再办理「${targetTitle}」`
  };
}

/**
 * Analyze whether a user's concrete task can be completed within their permission boundary,
 * the logical steps to achieve it, and—whenever blocked—actionable "我能怎么办" unblock options
 * (including safe prep READ actions the agent can run immediately to draft an escalation/handover).
 * @param {Record<string, any>} opts
 */
export function buildTaskFeasibilityAdvisory({
  ir = null,
  appId = '',
  appName = '',
  cap = null,
  access = null,
  suggestedArgs = {},
  missingRequired = [],
  resolutionPlan = null,
  apps = []
}) {
  // Case 1: No matching capability exists across connected systems
  if (!cap) {
    const queryableHints = [];
    for (const app of apps) {
      if (queryableHints.length >= 5) break;
      for (const c of app.ir?.capabilities || []) {
        if (isSystemPlumbingCapability(c) || isMutatingSafety(c.safety)) continue;
        if (c.access?.status === 'OUT_OF_SCOPE') continue;
        queryableHints.push({
          appId: app.meta?.appId,
          appName: app.meta?.name || app.meta?.appId,
          capabilityId: c.id,
          title: c.businessTitle || humanizeCapability(c).title
        });
        if (queryableHints.length >= 5) break;
      }
    }
    return {
      verdict: 'BLOCKED_NO_CAPABILITY',
      canComplete: false,
      summary: '当前已接入的系统里没有直接完成该动作的能力。',
      logicalSteps: [],
      unblockOptions: {
        whyBlocked: '已接入系统的能力边界内不包含此操作。',
        nextMoves: [
          queryableHints.length > 0
            ? `我可以先从已接入系统帮你拉取相关业务数据（如：${queryableHints.slice(0, 3).map((h) => h.title).join('、')}），帮你整理好所需信息或草稿。`
            : '请先连接包含该业务功能的系统链接（connect_app），我接入后即可评估并帮你办理。',
          '若该动作需要跨系统/线下完成，我可以帮你把前序资料核对并汇总成可直接发出的清单或说明。'
        ],
        relatedReadableCapabilities: queryableHints.slice(0, 5)
      }
    };
  }

  const title = cap.businessTitle || humanizeCapability(cap).title;
  const domain = inferLogicalDomain(cap);
  const effectiveAccess = access || cap.access || { status: 'UNKNOWN' };

  // Case 2: Blocked by current user's permission boundary (OUT_OF_SCOPE)
  if (effectiveAccess.status === 'OUT_OF_SCOPE') {
    const allCaps = ir?.capabilities || [];
    const pathKeys = Object.keys(cap.pathParams || {});
    const targetId = (pathKeys.length === 1 ? suggestedArgs[pathKeys[0]] : undefined) ?? suggestedArgs.id;

    // Find a safe READ prep action in the same domain so the agent can pull facts & draft a handover immediately!
    const detailReadCap = targetId
      ? allCaps.find(
          (c) =>
            !isMutatingSafety(c.safety) &&
            !isSystemPlumbingCapability(c) &&
            c.access?.status !== 'OUT_OF_SCOPE' &&
            inferLogicalDomain(c) === domain &&
            Object.keys(c.pathParams || {}).length === 1
        )
      : null;
    const listReadCap = allCaps.find(
      (c) =>
        !isMutatingSafety(c.safety) &&
        !isSystemPlumbingCapability(c) &&
        c.access?.status !== 'OUT_OF_SCOPE' &&
        inferLogicalDomain(c) === domain &&
        Object.keys(c.pathParams || {}).length === 0
    );

    const prepCap = detailReadCap || listReadCap || null;
    const prepArgs = {};
    if (prepCap && detailReadCap && targetId) {
      const pKey = Object.keys(detailReadCap.pathParams)[0];
      prepArgs[pKey] = targetId;
    } else if (prepCap && suggestedArgs.keyword) {
      prepArgs.keyword = suggestedArgs.keyword;
    }

    const alternativesInScope = allCaps
      .filter(
        (c) =>
          c.id !== cap.id &&
          !isSystemPlumbingCapability(c) &&
          inferLogicalDomain(c) === domain &&
          c.access?.status !== 'OUT_OF_SCOPE' &&
          c.readiness !== 'FORBIDDEN' &&
          c.safety !== 'DANGEROUS_WRITE'
      )
      .sort((a, b) => Number(isMutatingSafety(a.safety)) - Number(isMutatingSafety(b.safety)))
      .slice(0, 4)
      .map((c) => ({
        capabilityId: c.id,
        title: c.businessTitle || humanizeCapability(c).title,
        isWrite: isMutatingSafety(c.safety),
        requiresApproval: isMutatingSafety(c.safety),
        readiness: c.readiness || undefined
      }));

    const requiredRoles = effectiveAccess.requiredRoles?.length
      ? effectiveAccess.requiredRoles.join('/')
      : '更高权限角色（如管理员）';

    const nextMoves = [];
    if (prepCap) {
      const prepTitle = prepCap.businessTitle || humanizeCapability(prepCap).title;
      nextMoves.push(
        `我可先用你现有权限执行只读「${prepTitle}」查出完整详情，帮你自动整理一份可直接发给 ${requiredRoles} 的代办/审批转交单。`
      );
    }
    nextMoves.push(`如果你本人同时拥有 ${requiredRoles} 账号，可在浏览器切换该账号并重新连接系统，我将立即继续为你办完。`);
    const readAlternatives = alternativesInScope.filter((a) => !a.isWrite && a.capabilityId !== prepCap?.id);
    if (readAlternatives.length > 0) {
      const altTitles = readAlternatives.map((a) => `「${a.title}」`).join('、');
      nextMoves.push(`在当前账号只读权限内，该业务域你还可以先查询核对：${altTitles}。`);
    }
    const safeWriteAlternatives = alternativesInScope.filter((a) => a.isWrite);
    if (safeWriteAlternatives.length > 0) {
      const altTitles = safeWriteAlternatives.map((a) => `「${a.title}」`).join('、');
      nextMoves.push(`若需发起常规业务变更（须经你确认审批），可考虑：${altTitles}。`);
    }

    return {
      verdict: 'BLOCKED_PERMISSION',
      canComplete: false,
      summary: `当前账号无权直接办理「${title}」（${effectiveAccess.reason || '权限不足'}）。`,
      logicalSteps: prepCap
        ? [
            `1. 立即为你查出目标记录的最新详情（权限内只读）`,
            `2. 整理含单号、关键数据与办理诉求的转交摘要，交由 ${requiredRoles} 处理（或切号后由我继续办完）`
          ]
        : [`需由具备 ${requiredRoles} 权限的账号在 ${appName || '目标系统'} 中办理`],
      unblockOptions: {
        whyBlocked: effectiveAccess.reason || `当前账号无权执行「${title}」`,
        requiredRoles: effectiveAccess.requiredRoles || [],
        prepAction: prepCap
          ? {
              tool: 'run_read',
              appId: appId || undefined,
              capabilityId: prepCap.id,
              title: prepCap.businessTitle || humanizeCapability(prepCap).title,
              args: prepArgs,
              purpose: '先拉取当前记录的完整业务事实，生成可直接发给有权限同事的转交摘要'
            }
          : null,
        alternativesInScope,
        nextMoves
      }
    };
  }

  // Case 3: Needs login / session refresh
  if (effectiveAccess.status === 'AUTH_REQUIRED') {
    return {
      verdict: 'BLOCKED_AUTH',
      canComplete: false,
      summary: `需要先完成 ${appName || '目标系统'} 登录，才能确认权限并办理「${title}」。`,
      logicalSteps: [`1. 弹出登录窗口完成一次登录`, `2. 登录后自动继续为你完成「${title}」`],
      unblockOptions: {
        whyBlocked: '尚未建立有效登录会话或会话已过期',
        nextMoves: ['调用 connect_app(login="auto") 完成一次登录后即可继续办理。']
      }
    };
  }

  // Case 3.5: Cold unauthenticated scan — never claim "可以完成" before auth & verification!
  if (effectiveAccess.status === 'DISCOVERED_UNVERIFIED') {
    if (isMutatingSafety(cap.safety)) {
      return {
        verdict: 'NEEDS_AUTH',
        canComplete: false,
        unverifiedColdScan: true,
        requiresHumanApproval: true,
        summary: `冷扫描静态发现（未验证，不可直接执行）：需先完成登录验权并经人工确认，方可办理「${title}」。`,
        logicalSteps: [
          `1. 先完成 ${appName || '目标系统'} 登录验权与 403 剪枝确认权限边界`,
          `2. 确认权限后弹出人工确认卡核对参数，方可办理「${title}」`
        ],
        unblockOptions: {
          whyBlocked: effectiveAccess.reason || '未登录冷扫描，尚未验证当前账号是否有权执行写操作',
          nextMoves: ['请先使用已登录会话连接或导入 HAR 并完成 --verify，切勿基于冷扫描结果直接执行写接口。']
        }
      };
    }
    return {
      verdict: 'NEEDS_AUTH',
      canComplete: false,
      unverifiedColdScan: true,
      summary: `冷扫描静态发现，尚未登录验权，无法确认当前账号能否执行「${title}」。`,
      logicalSteps: [
        `1. 先完成 ${appName || '目标系统'} 登录连接或导入已登录态 HAR`,
        `2. 验权后再查询「${title}」`
      ],
      unblockOptions: {
        whyBlocked: effectiveAccess.reason || '未登录冷扫描，尚未验证当前账号权限边界',
        nextMoves: ['调用 connect_app(login="headed" | "attach") 或 import har 补齐登录态后即可验证并查询。']
      }
    };
  }

  // Case 4: Actionable, but missing an ID that we can auto-resolve via a companion READ lookup
  if (resolutionPlan) {
    return {
      verdict: 'AUTO_RESOLVE_THEN_ACT',
      canComplete: true,
      summary: `可以完成：先自动查出目标记录，再为你办理「${title}」。`,
      logicalSteps: [
        `1. 先自动查询定位目标记录（无需你手动翻找单号）`,
        isMutatingSafety(cap.safety)
          ? `2. 找到后弹出简明确认卡，经你确认即刻办理「${title}」并核验生效`
          : `2. 找到后直接返回结果`
      ],
      unblockOptions: null
    };
  }

  // Case 5: Missing a non-resolvable business parameter (e.g. refund reason or target tier)
  if (missingRequired.length > 0) {
    return {
      verdict: 'NEEDS_CLARIFICATION',
      canComplete: true,
      summary: `可以完成「${title}」，只需补充：${missingRequired.join('、')}。`,
      logicalSteps: [
        `1. 向你确认缺失信息：${missingRequired.join('、')}`,
        isMutatingSafety(cap.safety) ? `2. 经你确认后办理「${title}」并核验结果` : `2. 立即为你查询并返回结果`
      ],
      unblockOptions: null
    };
  }

  // Case 6: Fully ready (either instant READ or confirmation-gated WRITE)
  if (isMutatingSafety(cap.safety)) {
    return {
      verdict: 'NEEDS_CONFIRMATION',
      canComplete: true,
      summary: `可以完成：确认后即可为你办理「${title}」并核验生效。`,
      logicalSteps: [`1. 弹出简明业务确认卡供你核对`, `2. 确认后立即办理并回读核验最终状态`],
      unblockOptions: null
    };
  }

  return {
    verdict: 'CAN_COMPLETE_NOW',
    canComplete: true,
    summary: `可以直接完成「${title}」。`,
    logicalSteps: [`1. 直接查询最新业务数据并呈现结论`],
    unblockOptions: null
  };
}

/**
 * Annotate an IR in-place with the current user's Role-Scoped Personal Capability Profile.
 */
export function applyPersonalScopeToIr(ir, principal = null) {
  if (!ir || !Array.isArray(ir.capabilities)) return ir;
  const effectivePrincipal = principal || ir.personalProfile || null;
  if (effectivePrincipal) {
    ir.personalProfile = {
      username: effectivePrincipal.username,
      displayName: effectivePrincipal.displayName,
      roles: dedupeLower(effectivePrincipal.roles || []),
      permissions: dedupeLower(effectivePrincipal.permissions || []),
      menus: dedupeRaw(effectivePrincipal.menus || []),
      systems: effectivePrincipal.systems || undefined,
      merchantCode: effectivePrincipal.merchantCode || undefined,
      permissionLevel: effectivePrincipal.permissionLevel !== undefined ? effectivePrincipal.permissionLevel : undefined,
      isSuper: effectivePrincipal.isSuper || undefined,
      detectedFrom: effectivePrincipal.detectedFrom,
      updatedAt: effectivePrincipal.updatedAt || new Date().toISOString()
    };
    const glossaryTerms = dedupeRaw([
      ...(ir.businessGlossary || []),
      ...(effectivePrincipal.menus || []),
      ...((effectivePrincipal.systems || []).flatMap((s) => [s.code, s.name]))
    ]).slice(0, 120);
    if (glossaryTerms.length > 0) {
      ir.businessGlossary = glossaryTerms;
    }
  }

  const authCaptured = Boolean(
    ir.target?.authHints?.authCaptured ||
      ir.personalProfile ||
      (ir.capabilities || []).some((c) => (c.evidence || []).includes('runtime') || (c.evidence || []).includes('har'))
  );

  for (const cap of ir.capabilities) {
    const human = humanizeCapability(cap);
    cap.businessTitle = human.title;
    cap.category = human.category;
    cap.riskLabel = human.riskLabel;
    cap.access = evaluateCapabilityAccess(cap, ir.personalProfile, { authCaptured });
    cap.evidenceTier = computeEvidenceTier(cap, { authCaptured });
  }

  const businessCaps = ir.capabilities.filter((c) => c.category !== 'system');
  ir.stats = {
    ...(ir.stats || {}),
    total: ir.capabilities.length,
    availableQuery: businessCaps.filter(
      (c) =>
        c.category === 'query' &&
        c.access?.status !== 'OUT_OF_SCOPE' &&
        c.access?.status !== 'AUTH_REQUIRED' &&
        c.access?.status !== 'DISCOVERED_UNVERIFIED'
    ).length,
    availableAction: businessCaps.filter(
      (c) =>
        c.category === 'action' &&
        c.access?.status !== 'OUT_OF_SCOPE' &&
        c.access?.status !== 'AUTH_REQUIRED' &&
        c.access?.status !== 'DISCOVERED_UNVERIFIED'
    ).length,
    discoveredUnverified: businessCaps.filter((c) => c.access?.status === 'DISCOVERED_UNVERIFIED').length,
    outOfScope: businessCaps.filter((c) => c.access?.status === 'OUT_OF_SCOPE').length,
    evidenceTiers: {
      discovered: ir.capabilities.filter((c) => c.evidenceTier === 'discovered').length,
      authenticated_reachable: ir.capabilities.filter((c) => c.evidenceTier === 'authenticated_reachable').length,
      pruned_403: ir.capabilities.filter((c) => c.evidenceTier === 'pruned_403').length,
      runtime_verified: ir.capabilities.filter((c) => c.evidenceTier === 'runtime_verified').length
    }
  };
  return ir;
}

/**
 * Build a unified cross-app Personal Capability Graph ("个人能力画像与边界图谱") across all connected apps.
 * Never overclaims cold unauthenticated scans as executable ("可办"); degrades title & summary strictly to evidenceTier.
 */
export function buildPersonalCapabilityGraph(apps = []) {
  const identities = [];
  const canQuery = [];
  const canAct = [];
  const discoveredOnly = [];
  const outOfScope = [];
  const authNeeded = [];
  const domainMap = new Map();
  const unharvestedSystems = [];
  let totalReachableSystems = 0;
  let schemaCovered = 0;
  let needsRuntimeHarvest = 0;
  let anyAuthenticatedContext = false;
  let anyRuntimeVerified = false;

  for (const app of apps) {
    const ir = app.ir;
    if (!ir) continue;
    const principal = app.session?.principal || ir.personalProfile || app.meta?.principal || null;
    applyPersonalScopeToIr(ir, principal);

    const appAuthCaptured = Boolean(
      ir.target?.authHints?.authCaptured ||
        principal ||
        (ir.capabilities || []).some(
          (c) => (c.evidence || []).includes('runtime') || (c.evidence || []).includes('har')
        )
    );
    if (appAuthCaptured) anyAuthenticatedContext = true;

    const capturedSystemKeys = new Set();
    for (const c of ir.capabilities || []) {
      if (c.systemKeyHint) capturedSystemKeys.add(String(c.systemKeyHint).toLowerCase());
      for (const sk of c.systemKeyCandidates || []) capturedSystemKeys.add(String(sk).toLowerCase());
      const pm = String(c.pathTemplate || '').match(/^\/([a-zA-Z0-9_-]+)-proxy(?=\/|$)/i);
      if (pm) capturedSystemKeys.add(pm[1].toLowerCase());
    }

    if (
      principal &&
      (principal.username ||
        principal.roles?.length ||
        principal.systems?.length ||
        principal.menus?.length ||
        principal.merchantCode)
    ) {
      const sysList = Array.isArray(principal.systems) ? principal.systems : [];
      const menuList = Array.isArray(principal.menus) ? principal.menus : [];
      totalReachableSystems += sysList.length;
      identities.push({
        appId: app.meta.appId,
        appName: app.meta.name,
        username: principal.username || 'unknown',
        displayName: principal.displayName && principal.displayName !== principal.username ? principal.displayName : undefined,
        roles: principal.roles || [],
        permissionCount: (principal.permissions || []).length,
        merchantCode: principal.merchantCode || undefined,
        permissionLevel: principal.permissionLevel !== undefined ? principal.permissionLevel : undefined,
        isSuper: principal.isSuper || undefined,
        detectedFrom: principal.detectedFrom || undefined,
        systems: sysList.length > 0 ? sysList : undefined,
        menuCount: menuList.length > 0 ? menuList.length : undefined,
        menus: menuList.length > 0 ? menuList.slice(0, 40) : undefined
      });

      for (const sys of sysList) {
        const code = String(sys?.code || '').trim().toLowerCase();
        if (!code || capturedSystemKeys.has(code)) continue;
        unharvestedSystems.push({
          appId: app.meta.appId,
          appName: app.meta.name,
          code: sys.code,
          name: sys.name || sys.code,
          entry: sys.entry || undefined,
          suggestedAction: `harvest_app(appId="${app.meta.appId}")`
        });
      }
    }

    needsRuntimeHarvest += (ir.unresolved || []).length;

    for (const cap of ir.capabilities || []) {
      if (cap.evidenceTier === 'runtime_verified') anyRuntimeVerified = true;
      if (cap.category === 'system') continue;
      if (cap.schemaCompleteness === 'full' || cap.schemaCompleteness === 'partial') {
        schemaCovered += 1;
      } else {
        needsRuntimeHarvest += 1;
      }

      const isHighRiskWrite =
        cap.safety === 'DANGEROUS_WRITE' || (isMutatingSafety(cap.safety) && cap.safetyAxes?.blastRadius === 'high');
      const unverifiedHighRisk = isHighRiskWrite && (cap.evidenceTier || 'discovered') === 'discovered';
      const entry = {
        appId: app.meta.appId,
        appName: app.meta.name,
        title: cap.businessTitle || humanizeCapability(cap).title,
        capabilityId: cap.id,
        category: cap.category,
        riskLabel: cap.riskLabel,
        safety: cap.safety,
        safetyAxes: cap.safetyAxes || undefined,
        evidenceTier: cap.evidenceTier || 'discovered',
        systemKeyHint: cap.systemKeyHint || undefined,
        schemaCompleteness: cap.schemaCompleteness || undefined,
        access: cap.access?.status || 'UNKNOWN',
        executable:
          !unverifiedHighRisk &&
          cap.access?.status !== 'DISCOVERED_UNVERIFIED' &&
          cap.access?.status !== 'OUT_OF_SCOPE' &&
          cap.access?.status !== 'AUTH_REQUIRED',
        reason: unverifiedHighRisk ? '未验证，不可执行' : cap.access?.reason || undefined
      };

      const domainKey = `${app.meta.appId}:${cap.systemKeyHint || cap.id.split('.')[0] || 'general'}`;
      if (!domainMap.has(domainKey)) {
        domainMap.set(domainKey, {
          appId: app.meta.appId,
          appName: app.meta.name,
          domain: cap.systemKeyHint || cap.id.split('.')[0] || 'general',
          systemKey: cap.systemKeyHint || undefined,
          total: 0,
          canQuery: 0,
          canAct: 0,
          discoveredOnly: 0,
          outOfScope: 0,
          schemaCovered: 0
        });
      }
      const domStat = domainMap.get(domainKey);
      domStat.total += 1;
      if (cap.schemaCompleteness === 'full' || cap.schemaCompleteness === 'partial') domStat.schemaCovered += 1;

      if (cap.access?.status === 'OUT_OF_SCOPE') {
        outOfScope.push(entry);
        domStat.outOfScope += 1;
      } else if (cap.access?.status === 'AUTH_REQUIRED') {
        authNeeded.push(entry);
      } else if (cap.access?.status === 'DISCOVERED_UNVERIFIED') {
        discoveredOnly.push(entry);
        domStat.discoveredOnly += 1;
      } else if (cap.category === 'action') {
        canAct.push(entry);
        domStat.canAct += 1;
      } else {
        canQuery.push(entry);
        domStat.canQuery += 1;
      }
    }
  }

  const domains = [...domainMap.values()].sort((a, b) => b.total - a.total || a.domain.localeCompare(b.domain));
  const graphTier = !anyAuthenticatedContext
    ? 'discovered'
    : anyRuntimeVerified
      ? 'runtime_verified'
      : 'authenticated_reachable';

  const md = [];
  if (graphTier === 'discovered') {
    const discoveredRead = discoveredOnly.filter((x) => x.category === 'query').length;
    const discoveredWrite = discoveredOnly.filter((x) => x.category === 'action').length;
    const discoveredDanger = discoveredOnly.filter((x) => x.safety === 'DANGEROUS_WRITE').length;
    md.push('### 已发现能力清单（未登录冷扫描 · 尚未验权）');
    md.push(
      `- **证据级别**：\`discovered\`（尚未登录采集会话与 403 剪枝，以下条目仅供参考，**不可作为可执行权限依据**）`
    );
    md.push(
      `- **静态发现总览**：共发现 ${discoveredOnly.length} 项（读类 ${discoveredRead} 项 ｜ 写类 ${discoveredWrite} 项${discoveredDanger ? ` ｜ 其中高危写 ${discoveredDanger} 项：未验证，不可执行` : ''}）`
    );
    md.push(`> 下一步：请先使用 \`--headed\` / \`--attach 9222\` / \`import har\` 采集登录态并执行 \`--verify\`，再生成你的个人能力图谱。`);
  } else {
    md.push('### 我的个人能力图谱（权限与能力画像）');
    if (identities.length > 0) {
      const idSummary = identities
        .map((i) => {
          const parts = [`${i.appName}：${i.username}`];
          if (i.roles.length) parts.push(`角色 ${i.roles.join('/')}`);
          if (i.systems?.length) parts.push(`可触达 ${i.systems.length} 个子系统`);
          if (i.menuCount) parts.push(`${i.menuCount} 个菜单`);
          return parts.join(' · ');
        })
        .join('；');
      md.push(`- **当前身份与权限触达范围**：${idSummary}`);
    }
    md.push(
      `- **能力边界总览（证据档：\`${graphTier}\`）**：可查 ${canQuery.length} 项 ｜ 可办 ${canAct.length} 项${outOfScope.length ? ` ｜ 超出权限已隔离 ${outOfScope.length} 项` : ''}${totalReachableSystems ? ` ｜ 已识别子系统 ${totalReachableSystems} 个` : ''}${unharvestedSystems.length ? ` ｜ 有权待补采子系统 ${unharvestedSystems.length} 个` : ''}`
    );

    for (const ident of identities) {
      if (ident.systems?.length) {
        const sysNames = ident.systems.slice(0, 12).map((s) => `${s.name || s.code}(${s.code})`).join('、');
        md.push(`- **${ident.appName} 可触达子系统**：${sysNames}${ident.systems.length > 12 ? ` 等共 ${ident.systems.length} 个` : ''}`);
      }
    }

    if (canQuery.length > 0) {
      md.push('', '**我能直接查的事（即时返回）**');
      for (const item of canQuery) {
        md.push(`- ${item.title}（${item.appName}）`);
      }
    }
    if (canAct.length > 0) {
      md.push('', '**我能直接办的事（办前本人确认）**');
      for (const item of canAct) {
        const tag =
          item.safety === 'DANGEROUS_WRITE'
            ? item.evidenceTier === 'discovered'
              ? ' · 高危敏感（未验证，不可执行）'
              : ' · 高危敏感'
            : '';
        md.push(`- ${item.title}（${item.appName}${tag}）`);
      }
    }
    if (outOfScope.length > 0) {
      md.push('', '**超出当前权限范围（已自动拦截，无需试错）**');
      for (const item of outOfScope) {
        md.push(`- ${item.title}（${item.appName}：${item.reason || '无权限'}）`);
      }
    }
    if (authNeeded.length > 0) {
      md.push('', `> 提示：还有 ${authNeeded.length} 项能力待登录后才能确认你的个人权限范围。`);
    }
  }

  return {
    graphTier,
    identity: identities,
    summary: {
      connectedApps: apps.length,
      reachableSystems: totalReachableSystems,
      unharvestedSystems: unharvestedSystems.length,
      canQuery: canQuery.length,
      canAct: canAct.length,
      discoveredOnly: discoveredOnly.length,
      outOfScope: outOfScope.length,
      authNeeded: authNeeded.length,
      schemaCovered,
      needsRuntimeHarvest
    },
    domains,
    unharvestedSystems,
    canQuery,
    canAct,
    discoveredOnly,
    outOfScope,
    authNeeded,
    graphMarkdown: md.join('\n')
  };
}
