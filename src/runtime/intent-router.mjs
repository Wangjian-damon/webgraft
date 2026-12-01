import { isMutatingSafety } from '../ir/schema.mjs';
import {
  buildResolutionPlan,
  buildTaskFeasibilityAdvisory,
  evaluateCapabilityAccess,
  humanizeCapability
} from './capability-graph.mjs';

/**
 * Bilingual (English + Chinese) domain concept synonym groups for enterprise admin portals & ERPs.
 * Enables zero-LLM, sub-millisecond intent routing when users speak in plain language.
 */
const CONCEPT_GROUPS = [
  { concept: 'order', terms: ['order', 'orders', 'ord', '订单', '单据', '工单', '采购单', '销售单'] },
  { concept: 'approve', terms: ['approve', 'approval', 'pass', 'confirm', '审批', '批准', '审核', '通过', '批了', '批一下'] },
  { concept: 'refund', terms: ['refund', 'refunded', 'chargeback', '退款', '退单', '退钱', '冲红'] },
  { concept: 'inventory', terms: ['inventory', 'stock', 'warehouse', 'sku', 'goods', '库存', '仓库', '货品', '备货', '余量'] },
  { concept: 'customer', terms: ['customer', 'customers', 'client', 'clients', 'buyer', 'arr', 'tier', '客户', '买家', '大客户', '会员'] },
  { concept: 'user', terms: ['user', 'users', 'account', 'profile', 'member', 'staff', '用户', '账号', '员工', '成员', '个人资料'] },
  { concept: 'dept', terms: ['dept', 'department', 'org', 'organization', 'team', '部门', '组织', '机构', '团队'] },
  { concept: 'role', terms: ['role', 'roles', 'permission', 'permissions', 'rbac', 'auth', '角色', '权限', '授权'] },
  { concept: 'menu', terms: ['menu', 'menus', 'route', 'routes', 'nav', 'sidebar', '菜单', '路由', '导航'] },
  { concept: 'dict', terms: ['dict', 'dictionary', 'enum', 'code', '字典', '码表', '枚举'] },
  { concept: 'article', terms: ['article', 'articles', 'post', 'posts', 'doc', 'content', '文章', '帖子', '内容'] },
  { concept: 'invoice', terms: ['invoice', 'invoices', 'billing', 'bill', 'payment', '账单', '发票', '结算', '付款'] },
  { concept: 'transaction', terms: ['transaction', 'transactions', 'txn', 'trade', 'deal', '交易', '流水', '成交'] },
  { concept: 'summary', terms: ['summary', 'overview', 'stats', 'stat', 'dashboard', 'report', 'count', '汇总', '概览', '统计', '报表', '看板', '总览'] },
  { concept: 'detail', terms: ['detail', 'details', 'info', 'single', 'inspect', '详情', '明细', '具体', '信息'] },
  { concept: 'list', terms: ['list', 'all', 'index', 'browse', 'show', 'view', '列表', '全部', '所有', '看看', '列出', '查看'] },
  { concept: 'search', terms: ['search', 'query', 'find', 'filter', 'lookup', 'get', 'fetch', '查', '查询', '查一下', '找', '搜', '搜索', '筛选', '过滤'] },
  { concept: 'create', terms: ['create', 'add', 'new', 'insert', 'register', '新建', '创建', '新增', '添加', '录入'] },
  { concept: 'update', terms: ['update', 'edit', 'modify', 'change', 'upgrade', 'set', '修改', '编辑', '更新', '改成', '调整', '升级'] },
  { concept: 'delete', terms: ['delete', 'del', 'remove', 'rm', 'drop', 'cancel', '删除', '删掉', '移除', '作废', '取消'] },
  { concept: 'login', terms: ['login', 'signin', 'logout', 'signout', 'session', '登录', '登出', '退出', '会话'] },
  { concept: 'pending', terms: ['pending', 'unapproved', 'waiting', '待审批', '未审批', '待审核', '待处理', '没审批', '还没批'] },
  { concept: 'approved', terms: ['approved', 'passed', '已审批', '已通过', '已批准'] },
  { concept: 'enterprise', terms: ['enterprise', '企业版', '企业级', '大客户版'] },
  { concept: 'growth', terms: ['growth', '成长版', '标准版'] }
];

const WRITE_INTENT_CONCEPTS = new Set(['approve', 'refund', 'create', 'update', 'delete']);
const READ_INTENT_CONCEPTS = new Set(['list', 'search', 'detail', 'summary']);

function extractRawTokens(text) {
  const s = String(text || '');
  const latin = s
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .match(/[a-z0-9]{2,}/g) || [];
  const cjk = s.match(/[\u4e00-\u9fff]{1,}/g) || [];
  return { latin, cjk, lower: s.toLowerCase() };
}

// Status modifier phrases that must NOT accidentally trigger write action verbs (e.g. "待审批" != "approve"!)
const STATUS_MODIFIER_PATTERNS = [
  { concept: 'pending', regex: /(待审批|未审批|没审批|还没批|待审核|待处理|pending\s+approval|unapproved)/gi },
  { concept: 'approved', regex: /(已审批|已审核|已通过|已批准|already\s+approved)/gi },
  { concept: 'refunded', regex: /(已退款|已退单|already\s+refunded)/gi }
];

function extractConcepts(text) {
  let cleaned = String(text || '');
  const concepts = new Set();

  for (const mod of STATUS_MODIFIER_PATTERNS) {
    if (mod.regex.test(cleaned)) {
      concepts.add(mod.concept);
      cleaned = cleaned.replace(mod.regex, ' ');
    }
  }

  const { latin, lower } = extractRawTokens(cleaned);
  const latinSet = new Set(latin);

  for (const group of CONCEPT_GROUPS) {
    for (const term of group.terms) {
      if (/^[\u4e00-\u9fff]+$/.test(term)) {
        if (lower.includes(term)) {
          concepts.add(group.concept);
          break;
        }
      } else if (latinSet.has(term) || (term.length >= 4 && lower.includes(term))) {
        concepts.add(group.concept);
        break;
      }
    }
  }
  return concepts;
}

function extractInlineArgHints(userText, cap) {
  const suggested = {};
  const text = String(userText || '');
  const lower = text.toLowerCase();
  const allParams = {
    ...(cap.pathParams || {}),
    ...(cap.queryParams || {}),
    ...(cap.bodyParams || {})
  };
  const paramNames = Object.keys(allParams);

  // 1. Entity ID patterns (ORD-1001, CUST-01, USR-42, UUID)
  const idMatch =
    text.match(/\b((?:ORD|CUST|USR|INV|TXN|TASK|PRJ)-[A-Za-z0-9_-]+)\b/i) ||
    text.match(/\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b/i);
  if (idMatch) {
    const idParam = Object.keys(cap.pathParams || {})[0] || paramNames.find((p) => /^id$|Id$/i.test(p));
    if (idParam) suggested[idParam] = idMatch[1];
  }

  // 2. Enum matching (direct English + bilingual status/tier hints)
  const userConcepts = extractConcepts(text);
  for (const [pName, meta] of Object.entries(allParams)) {
    if (Array.isArray(meta.enum) && meta.enum.length > 0) {
      for (const enumVal of meta.enum) {
        const evLower = String(enumVal).toLowerCase();
        if (lower.includes(evLower) || userConcepts.has(evLower)) {
          suggested[pName] = enumVal;
          break;
        }
      }
    }
  }
  // Fallback status/tier inference even without TS enum metadata
  if ('status' in allParams && !suggested.status) {
    if (userConcepts.has('pending')) suggested.status = 'pending';
    else if (userConcepts.has('approved')) suggested.status = 'approved';
    else if (userConcepts.has('refund')) suggested.status = 'refunded';
  }
  if ('tier' in allParams && !suggested.tier) {
    if (userConcepts.has('enterprise')) suggested.tier = 'enterprise';
    else if (userConcepts.has('growth')) suggested.tier = 'growth';
  }

  // 3. Warehouse / region codes (US-WEST, EU-CENTRAL, CN-EAST)
  const regionMatch = text.match(/\b([A-Z]{2}-[A-Z]{2,10})\b/);
  if (regionMatch && 'warehouse' in allParams) {
    suggested.warehouse = regionMatch[1];
  }

  // 4. Amount thresholds (minAmount: >10000, 大于5000, 超过10000)
  const amtMatch = text.match(/(?:>|>=|over|above|min|大于|超过|高于)\s*\$?\s*(\d{2,9})/i);
  if (amtMatch) {
    const amtKey = paramNames.find((p) => /amount|price|total|min/i.test(p));
    if (amtKey) suggested[amtKey] = Number(amtMatch[1]);
  }

  // 5. Quoted keyword or capitalized company/entity name for keyword / searchTerm
  const searchKey = paramNames.find((p) => /^(keyword|searchTerm|search|q|query|name)$/i.test(p));
  if (searchKey && !suggested[searchKey]) {
    const quoted = text.match(/["'「」『』“”]([^"'「」『』“”]{2,40})["'「」『』“”]/);
    if (quoted) {
      suggested[searchKey] = quoted[1].trim();
    } else {
      const stop = new Set(['GET', 'POST', 'PUT', 'DELETE', 'API', 'ERP', 'MCP', 'HTTP', 'JSON', 'Check', 'Find', 'List', 'Show', 'Approve', 'Refund', 'Update', 'Search', 'Orders', 'Order', 'Customers', 'Customer', 'Inventory', 'Stock']);
      const proper = text.match(/\b([A-Z][a-z]{2,20})\b/g) || [];
      const candidate = proper.find((w) => !stop.has(w) && w !== idMatch?.[1]);
      if (candidate) suggested[searchKey] = candidate;
    }
  }

  // Compute missing required parameters
  const missingRequired = [];
  for (const [pName, meta] of Object.entries(allParams)) {
    if (meta.required && (suggested[pName] === undefined || suggested[pName] === '')) {
      missingRequired.push(pName);
    }
  }

  return { suggestedArgs: suggested, missingRequired };
}

/**
 * Route a plain-language English or Chinese user request to the best matching compiled capabilities,
 * extracting inline argument hints, missing required params, and human-approval requirements.
 */
export function matchUserIntent(ir, userPrompt, { limit = 5, principal = null, appId = '', appName = '' } = {}) {
  const queryText = String(userPrompt || '').trim();
  const userTokens = extractRawTokens(queryText);
  const userConcepts = extractConcepts(queryText);
  const activePrincipal = principal || ir.personalProfile || null;

  const wantsWrite = [...userConcepts].some((c) => WRITE_INTENT_CONCEPTS.has(c));
  const wantsRead = [...userConcepts].some((c) => READ_INTENT_CONCEPTS.has(c)) && !wantsWrite;

  const scored = [];
  for (const cap of ir.capabilities || []) {
    const capText = [
      cap.id,
      cap.businessTitle || '',
      cap.pathTemplate,
      cap.symbolName || '',
      cap.operationName || '',
      cap.description || '',
      ...Object.keys(cap.pathParams || {}),
      ...Object.keys(cap.queryParams || {}),
      ...Object.keys(cap.bodyParams || {})
    ].join(' ');

    const capTokens = new Set(extractRawTokens(capText).latin);
    const capConcepts = extractConcepts(capText);

    let score = 0;
    const matchedConcepts = [];

    // 1. Direct concept overlap (weighted higher for domain entities & specific actions)
    for (const c of userConcepts) {
      if (capConcepts.has(c)) {
        const isGeneric = c === 'list' || c === 'search' || c === 'pending' || c === 'approved';
        score += isGeneric ? 18 : 35;
        matchedConcepts.push(c);
      }
    }

    // 2. Direct Latin token overlap
    for (const tok of userTokens.latin) {
      if (tok.length >= 3 && capTokens.has(tok)) {
        score += 14;
      }
    }

    // 3. Safety alignment bonus / mismatch penalty
    const capIsWrite = isMutatingSafety(cap.safety);
    if (wantsWrite && capIsWrite) score += 20;
    if (wantsWrite && !capIsWrite) score -= 12;
    if (wantsRead && !capIsWrite) score += 16;
    if (wantsRead && capIsWrite) score -= 18;

    // 4. Inline arg extraction bonus (e.g. ORD-1001 matches path param :id, minAmount matches searchOrders!)
    const { suggestedArgs, missingRequired } = extractInlineArgHints(queryText, cap);
    const extractedKeys = Object.keys(suggestedArgs);
    if (extractedKeys.length > 0) {
      score += Math.min(20, extractedKeys.length * 8);
    }

    // Penalize auth/login noise unless user explicitly asked for login/session
    if (capConcepts.has('login') && !userConcepts.has('login')) {
      score -= 30;
    }

    if (score > 10) {
      const access = evaluateCapabilityAccess(cap, activePrincipal);
      const human = humanizeCapability(cap);
      const resolutionPlan = buildResolutionPlan(ir, cap, missingRequired);
      const feasibility = buildTaskFeasibilityAdvisory({
        ir,
        appId,
        appName,
        cap,
        access,
        suggestedArgs,
        missingRequired,
        resolutionPlan
      });
      scored.push({
        capabilityId: cap.id,
        businessTitle: cap.businessTitle || human.title,
        score,
        method: cap.method,
        pathTemplate: cap.pathTemplate,
        operationName: cap.operationName || undefined,
        safety: cap.safety,
        readiness: cap.readiness || (capIsWrite ? 'APPROVAL_REQUIRED' : 'UNVERIFIED'),
        access: access.status,
        outOfScope: access.status === 'OUT_OF_SCOPE',
        outOfScopeReason: access.status === 'OUT_OF_SCOPE' ? access.reason : undefined,
        requiresHumanApproval: capIsWrite,
        description: cap.description || undefined,
        matchedConcepts,
        suggestedArgs,
        missingRequired,
        resolutionPlan: resolutionPlan || undefined,
        feasibility
      });
    }
  }

  scored.sort((a, b) => b.score - a.score);
  const top = scored.slice(0, limit);
  const best = top[0] || null;
  const topFeasibility = best
    ? best.feasibility
    : buildTaskFeasibilityAdvisory({
        ir,
        appId,
        appName,
        cap: null,
        apps: ir ? [{ meta: { appId: appId || 'portal', name: appName || 'portal' }, ir }] : []
      });

  return {
    query: queryText,
    detectedConcepts: [...userConcepts],
    feasibility: topFeasibility,
    recommended: best,
    candidates: top,
    guidance: !best
      ? '已接入系统里暂没有直接完成此任务的动作。请参考 feasibility.unblockOptions 向用户说明原因，并主动提出你能先帮他们拉取什么资料或起草什么内容。'
      : best.outOfScope
        ? `当前任务卡在权限边界：「${best.businessTitle}」（${best.outOfScopeReason || '无权限'}）。请勿弹出审批！优先执行 feasibility.unblockOptions.prepAction 拉取详情，然后直接告诉用户「做不了的原因 + 现在能怎么办（含可直接发给有权限同事的转交摘要 / 切号方案）」。`
        : best.resolutionPlan
          ? `任务可完成：按 feasibility.logicalSteps 先自动调用 ${best.resolutionPlan.lookupCapabilityId} 查出目标记录，再推进「${best.businessTitle}」。`
          : best.requiresHumanApproval
            ? `任务可完成：向用户简明说明逻辑方案并调用 run_write，由系统弹出确认卡经本人确认后办理「${best.businessTitle}」。`
            : best.missingRequired.length > 0
              ? `任务可完成，只需一句话向用户澄清缺失信息：${best.missingRequired.join('、')}。`
              : `任务可直接完成：立即执行「${best.businessTitle}」并只交付业务结论。`
  };
}
