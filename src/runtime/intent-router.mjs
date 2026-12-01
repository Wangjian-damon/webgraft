import { isMutatingSafety } from '../ir/schema.mjs';
import {
  buildResolutionPlan,
  buildTaskFeasibilityAdvisory,
  evaluateCapabilityAccess,
  humanizeCapability,
  isSystemPlumbingCapability
} from './capability-graph.mjs';

/**
 * Bilingual (English + Chinese) domain & action concept synonym groups for enterprise portals.
 * Works together with domain-agnostic BM25 + camelCase/CJK tokenization so ANY business domain
 * (ERP, call center, helpdesk, HR, finance, DevOps, logistics, CRM) routes accurately in <1ms.
 */
const CONCEPT_GROUPS = [
  { concept: 'order', terms: ['order', 'orders', 'ord', '订单', '单据', '采购单', '销售单'] },
  { concept: 'ticket', terms: ['ticket', 'tickets', 'issue', 'issues', 'incident', 'case', '工单', '问题单', '报修', '投诉'] },
  { concept: 'approve', terms: ['approve', 'approval', 'pass', 'confirm', '审批', '批准', '审核', '通过', '批了', '批一下'] },
  { concept: 'reject', terms: ['reject', 'deny', 'decline', '驳回', '拒绝', '打回'] },
  { concept: 'refund', terms: ['refund', 'refunded', 'chargeback', '退款', '退单', '退钱', '冲红'] },
  { concept: 'inventory', terms: ['inventory', 'stock', 'warehouse', 'sku', 'goods', '库存', '仓库', '货品', '备货', '余量'] },
  { concept: 'customer', terms: ['customer', 'customers', 'client', 'clients', 'buyer', 'arr', 'tier', '客户', '买家', '大客户', '会员'] },
  { concept: 'merchant', terms: ['merchant', 'merchants', 'vendor', 'supplier', 'store', 'shop', '商户', '商家', '供应商', '门店'] },
  { concept: 'user', terms: ['user', 'users', 'account', 'profile', 'member', 'staff', 'employee', '用户', '账号', '员工', '成员', '个人资料'] },
  { concept: 'agent', terms: ['agent', 'agents', 'seat', 'operator', 'rep', '坐席', '客服', '外呼员'] },
  { concept: 'call', terms: ['call', 'calling', 'aicall', 'dial', 'voice', 'callee', 'phone', '外呼', '呼叫', '拨打', '语音', '电话'] },
  { concept: 'dispatch', terms: ['dispatch', 'trigger', 'send', 'notify', 'push', 'broadcast', '派发', '下发', '发送', '触发', '推送', '发起'] },
  { concept: 'task', terms: ['task', 'tasks', 'job', 'jobs', 'schedule', 'scheduler', 'batch', 'cron', '任务', '调度', '计划', '批处理', '作业'] },
  { concept: 'start', terms: ['start', 'launch', 'run', 'execute', 'resume', 'enable', '启动', '开始', '运行', '开启', '恢复'] },
  { concept: 'stop', terms: ['stop', 'pause', 'halt', 'disable', 'abort', '停止', '暂停', '关闭', '终止', '禁用'] },
  { concept: 'upload', terms: ['upload', 'import', 'attach', 'attachment', 'file', '上传', '导入', '附件', '文件'] },
  { concept: 'export', terms: ['export', 'download', 'csv', 'excel', 'xlsx', 'pdf', '导出', '下载', '表格'] },
  { concept: 'expense', terms: ['expense', 'reimburse', 'reimbursement', 'claim', 'budget', '报销', '费用', '预算', '差旅'] },
  { concept: 'dept', terms: ['dept', 'department', 'org', 'organization', 'team', '部门', '组织', '机构', '团队'] },
  { concept: 'role', terms: ['role', 'roles', 'permission', 'permissions', 'rbac', 'auth', 'revoke', '角色', '权限', '授权', '吊销', '回收'] },
  { concept: 'menu', terms: ['menu', 'menus', 'route', 'routes', 'nav', 'sidebar', '菜单', '路由', '导航'] },
  { concept: 'dict', terms: ['dict', 'dictionary', 'enum', 'code', '字典', '码表', '枚举'] },
  { concept: 'article', terms: ['article', 'articles', 'post', 'posts', 'doc', 'content', '文章', '帖子', '内容'] },
  { concept: 'invoice', terms: ['invoice', 'invoices', 'billing', 'bill', 'payment', '账单', '发票', '结算', '付款'] },
  { concept: 'transaction', terms: ['transaction', 'transactions', 'txn', 'trade', 'deal', '交易', '流水', '成交'] },
  { concept: 'log', terms: ['log', 'logs', 'history', 'audit', 'record', 'records', '日志', '历史', '记录', '审计'] },
  { concept: 'health', terms: ['health', 'ping', 'status', 'heartbeat', 'alive', '健康', '状态', '存活', '心跳'] },
  { concept: 'summary', terms: ['summary', 'overview', 'stats', 'stat', 'dashboard', 'report', 'count', '汇总', '概览', '统计', '报表', '看板', '总览'] },
  { concept: 'detail', terms: ['detail', 'details', 'info', 'single', 'inspect', '详情', '明细', '具体', '信息'] },
  { concept: 'list', terms: ['list', 'all', 'index', 'browse', 'show', 'view', 'page', '列表', '全部', '所有', '看看', '列出', '查看', '分页'] },
  { concept: 'search', terms: ['search', 'query', 'find', 'filter', 'lookup', 'get', 'fetch', '查', '查询', '查一下', '找', '搜', '搜索', '筛选', '过滤'] },
  { concept: 'create', terms: ['create', 'add', 'new', 'insert', 'register', 'submit', '新建', '创建', '新增', '添加', '录入', '提交'] },
  { concept: 'update', terms: ['update', 'edit', 'modify', 'change', 'upgrade', 'set', 'assign', '修改', '编辑', '更新', '改成', '调整', '升级', '设置', '分配'] },
  { concept: 'delete', terms: ['delete', 'del', 'remove', 'rm', 'drop', 'cancel', '删除', '删掉', '移除', '作废', '取消'] },
  { concept: 'login', terms: ['login', 'signin', 'logout', 'signout', 'session', '登录', '登出', '退出', '会话'] },
  { concept: 'pending', terms: ['pending', 'unapproved', 'waiting', '待审批', '未审批', '待审核', '待处理', '没审批', '还没批'] },
  { concept: 'approved', terms: ['approved', 'passed', '已审批', '已通过', '已批准'] },
  { concept: 'enterprise', terms: ['enterprise', '企业版', '企业级', '大客户版'] },
  { concept: 'growth', terms: ['growth', '成长版', '标准版'] }
];

const WRITE_INTENT_CONCEPTS = new Set([
  'approve',
  'reject',
  'refund',
  'create',
  'update',
  'delete',
  'start',
  'stop',
  'dispatch',
  'upload'
]);
const READ_INTENT_CONCEPTS = new Set(['list', 'search', 'detail', 'summary', 'export', 'health']);

const BM25_STOPWORDS = new Set([
  'api', 'v1', 'v2', 'v3', 'the', 'and', 'for', 'with', 'from', 'this', 'that', 'into', 'your',
  'get', 'post', 'put', 'patch', 'delete', 'http', 'https', 'json', 'data', 'item', 'items'
]);

function lightStem(word) {
  let w = String(word || '').toLowerCase();
  if (w.length <= 3) return w;
  if (w.endsWith('ies') && w.length > 4) return `${w.slice(0, -3)}y`;
  if (w.endsWith('ing') && w.length > 5) return w.slice(0, -3);
  if (w.endsWith('ed') && w.length > 4) return w.slice(0, -2);
  if (w.endsWith('es') && w.length > 4 && /(sh|ch|x|z|s)es$/.test(w)) return w.slice(0, -2);
  if (w.endsWith('s') && !w.endsWith('ss') && w.length > 3) return w.slice(0, -1);
  return w;
}

function extractRawTokens(text) {
  const s = String(text || '');
  const latin =
    s
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .toLowerCase()
      .match(/[a-z0-9]{2,}/g) || [];
  const stemmed = latin.map(lightStem);
  const cjk = s.match(/[\u4e00-\u9fff]{1,}/g) || [];
  const cjkNgrams = [];
  for (const seg of cjk) {
    if (seg.length <= 2) {
      cjkNgrams.push(seg);
    } else {
      for (let i = 0; i < seg.length - 1; i++) {
        cjkNgrams.push(seg.slice(i, i + 2));
      }
    }
  }
  const bm25Terms = [...stemmed, ...cjkNgrams].filter((t) => !BM25_STOPWORDS.has(t));
  return { latin, stemmed, cjk, cjkNgrams, bm25Terms, lower: s.toLowerCase() };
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

  const { latin, stemmed, lower } = extractRawTokens(cleaned);
  const latinSet = new Set([...latin, ...stemmed]);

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

  // 0. Explicit key=value or key: value bindings for ANY declared parameter name
  const paramByLower = new Map(paramNames.map((p) => [p.toLowerCase(), p]));
  for (const m of text.matchAll(/\b([a-zA-Z][a-zA-Z0-9_]{1,28})\s*[:=]\s*(?:"([^"]+)"|'([^']+)'|([^\s,;，；]+))/g)) {
    const rawKey = m[1].toLowerCase();
    const rawVal = (m[2] ?? m[3] ?? m[4] ?? '').trim();
    const targetParam = paramByLower.get(rawKey);
    if (targetParam && rawVal) {
      const meta = allParams[targetParam];
      if (meta?.type === 'number' && !Number.isNaN(Number(rawVal))) suggested[targetParam] = Number(rawVal);
      else if (meta?.type === 'boolean' && (rawVal === 'true' || rawVal === 'false')) suggested[targetParam] = rawVal === 'true';
      else suggested[targetParam] = rawVal;
    }
  }

  // 1. Generic Entity ID patterns (ORD-1001, TKT-801, EXP-44, TASK-9, CUST-01, UUID)
  const idMatch =
    text.match(/\b([A-Z]{2,8}-[A-Za-z0-9_-]{2,})\b/) ||
    text.match(/\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b/i);
  if (idMatch && !/^[A-Z]{2}-[A-Z]{2,10}$/.test(idMatch[1])) {
    const idParam = Object.keys(cap.pathParams || {})[0] || paramNames.find((p) => /^id$|Id$|_id$/i.test(p));
    if (idParam && suggested[idParam] === undefined) suggested[idParam] = idMatch[1];
  }

  // 1b. Phone numbers & email addresses for heterogeneous portals (call center, CRM, HR)
  const phoneMatch = text.match(/(?<!\d)(1[3-9]\d{9}|\+\d{8,15})(?!\d)/);
  if (phoneMatch) {
    const phoneKey = paramNames.find((p) => /^(callee|phone|mobile|tel|telephone|phoneNumber)$/i.test(p));
    if (phoneKey && suggested[phoneKey] === undefined) suggested[phoneKey] = phoneMatch[1];
  }
  const emailMatch = text.match(/\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/);
  if (emailMatch) {
    const emailKey = paramNames.find((p) => /email|mail/i.test(p));
    if (emailKey && suggested[emailKey] === undefined) suggested[emailKey] = emailMatch[1];
  }

  // 1c. Pagination hints (第2页 / page 2 / limit 50 / 每页50条)
  const pageMatch = text.match(/(?:第\s*(\d+)\s*页|\bpage\s*(?:no|num|number)?\s*[=:]?\s*(\d+))/i);
  if (pageMatch) {
    const pageKey = paramNames.find((p) => /^(page|pageNo|pageNum|pageNumber|current)$/i.test(p));
    if (pageKey && suggested[pageKey] === undefined) suggested[pageKey] = Number(pageMatch[1] || pageMatch[2]);
  }
  const sizeMatch = text.match(/(?:每页\s*(\d+)\s*条?|\b(?:pageSize|limit|perPage)\s*[=:]?\s*(\d+))/i);
  if (sizeMatch) {
    const sizeKey = paramNames.find((p) => /^(pageSize|limit|size|perPage)$/i.test(p));
    if (sizeKey && suggested[sizeKey] === undefined) suggested[sizeKey] = Number(sizeMatch[1] || sizeMatch[2]);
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
 * Build a compact, token-efficient domain-grouped capability index so the host LLM can
 * accurately route requests across ANY unfamiliar enterprise domain when heuristics have low recall.
 */
export function buildCompactCapabilityIndex(appsOrIr, { maxPerDomain = 8, maxTotal = 45 } = {}) {
  const appList = Array.isArray(appsOrIr)
    ? appsOrIr
    : appsOrIr
      ? [{ meta: { appId: 'portal', name: 'portal' }, ir: appsOrIr }]
      : [];

  const result = [];
  let emitted = 0;

  for (const app of appList) {
    if (emitted >= maxTotal) break;
    const domains = {};
    for (const cap of app.ir?.capabilities || []) {
      if (emitted >= maxTotal) break;
      if (isSystemPlumbingCapability(cap)) continue;
      if (cap.access?.status === 'OUT_OF_SCOPE') continue;
      const domain = (cap.id.split('.')[0] || 'general').toLowerCase();
      if (!domains[domain]) domains[domain] = [];
      if (domains[domain].length >= maxPerDomain) continue;
      const paramNames = [
        ...Object.keys(cap.pathParams || {}),
        ...Object.keys(cap.queryParams || {}),
        ...Object.keys(cap.bodyParams || {})
      ].slice(0, 6);
      const paramBrief = paramNames.length > 0 ? ` (${paramNames.join(', ')})` : '';
      const ctTag = cap.contentType && cap.contentType !== 'application/json' ? ` <${cap.contentType}>` : '';
      domains[domain].push(`${cap.id} [${cap.safety}] ${cap.method} ${cap.pathTemplate}${paramBrief}${ctTag}`);
      emitted += 1;
    }
    if (Object.keys(domains).length > 0) {
      result.push({
        appId: app.meta?.appId || 'portal',
        appName: app.meta?.name || app.meta?.appId || 'portal',
        domains
      });
    }
  }
  return result;
}

/**
 * Route a plain-language English or Chinese user request to the best matching compiled capabilities,
 * combining bilingual concept alignment + domain-agnostic BM25 scoring + inline argument extraction.
 */
export function matchUserIntent(ir, userPrompt, { limit = 5, principal = null, appId = '', appName = '' } = {}) {
  const queryText = String(userPrompt || '').trim();
  const userTokens = extractRawTokens(queryText);
  const userConcepts = extractConcepts(queryText);
  const activePrincipal = principal || ir.personalProfile || null;

  const wantsWrite = [...userConcepts].some((c) => WRITE_INTENT_CONCEPTS.has(c));
  const wantsRead = [...userConcepts].some((c) => READ_INTENT_CONCEPTS.has(c)) && !wantsWrite;

  const caps = ir.capabilities || [];

  // Build corpus-wide IDF statistics for domain-agnostic BM25 scoring across arbitrary enterprise domains
  const capDocs = caps.map((cap) => {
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
    const tok = extractRawTokens(capText);
    const tf = new Map();
    for (const term of tok.bm25Terms) {
      tf.set(term, (tf.get(term) || 0) + 1);
    }
    return { cap, capText, tok, tf, docLen: Math.max(1, tok.bm25Terms.length) };
  });

  const df = new Map();
  let totalDocLen = 0;
  for (const d of capDocs) {
    totalDocLen += d.docLen;
    for (const term of d.tf.keys()) {
      df.set(term, (df.get(term) || 0) + 1);
    }
  }
  const N = Math.max(1, capDocs.length);
  const avgDocLen = Math.max(1, totalDocLen / N);
  const queryUniqueTerms = [...new Set(userTokens.bm25Terms)];

  const scored = [];
  for (const doc of capDocs) {
    const { cap, capText, tok, tf, docLen } = doc;
    const capTokens = new Set([...tok.latin, ...tok.stemmed]);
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

    // 2. Domain-agnostic BM25 score (unlocks arbitrary non-ERP domains: call center, HR, expense, DevOps, etc.)
    let bm25Score = 0;
    const k1 = 1.5;
    const b = 0.75;
    for (const qTerm of queryUniqueTerms) {
      const freq = tf.get(qTerm) || 0;
      if (freq === 0) continue;
      const termDf = df.get(qTerm) || 0;
      const idf = Math.log(1 + (N - termDf + 0.5) / (termDf + 0.5));
      bm25Score += idf * ((freq * (k1 + 1)) / (freq + k1 * (1 - b + b * (docLen / avgDocLen))));
    }
    if (bm25Score > 0) {
      score += Math.min(60, Math.round(bm25Score * 14));
    }

    // 2b. Direct Latin / stemmed token overlap bonus
    for (const t of new Set([...userTokens.latin, ...userTokens.stemmed])) {
      if (t.length >= 3 && !BM25_STOPWORDS.has(t) && capTokens.has(t)) {
        score += 10;
      }
    }

    // 3. Safety alignment bonus / mismatch penalty
    const capIsWrite = isMutatingSafety(cap.safety);
    if (wantsWrite && capIsWrite) score += 20;
    if (wantsWrite && !capIsWrite) score -= 12;
    if (wantsRead && !capIsWrite) score += 16;
    if (wantsRead && capIsWrite) score -= 18;

    // 4. Inline arg extraction bonus
    const { suggestedArgs, missingRequired } = extractInlineArgHints(queryText, cap);
    const extractedKeys = Object.keys(suggestedArgs);
    if (extractedKeys.length > 0) {
      score += Math.min(24, extractedKeys.length * 9);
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
        bm25Score: Math.round(bm25Score * 100) / 100,
        method: cap.method,
        pathTemplate: cap.pathTemplate,
        operationName: cap.operationName || undefined,
        contentType: cap.contentType || undefined,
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

  const needsLlmFallbackIndex = !best || best.score < 32;
  const compactIndex = needsLlmFallbackIndex
    ? buildCompactCapabilityIndex([{ meta: { appId: appId || 'portal', name: appName || 'portal' }, ir }])
    : undefined;

  return {
    query: queryText,
    detectedConcepts: [...userConcepts],
    feasibility: topFeasibility,
    recommended: best,
    candidates: top,
    compactIndex,
    guidance: !best
      ? '已接入系统里未命中确定性快捷路由。请先核对 compactIndex 中是否存在语义匹配的能力（若有，可直接调用 describe_capability 确认参数后执行）；若确实无相关能力，请参考 feasibility.unblockOptions 向用户说明原因并主动提供替代帮助。'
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
