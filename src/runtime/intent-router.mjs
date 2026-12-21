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
  { concept: 'merchant', terms: ['merchant', 'merchants', 'vendor', 'supplier', 'store', 'shop', 'org', 'organization', 'tenant', '商户', '商家', '机构', '机构树', '组织树', '供应商', '门店'] },
  { concept: 'user', terms: ['user', 'users', 'account', 'profile', 'member', 'staff', 'employee', '用户', '账号', '员工', '成员', '个人资料'] },
  { concept: 'password', terms: ['password', 'passwd', 'pwd', 'secret', 'credential', '密码', '口令'] },
  { concept: 'verify', terms: ['verify', 'validate', 'check', 'confirm_pwd', '校验', '验证', '核验', '检查'] },
  { concept: 'pay', terms: ['pay', 'payment', 'payout', 'wallet', 'cashier', '支付', '付款', '打款', '收款'] },
  { concept: 'env', terms: ['env', 'envs', 'environment', 'environments', 'staging', 'preprod', 'sandbox', 'uat', '环境', '测试环境', '预发布', '生产环境', '灰度'] },
  { concept: 'support_env', terms: ['support-envs', 'support_envs', 'supportenvs', '测试和预发布', '测试环境', '预发布', '支持的环境', '可选环境'] },
  { concept: 'portal', terms: ['home', 'portal', 'system', 'systems', 'workspace', '后台', '哪些后台', '系统清单', '首页', '入口', '能进', '可访问'] },
  { concept: 'agent', terms: ['agent', 'agents', 'seat', 'operator', 'rep', '坐席', '客服', '外呼员'] },
  { concept: 'call', terms: ['call', 'calling', 'aicall', 'dial', 'voice', 'callee', 'phone', '外呼', '呼叫', '拨打', '语音', '电话'] },
  { concept: 'dispatch', terms: ['dispatch', 'trigger', 'send', 'notify', 'push', 'broadcast', '派发', '下发', '发送', '触发', '推送', '发起', '发消息', '发微信', '发邮件', '发短信', '发一封'] },
  { concept: 'task', terms: ['task', 'tasks', 'job', 'jobs', 'schedule', 'scheduler', 'batch', 'cron', '任务', '调度', '计划', '批处理', '作业'] },
  { concept: 'pipeline', terms: ['pipeline', 'pipelines', 'workflow', 'workflows', 'ci', 'cd', '流水线'] },
  { concept: 'deploy', terms: ['deploy', 'deployment', 'deployments', 'release', '部署', '发布'] },
  { concept: 'start', terms: ['start', 'launch', 'run', 'execute', 'resume', 'enable', 'restart', '启动', '开始', '运行', '开启', '启用', '恢复', '重启'] },
  { concept: 'stop', terms: ['stop', 'pause', 'halt', 'disable', 'abort', '停用', '停止', '暂停', '关闭', '终止', '禁用'] },
  { concept: 'reset', terms: ['reset', 'reinit', 'clear', 'clean', 'wipe', '重置', '清空', '清除', '复位'] },
  { concept: 'bind', terms: ['bind', 'unbind', 'link', 'unlink', 'sync', '绑定', '解绑', '同步'] },
  { concept: 'lock', terms: ['lock', 'unlock', 'freeze', 'unfreeze', '锁定', '解锁', '冻结', '解冻'] },
  { concept: 'revoke', terms: ['revoke', 'ban', 'grant', '吊销', '回收', '封禁', '撤回'] },
  { concept: 'upload', terms: ['upload', 'import', 'attach', 'attachment', 'file', '上传', '导入', '附件', '文件'] },
  { concept: 'export', terms: ['export', 'download', 'csv', 'excel', 'xlsx', 'pdf', '导出', '下载', '表格'] },
  { concept: 'expense', terms: ['expense', 'reimburse', 'reimbursement', 'claim', 'budget', '报销', '费用', '预算', '差旅'] },
  { concept: 'leave', terms: ['leave', 'vacation', 'pto', 'dayoff', '请假', '休假', '年假', '病假', '调休', '事假'] },
  { concept: 'chat_message', terms: ['wechat', 'slack', 'telegram', 'whatsapp', 'dingtalk', 'feishu', 'lark', 'email', 'mail', 'sms', '微信', '微信消息', '私信', '聊天消息', '发邮件', '邮件', '短信', '发短信'] },
  { concept: 'dept', terms: ['dept', 'department', 'team', '部门', '团队'] },
  { concept: 'role', terms: ['role', 'roles', 'permission', 'permissions', 'rbac', 'auth', '角色', '权限', '授权'] },
  { concept: 'menu', terms: ['menu', 'menus', 'route', 'routes', 'nav', 'sidebar', '菜单', '路由', '导航'] },
  { concept: 'dict', terms: ['dict', 'dictionary', 'enum', 'code', '字典', '码表', '枚举'] },
  { concept: 'article', terms: ['article', 'articles', 'post', 'posts', 'doc', 'content', '文章', '帖子', '内容'] },
  { concept: 'invoice', terms: ['invoice', 'invoices', 'billing', 'bill', 'payment', '账单', '发票', '结算', '付款'] },
  { concept: 'transaction', terms: ['transaction', 'transactions', 'txn', 'trade', 'deal', '交易', '流水', '成交'] },
  { concept: 'log', terms: ['log', 'logs', 'history', 'audit', 'record', 'records', '日志', '历史', '记录', '审计'] },
  { concept: 'health', terms: ['health', 'ping', 'status', 'heartbeat', 'alive', '健康', '状态', '存活', '心跳'] },
  { concept: 'summary', terms: ['summary', 'overview', 'stats', 'stat', 'dashboard', 'report', 'count', '汇总', '概览', '统计', '报表', '看板', '总览'] },
  { concept: 'detail', terms: ['detail', 'details', 'info', 'single', 'inspect', '详情', '明细', '具体', '信息'] },
  { concept: 'list', terms: ['list', 'all', 'index', 'browse', 'show', 'view', 'page', '列表', '全部', '所有', '看看', '看一下', '列出', '查看', '分页'] },
  { concept: 'search', terms: ['search', 'query', 'find', 'filter', 'lookup', 'get', 'fetch', '查', '查询', '查一下', '找', '搜', '搜索', '筛选', '过滤'] },
  { concept: 'create', terms: ['create', 'add', 'new', 'insert', 'register', 'submit', 'apply', '新建', '创建', '新增', '添加', '录入', '提交', '申请', '提单'] },
  { concept: 'update', terms: ['update', 'edit', 'modify', 'change', 'upgrade', 'escalate', 'set', 'assign', '修改', '编辑', '更新', '改成', '调整', '升级', '设置', '分配'] },
  { concept: 'delete', terms: ['delete', 'del', 'remove', 'rm', 'drop', 'cancel', 'terminate', '删除', '删掉', '移除', '作废', '取消'] },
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
  'reset',
  'bind',
  'lock',
  'revoke',
  'dispatch',
  'upload'
]);
const READ_INTENT_CONCEPTS = new Set(['list', 'search', 'detail', 'summary', 'export', 'health']);
const GENERIC_INTENT_CONCEPTS = new Set(['list', 'search', 'detail', 'summary', 'pending', 'approved']);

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
  /** @type {string[]} */
  const latin = (
    s
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .toLowerCase()
      .match(/[a-z0-9]{2,}/g) || []
  ).filter((t) => !/^\d+$/.test(t));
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

// Status modifier & history-noun phrases that must NOT accidentally trigger write action verbs (e.g. "待审批" != "approve", "发送历史" != "dispatch"!)
const STATUS_MODIFIER_PATTERNS = [
  { concept: 'pending', regex: /(待审批|未审批|没审批|还没批|待审核|待处理|pending\s+approval|unapproved)/gi },
  { concept: 'approved', regex: /(已经?审批(?:通过)?|已经?审核(?:通过)?|已经?通过|已经?批准|already\s+approved|\bapproved\b)/gi },
  { concept: 'refunded', regex: /(已经?退款|已经?退单|already\s+refunded|\brefunded\b)/gi }
];
const HISTORY_LOG_QUERY_RE = /(发送|外呼|拨打|修改|变更|更新|删除|审批|操作|派发|推送|部署)(历史|日志|记录|明细|流水)|\b(?:send|update|audit|change|deploy|operation)\s*(?:history|logs?|records?)\b/i;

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
  const allParams = Object.assign(
    Object.create(null),
    cap.pathParams || {},
    cap.queryParams || {},
    cap.bodyParams || {}
  );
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

  // 2. Enum matching (Pass 1: Chinese/English enumLabels priority; Pass 2: bounded raw enum values!)
  const userConcepts = extractConcepts(text);
  for (const [pName, meta] of Object.entries(allParams)) {
    if (suggested[pName] !== undefined || !meta || typeof meta !== 'object') continue;
    if (Array.isArray(meta.enum) && meta.enum.length > 0) {
      // Pass 1: Match enumLabels first (so numeric codes like "1" in "1天病假" NEVER shadow label "病假" -> "2"!)
      if (meta.enumLabels && typeof meta.enumLabels === 'object') {
        for (const enumVal of meta.enum) {
          const evStr = String(enumVal);
          const label = Object.hasOwn(meta.enumLabels, evStr) ? meta.enumLabels[evStr] : '';
          const labelLower = String(label || '').trim().toLowerCase();
          if (labelLower.length >= 2 && lower.includes(labelLower)) {
            suggested[pName] = enumVal;
            break;
          }
        }
      }
      // Pass 2: Fallback to raw enum value with safe length & boundary rules (never match "" or bare single/digit substrings!)
      if (suggested[pName] === undefined) {
        for (const enumVal of meta.enum) {
          const evStr = String(enumVal);
          const evLower = evStr.trim().toLowerCase();
          if (!evLower) continue;
          if (userConcepts.has(evLower)) {
            suggested[pName] = enumVal;
            break;
          }
          if (evLower.length >= 2 && !/^\d+$/.test(evLower)) {
            if (/^[a-z0-9_-]+$/.test(evLower)) {
              const escaped = evLower.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
              if (new RegExp(`(?<![a-z0-9])${escaped}(?![a-z0-9])`, 'i').test(lower)) {
                suggested[pName] = enumVal;
                break;
              }
            } else if (lower.includes(evLower)) {
              suggested[pName] = enumVal;
              break;
            }
          }
        }
      }
    }
  }
  // 2b. Duration days & ISO date extraction for OA/HR workflows (e.g. "2天", "两天", "3 days", "2026-12-22" — never hijack "12月25日"!)
  const daysKey = paramNames.find((p) => /^(days|leaveDays|durationDays|numDays)$/i.test(p));
  if (daysKey && suggested[daysKey] === undefined) {
    const numDayM = text.match(/(\d+(?:\.\d+)?)\s*(?:天|个工作日|days?\b)/i);
    if (numDayM) {
      suggested[daysKey] = Number(numDayM[1]);
    } else {
      const zhNumMap = { 半: 0.5, 一: 1, 两: 2, 二: 2, 三: 3, 四: 4, 五: 5, 六: 6, 七: 7 };
      const zhDayM = text.match(/([半一两二三四五六七])\s*天/);
      if (zhDayM && zhNumMap[zhDayM[1]] !== undefined) {
        suggested[daysKey] = zhNumMap[zhDayM[1]];
      }
    }
  }
  const dateKey = paramNames.find((p) => /^(startDate|date|beginDate|fromDate)$/i.test(p));
  if (dateKey && suggested[dateKey] === undefined) {
    const isoDateM = text.match(/\b(20\d{2}-\d{2}-\d{2})\b/);
    if (isoDateM) suggested[dateKey] = isoDateM[1];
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
    if (meta && typeof meta === 'object' && meta.required && (suggested[pName] === undefined || suggested[pName] === '')) {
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
    const wfEntries = [];
    for (const wf of app.ir?.workflows || []) {
      if (emitted >= maxTotal) break;
      const wfWrite = Boolean(wf.approvalCollapse?.requiresApproval || (wf.steps || []).some((s) => isMutatingSafety(s.safety)));
      const inpNames = (wf.inputs || []).map((i) => (typeof i === 'string' ? i : i?.name)).filter(Boolean).slice(0, 6);
      const inpBrief = inpNames.length > 0 ? ` (${inpNames.join(', ')})` : '';
      const goalSuffix = wf.goal ? ` — ${wf.goal}` : '';
      wfEntries.push(
        `${wf.id} [WORKFLOW:${wfWrite ? 'WRITE' : 'READ'} · ${wf.steps?.length || 0} steps]${inpBrief}${goalSuffix}`
      );
      emitted += 1;
    }
    const domains = Object.create(null);
    for (const cap of app.ir?.capabilities || []) {
      if (emitted >= maxTotal) break;
      if (isSystemPlumbingCapability(cap)) continue;
      if (cap.access?.status === 'OUT_OF_SCOPE') continue;
      const domain = (cap.id.split('.')[0] || 'general').toLowerCase();
      if (!Object.hasOwn(domains, domain)) domains[domain] = [];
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
    if (Object.keys(domains).length > 0 || wfEntries.length > 0) {
      result.push({
        appId: app.meta?.appId || 'portal',
        appName: app.meta?.name || app.meta?.appId || 'portal',
        ...(wfEntries.length > 0 ? { workflows: wfEntries } : {}),
        domains: { ...domains }
      });
    }
  }
  return result;
}

/**
 * Route a plain-language English or Chinese user request to the best matching compiled capabilities,
 * combining bilingual concept alignment + domain-agnostic BM25 scoring + portal business glossary +
 * hard write-intent safety isolation (a write intent can NEVER silently downgrade to a READ endpoint).
 */
export function matchUserIntent(ir, userPrompt, { limit = 5, principal = null, appId = '', appName = '' } = {}) {
  const queryText = String(userPrompt || '').trim();
  const userTokens = extractRawTokens(queryText);
  const userConcepts = extractConcepts(queryText);
  const activePrincipal = principal || ir.personalProfile || null;

  const hasExplicitReadConcept = [...userConcepts].some((c) => READ_INTENT_CONCEPTS.has(c));
  const isImperativeDeleteLog = userConcepts.has('delete') && !hasExplicitReadConcept;
  const isHistoryLogQuery =
    !isImperativeDeleteLog &&
    HISTORY_LOG_QUERY_RE.test(queryText) &&
    (hasExplicitReadConcept || userConcepts.has('log'));
  const wantsWrite = !isHistoryLogQuery && [...userConcepts].some((c) => WRITE_INTENT_CONCEPTS.has(c));
  const userWriteActions = wantsWrite ? [...userConcepts].filter((c) => WRITE_INTENT_CONCEPTS.has(c)) : [];
  const userEntityConcepts = [...userConcepts].filter(
    (c) => !WRITE_INTENT_CONCEPTS.has(c) && !READ_INTENT_CONCEPTS.has(c) && !GENERIC_INTENT_CONCEPTS.has(c)
  );
  const wantsRead = [...userConcepts].some((c) => READ_INTENT_CONCEPTS.has(c)) && !wantsWrite;

  const isCompatibleWriteAction = (uAct, cAct) => {
    if (uAct === cAct) return true;
    // Password/credential modification ("修改密码") cleanly aligns with reset endpoints
    if ((uAct === 'update' && cAct === 'reset') || (uAct === 'reset' && cAct === 'update')) {
      return userConcepts.has('password');
    }
    return false;
  };

  const caps = ir.capabilities || [];
  const workflows = Array.isArray(ir.workflows) ? ir.workflows : [];
  const glossarySystems = activePrincipal?.systems || ir.personalProfile?.systems || [];
  const glossaryMenus = activePrincipal?.menus || ir.personalProfile?.menus || [];

  // Build corpus-wide IDF statistics across BOTH atomic capabilities and composite workflows
  const capDocs = caps.map((cap) => {
    const human = humanizeCapability(cap);
    const domain = (cap.id.split('.')[0] || '').toLowerCase();
    const matchedSystemLabels = glossarySystems
      .filter((s) => s.code && (domain.includes(s.code.toLowerCase()) || (cap.pathTemplate || '').toLowerCase().includes(s.code.toLowerCase())))
      .map((s) => `${s.code} ${s.name}`);
    const isPrincipalSourceCap = Boolean(
      activePrincipal?.detectedFrom && cap.pathTemplate && activePrincipal.detectedFrom === cap.pathTemplate
    );
    const matchedMenuLabels = glossaryMenus
      .filter((m) => m && domain && m.toLowerCase().includes(domain))
      .slice(0, 6);

    const capText = [
      cap.id,
      cap.businessTitle || human.title || '',
      cap.pathTemplate,
      cap.symbolName || '',
      cap.operationName || '',
      cap.actionKey || '',
      cap.description || '',
      ...(isPrincipalSourceCap ? ['当前账号', '已授权系统', '可访问后台', '系统清单', ...glossarySystems.slice(0, 12).map((s) => `${s.code} ${s.name}`)] : []),
      ...matchedSystemLabels,
      ...matchedMenuLabels,
      ...Object.keys(cap.pathParams || {}),
      ...Object.keys(cap.queryParams || {}),
      ...Object.keys(cap.bodyParams || {})
    ].join(' ');
    const tok = extractRawTokens(capText);
    const tf = new Map();
    for (const term of tok.bm25Terms) {
      tf.set(term, (tf.get(term) || 0) + 1);
    }
    return { cap, human, capText, tok, tf, docLen: Math.max(1, tok.bm25Terms.length) };
  });

  const wfDocs = workflows.map((wf) => {
    const inputTexts = (wf.inputs || []).flatMap((inp) => {
      const name = typeof inp === 'string' ? inp : inp?.name || '';
      const labels = inp?.enumLabels ? Object.values(inp.enumLabels) : [];
      return [name, ...labels];
    });
    const stepTexts = (wf.steps || []).flatMap((s) => [s.path || '', s.actionKey || '']);
    const wfText = [wf.id, wf.goal || '', ...stepTexts, ...inputTexts].join(' ');
    const tok = extractRawTokens(wfText);
    const tf = new Map();
    for (const term of tok.bm25Terms) {
      tf.set(term, (tf.get(term) || 0) + 1);
    }
    return { wf, wfText, tok, tf, docLen: Math.max(1, tok.bm25Terms.length) };
  });

  const df = new Map();
  let totalDocLen = 0;
  for (const d of [...capDocs, ...wfDocs]) {
    totalDocLen += d.docLen;
    for (const term of d.tf.keys()) {
      df.set(term, (df.get(term) || 0) + 1);
    }
  }
  const N = Math.max(1, capDocs.length + wfDocs.length);
  const avgDocLen = Math.max(1, totalDocLen / N);
  const queryUniqueTerms = [...new Set(userTokens.bm25Terms)];

  const scored = [];
  for (const doc of capDocs) {
    const { cap, human, capText, tok, tf, docLen } = doc;
    const capIsWrite = isMutatingSafety(cap.safety);

    // P0 SAFETY INVARIANT: A detected write intent must NEVER route to a READ / READ_POST capability!
    if (wantsWrite && !capIsWrite) continue;

    const capTokens = new Set([...tok.latin, ...tok.stemmed]);
    const capConcepts = extractConcepts(capText);
    // Channel safety: never hijack an explicit external chat/email request ("发微信消息") onto an unrelated internal API!
    if (userConcepts.has('chat_message') && !capConcepts.has('chat_message')) continue;

    // P0 WRITE-ACTION PRECISION INVARIANT:
    // When the user asks for an explicit write verb (e.g. delete / stop / reset / refund), NEVER mis-route onto
    // an orthogonal write capability (e.g. "删除订单" -> approveOrder, "作废工单" -> escalateTicket, "禁用商户" -> terminateEmployee)!
    if (wantsWrite && userWriteActions.length > 0) {
      const capWriteActions = [...capConcepts].filter((c) => WRITE_INTENT_CONCEPTS.has(c));
      const hasEntityOverlap = userEntityConcepts.some((ec) => capConcepts.has(ec));
      const hasDirectLatinEntity = [...new Set([...userTokens.latin, ...userTokens.stemmed])].some(
        (t) => t.length >= 3 && !BM25_STOPWORDS.has(t) && capTokens.has(t)
      );
      if (capWriteActions.length > 0) {
        const actionCompatible = userWriteActions.some((ua) => capWriteActions.some((ca) => isCompatibleWriteAction(ua, ca)));
        if (!actionCompatible) continue;
      }
      // If user named explicit business entity(s) (e.g. "库存", "商户", "日志"), require concept OR direct Latin entity overlap on WRITE
      if (userEntityConcepts.length > 0 && !hasEntityOverlap && !hasDirectLatinEntity) {
        continue;
      }
    }

    let score = 0;
    const matchedConcepts = [];
    const specificMatchedConcepts = [];

    // 1. Direct concept overlap (weighted higher for domain entities & specific actions)
    for (const c of userConcepts) {
      if (capConcepts.has(c)) {
        const isGeneric = GENERIC_INTENT_CONCEPTS.has(c);
        score += isGeneric ? 14 : 35;
        matchedConcepts.push(c);
        if (!isGeneric) specificMatchedConcepts.push(c);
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
    let directLatinHits = 0;
    for (const t of new Set([...userTokens.latin, ...userTokens.stemmed])) {
      if (t.length >= 3 && !BM25_STOPWORDS.has(t) && capTokens.has(t)) {
        score += 10;
        directLatinHits += 1;
      }
    }

    // 4. Inline arg extraction bonus
    const { suggestedArgs, missingRequired } = extractInlineArgHints(queryText, cap);
    const extractedKeys = Object.keys(suggestedArgs);
    if (extractedKeys.length > 0) {
      score += Math.min(24, extractedKeys.length * 9);
    }

    // Require at least ONE specific domain/entity/term/arg signal before applying generic safety bonuses!
    // Prevents BM25=0 generic READ queries from awarding +16 to arbitrary GET endpoints.
    const hasSpecificSignal =
      bm25Score > 0 || specificMatchedConcepts.length > 0 || directLatinHits > 0 || extractedKeys.length > 0;

    if (!hasSpecificSignal) continue;

    // 3. Safety alignment bonus / mismatch penalty (applied ONLY when specific evidence exists)
    if (wantsWrite && capIsWrite) score += 20;
    if (wantsRead && !capIsWrite) score += 16;
    if (wantsRead && capIsWrite) score -= 18;

    // Penalize unrelated account.* endpoints when user did not ask about accounts/users
    if (/^account\./i.test(cap.id) && !userConcepts.has('user') && !userTokens.latin.includes('account')) {
      score -= 10;
    }

    // Action-conflict penalty: when user asks to mutate (reset/update/modify/delete) without asking to verify/check,
    // penalize verification/check endpoints (e.g. verify_pay_pwd must not outrank common.pwd for "重置用户密码"!)
    const capIdAndPathLower = `${cap.id} ${cap.pathTemplate} ${cap.symbolName || ''}`.toLowerCase();
    const isVerifyEndpoint = /(^|[_./-])(verify|check|validate)($|[_./-])/.test(capIdAndPathLower);
    if (wantsWrite && !userConcepts.has('verify') && isVerifyEndpoint) {
      score -= 36;
    }

    // Specialized-qualifier mismatch penalty: penalize specialized sub-domain qualifiers (e.g. pay/payment, sms, captcha)
    // when the user did NOT ask for that specialized domain!
    const isPaySpecialized = /(^|[_./-])(pay|payment|payout|wallet)($|[_./-])/.test(capIdAndPathLower);
    if (isPaySpecialized && !userConcepts.has('pay') && !userConcepts.has('invoice') && !userConcepts.has('refund')) {
      score -= 18;
    }

    // Penalize auth/login noise unless user explicitly asked for login/session
    if (capConcepts.has('login') && !userConcepts.has('login')) {
      score -= 30;
    }

    if (score > 10) {
      const access = evaluateCapabilityAccess(cap, activePrincipal, {
        authCaptured: Boolean(ir.target?.authHints?.authCaptured || activePrincipal)
      });
      const resolutionPlan = buildResolutionPlan(ir, cap, missingRequired);
      const lowSpecificity = bm25Score === 0 && specificMatchedConcepts.length === 0 && directLatinHits === 0;
      const feasibility = lowSpecificity
        ? {
            verdict: wantsWrite ? 'AMBIGUOUS_WRITE_INTENT' : 'AMBIGUOUS_INTENT',
            canComplete: false,
            summary: `匹配证据偏弱（BM25=0），为避免误调用「${cap.businessTitle || human.title}」，请先结合能力索引核对目标接口或向用户澄清。`,
            logicalSteps: ['1. 对照 compactIndex 核验语义最匹配的目标接口', '2. 确认无误后再调用 describe_capability / run_read / run_write'],
            unblockOptions: null
          }
        : buildTaskFeasibilityAdvisory({
            ir,
            appId,
            appName,
            cap,
            access,
            suggestedArgs,
            missingRequired,
            resolutionPlan
          });
      const blockedForExec =
        access.status === 'OUT_OF_SCOPE' ||
        access.status === 'DISCOVERED_UNVERIFIED' ||
        access.status === 'AUTH_REQUIRED' ||
        feasibility?.canComplete === false;
      scored.push({
        kind: 'capability',
        capabilityId: cap.id,
        businessTitle: cap.businessTitle || human.title,
        score,
        bm25Score: Math.round(bm25Score * 100) / 100,
        ambiguous: lowSpecificity || undefined,
        method: cap.method,
        pathTemplate: cap.pathTemplate,
        operationName: cap.operationName || undefined,
        actionKey: cap.actionKey || undefined,
        contentType: cap.contentType || undefined,
        safety: cap.safety,
        readiness: cap.readiness || (capIsWrite ? 'APPROVAL_REQUIRED' : 'UNVERIFIED'),
        access: access.status,
        outOfScope: access.status === 'OUT_OF_SCOPE',
        outOfScopeReason: access.status === 'OUT_OF_SCOPE' ? access.reason : undefined,
        requiresHumanApproval: capIsWrite,
        recommendedTool: blockedForExec ? null : capIsWrite ? 'run_write' : 'run_read',
        description: cap.description || undefined,
        matchedConcepts,
        specificMatchedConcepts,
        suggestedArgs,
        missingRequired,
        resolutionPlan: resolutionPlan || undefined,
        feasibility
      });
    }
  }

  // Score compiled Composite Business Workflows with Composite-First priority over raw single steps!
  // Explicit authCaptured === false ALWAYS remains unverified even if stale principal metadata exists!
  const authCapturedForWf =
    ir.target?.authHints?.authCaptured !== false && Boolean(ir.target?.authHints?.authCaptured || activePrincipal);
  for (const wDoc of wfDocs) {
    const { wf, wfText, tok, tf, docLen } = wDoc;
    const wfIsWrite = Boolean(
      wf.approvalCollapse?.requiresApproval || (wf.steps || []).some((s) => isMutatingSafety(s.safety))
    );
    const wfSafety = (wf.steps || []).some((s) => s.safety === 'DANGEROUS_WRITE')
      ? 'DANGEROUS_WRITE'
      : wfIsWrite
        ? 'WRITE'
        : 'READ';

    // P0 SAFETY INVARIANT: Write intent MUST NEVER route to a read-only workflow!
    if (wantsWrite && !wfIsWrite) continue;

    const wfTokens = new Set([...tok.latin, ...tok.stemmed]);
    const wfConcepts = extractConcepts(wfText);
    if (userConcepts.has('chat_message') && !wfConcepts.has('chat_message')) continue;

    // P0 WRITE-ACTION PRECISION INVARIANT for workflows (e.g. "删除请假" must NOT match submitLeave!)
    if (wantsWrite && userWriteActions.length > 0) {
      const wfWriteActions = [...wfConcepts].filter((c) => WRITE_INTENT_CONCEPTS.has(c));
      const hasEntityOverlap = userEntityConcepts.some((ec) => wfConcepts.has(ec));
      const hasDirectLatinEntity = [...new Set([...userTokens.latin, ...userTokens.stemmed])].some(
        (t) => t.length >= 3 && !BM25_STOPWORDS.has(t) && wfTokens.has(t)
      );
      if (wfWriteActions.length > 0) {
        const actionCompatible = userWriteActions.some((ua) => wfWriteActions.some((wa) => isCompatibleWriteAction(ua, wa)));
        if (!actionCompatible) continue;
      }
      if (userEntityConcepts.length > 0 && !hasEntityOverlap && !hasDirectLatinEntity) {
        continue;
      }
    }

    let score = 0;
    const matchedConcepts = [];
    const specificMatchedConcepts = [];
    for (const c of userConcepts) {
      if (wfConcepts.has(c)) {
        const isGeneric = GENERIC_INTENT_CONCEPTS.has(c);
        score += isGeneric ? 14 : 35;
        matchedConcepts.push(c);
        if (!isGeneric) specificMatchedConcepts.push(c);
      }
    }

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
    if (bm25Score > 0) score += Math.min(60, Math.round(bm25Score * 14));

    let directLatinHits = 0;
    for (const t of new Set([...userTokens.latin, ...userTokens.stemmed])) {
      if (t.length >= 3 && !BM25_STOPWORDS.has(t) && wfTokens.has(t)) {
        score += 10;
        directLatinHits += 1;
      }
    }

    // Inline arg extraction across workflow user inputs (including enumLabels & days/dates!)
    const syntheticBodyParams = Object.create(null);
    for (const inp of wf.inputs || []) {
      const name = typeof inp === 'string' ? inp : inp?.name;
      if (!name || name === '__proto__' || name === 'constructor' || name === 'prototype') continue;
      syntheticBodyParams[name] = {
        type: (typeof inp === 'object' && inp?.type) || 'string',
        required: typeof inp === 'object' ? inp?.required !== false : true,
        enum: typeof inp === 'object' ? inp?.enum : undefined,
        enumLabels: typeof inp === 'object' ? inp?.enumLabels : undefined
      };
    }
    const { suggestedArgs, missingRequired } = extractInlineArgHints(queryText, { bodyParams: syntheticBodyParams });
    const extractedKeys = Object.keys(suggestedArgs);
    if (extractedKeys.length > 0) score += Math.min(24, extractedKeys.length * 9);

    const hasSpecificSignal =
      bm25Score > 0 || specificMatchedConcepts.length > 0 || directLatinHits > 0 || extractedKeys.length > 0;
    if (!hasSpecificSignal) continue;

    // Polarity alignment + Composite-First preference (only boost read workflows when >=2 specific concepts or strong BM25 match,
    // so simple filtered atomic list queries like "待审批报销单列表" are never hijacked by unrelated summary workflows!)
    const strongCompositeMatch = specificMatchedConcepts.length >= 2 || bm25Score >= 2.2;
    if (wantsWrite && wfIsWrite) score += 20 + 16;
    else if (wantsRead && !wfIsWrite) score += 16 + (strongCompositeMatch ? 14 : 0);
    else if (!wantsWrite && !wantsRead && !wfIsWrite) score += strongCompositeMatch ? 12 : 0;
    else if (wantsRead && wfIsWrite) score -= 24;

    if (score > 10) {
      const title = wf.goal || wf.id;
      const lowSpecificity = bm25Score === 0 && specificMatchedConcepts.length === 0 && directLatinHits === 0;
      const accessStatus = authCapturedForWf ? 'ALLOWED' : 'DISCOVERED_UNVERIFIED';
      let feasibility;
      if (lowSpecificity) {
        feasibility = {
          verdict: wantsWrite ? 'AMBIGUOUS_WRITE_INTENT' : 'AMBIGUOUS_INTENT',
          canComplete: false,
          summary: `匹配证据偏弱，请先确认是否要执行组合业务流「${title}」。`,
          logicalSteps: ['1. 对照 compactIndex.workflows 确认目标业务流', '2. 确认无误后调用 run_workflow'],
          unblockOptions: null
        };
      } else if (!authCapturedForWf) {
        feasibility = {
          verdict: 'NEEDS_AUTH',
          canComplete: false,
          unverifiedColdScan: true,
          summary: `未验证，不可直接执行组合业务流「${title}」：尚未捕获有效登录态，请先完成登录连接。`,
          logicalSteps: ['1. 调用 connect_app(login="headed"|"attach") 或导入带登录态 HAR', '2. 验权后再执行 run_workflow'],
          unblockOptions: null
        };
      } else if (wfIsWrite) {
        feasibility = {
          verdict: missingRequired.length > 0 ? 'NEEDS_CLARIFICATION' : 'NEEDS_CONFIRMATION',
          canComplete: true,
          summary: `已匹配 ${wf.steps?.length || 0} 步组合业务流「${title}」（前置校验与令牌自动解析，合并为 1 次人工确认）。`,
          logicalSteps: [
            ...(missingRequired.length > 0 ? [`1. 补齐业务入参：${missingRequired.join('、')}`] : []),
            `调用 run_workflow(workflowId="${wf.id}")：静默执行前置读取与令牌绑定 → 弹出 1 次人工确认 → 完成写入。`
          ],
          unblockOptions: null
        };
      } else {
        feasibility = {
          verdict: missingRequired.length > 0 ? 'NEEDS_CLARIFICATION' : 'CAN_COMPLETE_NOW',
          canComplete: true,
          summary: `已匹配 ${wf.steps?.length || 0} 步只读组合业务流「${title}」，可一次性纯 HTTP 自动汇总返回。`,
          logicalSteps: [`调用 run_workflow(workflowId="${wf.id}") 自动执行全部只读步骤并汇总结论。`],
          unblockOptions: null
        };
      }
      const blockedForExec = !authCapturedForWf || feasibility.canComplete === false;
      scored.push({
        kind: 'workflow',
        workflowId: wf.id,
        capabilityId: wf.id,
        businessTitle: title,
        score,
        bm25Score: Math.round(bm25Score * 100) / 100,
        ambiguous: lowSpecificity || undefined,
        stepsCount: wf.steps?.length || 0,
        collapsedApprovalCount: wf.approvalCollapse?.collapsedApprovalCount ?? (wfIsWrite ? 1 : 0),
        safety: wfSafety,
        readiness: authCapturedForWf ? (wfIsWrite ? 'APPROVAL_REQUIRED' : 'VERIFIED_READY') : 'UNVERIFIED',
        access: accessStatus,
        outOfScope: false,
        requiresHumanApproval: wfIsWrite,
        recommendedTool: blockedForExec ? null : 'run_workflow',
        description: wf.goal || undefined,
        matchedConcepts,
        specificMatchedConcepts,
        suggestedArgs,
        missingRequired,
        feasibility
      });
    }
  }

  scored.sort((a, b) => b.score - a.score);
  const top = scored.slice(0, limit);
  const bestCandidate = top[0] || null;
  const best = bestCandidate && !bestCandidate.ambiguous ? bestCandidate : null;

  let topFeasibility;
  if (best) {
    topFeasibility = best.feasibility;
  } else if (wantsWrite) {
    topFeasibility = {
      verdict: 'AMBIGUOUS_WRITE_INTENT',
      canComplete: false,
      writeIntentDetected: true,
      summary: '检测到写操作意图，但未匹配到高置信度的写能力（已安全拦截，绝不降级路由到只读接口）。请核对 compactIndex 中的写接口或向用户确认目标动作。',
      logicalSteps: [
        '1. 对照 compactIndex 中的 WRITE / DANGEROUS_WRITE 能力核实是否存在对应写接口',
        '2. 若存在，调用 describe_capability 确认参数后走 run_write 弹出人工确认；若不存在，如实告知用户并给出替代方案'
      ],
      unblockOptions: {
        whyBlocked: '检测到写操作意图，但未找到确切的写能力匹配（安全策略禁止将写意图降级为只读查询）',
        prepAction: null,
        nextMoves: [
          '请核对 compactIndex 确认系统是否已暴露对应写接口，或向用户确认具体要执行的业务动作与系统入口。'
        ]
      }
    };
  } else if (bestCandidate?.ambiguous) {
    topFeasibility = bestCandidate.feasibility;
  } else {
    topFeasibility = buildTaskFeasibilityAdvisory({
      ir,
      appId,
      appName,
      cap: null,
      apps: ir ? [{ meta: { appId: appId || 'portal', name: appName || 'portal' }, ir }] : []
    });
  }

  const needsLlmFallbackIndex = !best || best.score < 36 || best.bm25Score === 0;
  const compactIndex = needsLlmFallbackIndex
    ? buildCompactCapabilityIndex([{ meta: { appId: appId || 'portal', name: appName || 'portal' }, ir }])
    : undefined;

  return {
    query: queryText,
    status: topFeasibility?.verdict || 'UNKNOWN',
    recommendedTool: best ? best.recommendedTool : null,
    writeIntentDetected: wantsWrite || undefined,
    detectedConcepts: [...userConcepts],
    feasibility: topFeasibility,
    recommended: best,
    candidates: top,
    compactIndex,
    guidance: !best
      ? wantsWrite
        ? '检测到写操作意图但未命中高置信度写能力（已严禁降级到只读接口）。请先检查 compactIndex 中的写能力并向用户澄清，切勿调用 run_read 替代写操作。'
        : '已接入系统里未命中高置信度确定性路由。请先核对 compactIndex 中是否存在语义匹配的能力（若有，可直接调用 describe_capability 确认参数后执行）；若确实无相关能力，请参考 feasibility.unblockOptions 向用户说明原因并主动提供替代帮助。'
      : best.outOfScope
        ? `当前任务卡在权限边界：「${best.businessTitle}」（${best.outOfScopeReason || '无权限'}）。请勿弹出审批！优先执行 feasibility.unblockOptions.prepAction 拉取详情，然后直接告诉用户「做不了的原因 + 现在能怎么办（含可直接发给有权限同事的转交摘要 / 切号方案）」。`
        : best.access === 'DISCOVERED_UNVERIFIED' || best.feasibility?.unverifiedColdScan
          ? `未验证，不可直接执行：「${best.businessTitle}」仅来自未登录冷扫描（evidenceTier=discovered），尚未确认当前账号权限边界。请先调用 connect_app(login="headed" | "attach") 或导入 HAR 完成验权，切勿直接调用 run_read / run_write。`
          : best.access === 'AUTH_REQUIRED' || best.feasibility?.verdict === 'BLOCKED_AUTH'
            ? `需要先登录：请先完成登录连接或刷新会话，再推进「${best.businessTitle}」。`
            : best.kind === 'workflow'
              ? best.missingRequired.length > 0
                ? `已匹配组合业务流「${best.businessTitle}」（${best.stepsCount} 步），先向用户确认缺失入参（${best.missingRequired.join('、')}），再直接调用 run_workflow(workflowId="${best.workflowId}")，切勿手工拆成多个裸原子写接口。`
                : best.requiresHumanApproval
                  ? `已匹配组合业务流「${best.businessTitle}」（${best.stepsCount} 步，前置读取与令牌自动解析，合并 1 次确认）：简明说明逻辑方案并直接调用 run_workflow(workflowId="${best.workflowId}")。`
                  : `已匹配只读组合业务流「${best.businessTitle}」（${best.stepsCount} 步）：立即调用 run_workflow(workflowId="${best.workflowId}") 一次性自动汇总并返回结论。`
              : best.resolutionPlan
                ? `任务可完成：按 feasibility.logicalSteps 先自动调用 ${best.resolutionPlan.lookupCapabilityId} 查出目标记录，再推进「${best.businessTitle}」。`
                : best.requiresHumanApproval
                  ? `任务可完成：向用户简明说明逻辑方案并调用 run_write，由系统弹出确认卡经本人确认后办理「${best.businessTitle}」。`
                  : best.missingRequired.length > 0
                    ? `任务可完成，只需一句话向用户澄清缺失信息：${best.missingRequired.join('、')}。`
                    : `任务可直接完成：立即执行「${best.businessTitle}」并只交付业务结论。`
  };
}
