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
 * Pre-compiled at module load into a 64-bit (two 32-bit words: lo/hi) bitmask table and
 * per-IR WeakMap inverted index for sub-millisecond routing across 50,000+ capabilities.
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

// Pre-compile all 54 concepts (53 groups + 'refunded' status modifier) into 2 x 32-bit bitmasks
const ALL_CONCEPT_NAMES = [...CONCEPT_GROUPS.map((g) => g.concept), 'refunded'];
const CONCEPT_COUNT = ALL_CONCEPT_NAMES.length;
const CONCEPT_TO_BIT = new Map(ALL_CONCEPT_NAMES.map((name, idx) => [name, idx]));

function bitMaskLo(idx) {
  return idx < 32 ? (1 << idx) >>> 0 : 0;
}
function bitMaskHi(idx) {
  return idx >= 32 ? (1 << (idx - 32)) >>> 0 : 0;
}
function hasBit(lo, hi, idx) {
  return idx < 32 ? ((lo & (1 << idx)) !== 0) : ((hi & (1 << (idx - 32))) !== 0);
}
function popcount32(x) {
  let n = x >>> 0;
  n = n - ((n >>> 1) & 0x55555555);
  n = (n & 0x33333333) + ((n >>> 2) & 0x33333333);
  return (((n + (n >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
}

let WRITE_MASK_LO = 0;
let WRITE_MASK_HI = 0;
let READ_MASK_LO = 0;
let READ_MASK_HI = 0;
let GENERIC_MASK_LO = 0;
let GENERIC_MASK_HI = 0;
let ENTITY_MASK_LO = 0;
let ENTITY_MASK_HI = 0;

for (let i = 0; i < CONCEPT_COUNT; i++) {
  const c = ALL_CONCEPT_NAMES[i];
  const mLo = bitMaskLo(i);
  const mHi = bitMaskHi(i);
  if (WRITE_INTENT_CONCEPTS.has(c)) {
    WRITE_MASK_LO = (WRITE_MASK_LO | mLo) >>> 0;
    WRITE_MASK_HI = (WRITE_MASK_HI | mHi) >>> 0;
  }
  if (READ_INTENT_CONCEPTS.has(c)) {
    READ_MASK_LO = (READ_MASK_LO | mLo) >>> 0;
    READ_MASK_HI = (READ_MASK_HI | mHi) >>> 0;
  }
  if (GENERIC_INTENT_CONCEPTS.has(c)) {
    GENERIC_MASK_LO = (GENERIC_MASK_LO | mLo) >>> 0;
    GENERIC_MASK_HI = (GENERIC_MASK_HI | mHi) >>> 0;
  }
  if (!WRITE_INTENT_CONCEPTS.has(c) && !READ_INTENT_CONCEPTS.has(c) && !GENERIC_INTENT_CONCEPTS.has(c)) {
    ENTITY_MASK_LO = (ENTITY_MASK_LO | mLo) >>> 0;
    ENTITY_MASK_HI = (ENTITY_MASK_HI | mHi) >>> 0;
  }
}

const BIT_CHAT_MESSAGE = CONCEPT_TO_BIT.get('chat_message') ?? -1;
const BIT_USER = CONCEPT_TO_BIT.get('user') ?? -1;
const BIT_VERIFY = CONCEPT_TO_BIT.get('verify') ?? -1;
const BIT_PAY = CONCEPT_TO_BIT.get('pay') ?? -1;
const BIT_INVOICE = CONCEPT_TO_BIT.get('invoice') ?? -1;
const BIT_REFUND = CONCEPT_TO_BIT.get('refund') ?? -1;
const BIT_LOGIN = CONCEPT_TO_BIT.get('login') ?? -1;
const BIT_PASSWORD = CONCEPT_TO_BIT.get('password') ?? -1;
const BIT_UPDATE = CONCEPT_TO_BIT.get('update') ?? -1;
const BIT_RESET = CONCEPT_TO_BIT.get('reset') ?? -1;
const BIT_DELETE = CONCEPT_TO_BIT.get('delete') ?? -1;
const BIT_LOG = CONCEPT_TO_BIT.get('log') ?? -1;

// Pre-classify concept terms ONCE at load time (eliminating per-call CJK regexes)
const COMPILED_CONCEPT_GROUPS = CONCEPT_GROUPS.map((g, idx) => {
  const cjkTerms = [];
  const latinExact = [];
  const latinSubstr = [];
  for (const term of g.terms) {
    if (/^[\u4e00-\u9fff]+$/.test(term)) {
      cjkTerms.push(term);
    } else if (term.length >= 4) {
      latinExact.push(term);
      latinSubstr.push(term);
    } else {
      latinExact.push(term);
    }
  }
  return {
    concept: g.concept,
    bit: idx,
    mLo: bitMaskLo(idx),
    mHi: bitMaskHi(idx),
    cjkTerms,
    latinExact,
    latinSubstr
  };
});

// Map exact Latin tokens -> concept bits for O(token_count) matching instead of O(53 * 8) scans
/** @type {Map<string, number[]>} */
const LATIN_EXACT_TO_BITS = new Map();
for (const g of COMPILED_CONCEPT_GROUPS) {
  for (const t of g.latinExact) {
    let arr = LATIN_EXACT_TO_BITS.get(t);
    if (!arr) {
      arr = [];
      LATIN_EXACT_TO_BITS.set(t, arr);
    }
    if (!arr.includes(g.bit)) arr.push(g.bit);
  }
}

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
  { concept: 'pending', bit: CONCEPT_TO_BIT.get('pending') ?? -1, regex: /(待审批|未审批|没审批|还没批|待审核|待处理|pending\s+approval|unapproved)/gi },
  { concept: 'approved', bit: CONCEPT_TO_BIT.get('approved') ?? -1, regex: /(已经?审批(?:通过)?|已经?审核(?:通过)?|已经?通过|已经?批准|already\s+approved|\bapproved\b)/gi },
  { concept: 'refunded', bit: CONCEPT_TO_BIT.get('refunded') ?? -1, regex: /(已经?退款|已经?退单|already\s+refunded|\brefunded\b)/gi }
];
const HISTORY_LOG_QUERY_RE = /(发送|外呼|拨打|修改|变更|更新|删除|审批|操作|派发|推送|部署)(历史|日志|记录|明细|流水)|\b(?:send|update|audit|change|deploy|operation)\s*(?:history|logs?|records?)\b/i;

function extractConceptMask(text) {
  let cleaned = String(text || '');
  let lo = 0;
  let hi = 0;

  for (const mod of STATUS_MODIFIER_PATTERNS) {
    mod.regex.lastIndex = 0;
    if (mod.regex.test(cleaned)) {
      if (mod.bit >= 0) {
        lo = (lo | bitMaskLo(mod.bit)) >>> 0;
        hi = (hi | bitMaskHi(mod.bit)) >>> 0;
      }
      mod.regex.lastIndex = 0;
      cleaned = cleaned.replace(mod.regex, ' ');
    }
  }

  const { latin, stemmed, cjk, lower } = extractRawTokens(cleaned);

  // Fast O(tokens) exact Latin hit pass
  for (let i = 0; i < latin.length; i++) {
    const bits = LATIN_EXACT_TO_BITS.get(latin[i]);
    if (bits) {
      for (let j = 0; j < bits.length; j++) {
        lo = (lo | bitMaskLo(bits[j])) >>> 0;
        hi = (hi | bitMaskHi(bits[j])) >>> 0;
      }
    }
  }
  for (let i = 0; i < stemmed.length; i++) {
    const bits = LATIN_EXACT_TO_BITS.get(stemmed[i]);
    if (bits) {
      for (let j = 0; j < bits.length; j++) {
        lo = (lo | bitMaskLo(bits[j])) >>> 0;
        hi = (hi | bitMaskHi(bits[j])) >>> 0;
      }
    }
  }

  // Remaining substring checks (only for groups not yet set; skip CJK checks entirely if text has no CJK!)
  const hasCjk = cjk.length > 0;
  for (let gIdx = 0; gIdx < COMPILED_CONCEPT_GROUPS.length; gIdx++) {
    const g = COMPILED_CONCEPT_GROUPS[gIdx];
    if ((lo & g.mLo) !== 0 || (hi & g.mHi) !== 0) continue;
    let matched = false;
    if (hasCjk) {
      for (let k = 0; k < g.cjkTerms.length; k++) {
        if (lower.includes(g.cjkTerms[k])) {
          matched = true;
          break;
        }
      }
    }
    if (!matched) {
      for (let k = 0; k < g.latinSubstr.length; k++) {
        if (lower.includes(g.latinSubstr[k])) {
          matched = true;
          break;
        }
      }
    }
    if (matched) {
      lo = (lo | g.mLo) >>> 0;
      hi = (hi | g.mHi) >>> 0;
    }
  }

  return { lo, hi };
}

function maskToConceptList(lo, hi) {
  const out = [];
  for (let i = 0; i < CONCEPT_COUNT; i++) {
    if (hasBit(lo, hi, i)) out.push(ALL_CONCEPT_NAMES[i]);
  }
  return out;
}

function maskToConceptSet(lo, hi) {
  return new Set(maskToConceptList(lo, hi));
}

const PARAM_ENTITY_ZH_PREFIXES = {
  user: ['用户', '账号', '账户'],
  uid: ['用户', '账号'],
  account: ['账号', '账户', '用户'],
  operator: ['操作人', '操作员', '经办人'],
  emp: ['员工', '职员'],
  employee: ['员工', '职员'],
  staff: ['员工', '成员'],
  merchant: ['商户', '商家', '门店'],
  vendor: ['供应商', '商户'],
  org: ['机构', '组织'],
  organization: ['机构', '组织'],
  dept: ['部门'],
  department: ['部门'],
  order: ['订单', '单据'],
  ord: ['订单'],
  bill: ['单据', '账单'],
  ticket: ['工单'],
  customer: ['客户'],
  client: ['客户'],
  tenant: ['租户'],
  app: ['应用', '系统'],
  env: ['环境'],
  module: ['模块']
};

const PARAM_SUFFIX_ZH_LABELS = {
  id: ['id', '编号', '号', '编码'],
  no: ['号', '编号', '编码', 'no', 'id'],
  num: ['号', '编号', 'no', 'id'],
  code: ['编码', '代码', '号', '编号', 'code'],
  key: ['key', '键', '标识', '编码']
};

function escapeRegExp(s) {
  return String(s || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function coerceExtractedParamValue(rawVal, meta) {
  const val = String(rawVal || '').trim();
  if (!val) return undefined;
  if (Array.isArray(meta?.enum) && meta.enum.length > 0) {
    if (meta.enum.includes(val)) return val;
    if (meta.type === 'number' && !Number.isNaN(Number(val)) && meta.enum.includes(Number(val))) {
      return Number(val);
    }
    if (meta.enumLabels && typeof meta.enumLabels === 'object') {
      const valLower = val.toLowerCase();
      for (const ev of meta.enum) {
        const lbl = meta.enumLabels[String(ev)];
        if (lbl && String(lbl).trim().toLowerCase() === valLower) return ev;
      }
    }
    return undefined;
  }
  if (meta?.type === 'number') {
    return !Number.isNaN(Number(val)) ? Number(val) : undefined;
  }
  if (meta?.type === 'boolean') {
    if (val === 'true' || val === 'false') return val === 'true';
    return undefined;
  }
  return val;
}

function buildNaturalLabelsForParam(paramName, isSingleIdLikeParam = false) {
  const leaf = String(paramName || '').split('.').pop()?.replace(/\[\d+\]$/, '') || '';
  const words = leaf
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  if (words.length === 0) return { cjkEntityLabels: [], boundedLabels: [] };

  const cjkEntityLabels = new Set();
  const boundedLabels = new Set();
  const last = words[words.length - 1];
  const suffixList = PARAM_SUFFIX_ZH_LABELS[last] || [];
  const entityWords = suffixList.length > 0 ? words.slice(0, -1) : words;
  const zhPrefixes = [];
  for (const w of entityWords) {
    if (PARAM_ENTITY_ZH_PREFIXES[w]) zhPrefixes.push(...PARAM_ENTITY_ZH_PREFIXES[w]);
  }
  if (words.length === 1 && PARAM_ENTITY_ZH_PREFIXES[words[0]]) {
    for (const p of PARAM_ENTITY_ZH_PREFIXES[words[0]]) boundedLabels.add(p);
  }
  if (zhPrefixes.length > 0 && suffixList.length > 0) {
    for (const p of zhPrefixes) {
      for (const s of suffixList) cjkEntityLabels.add(`${p}${s}`);
    }
  }
  if ((entityWords.includes('emp') || entityWords.includes('employee')) && (last === 'no' || last === 'id' || last === 'code')) {
    cjkEntityLabels.add('工号');
  }
  if (words.length >= 2) {
    boundedLabels.add(words.join(' '));
  }
  if (isSingleIdLikeParam && suffixList.length > 0) {
    for (const s of suffixList) {
      if (s.length >= 2) boundedLabels.add(s);
    }
  }
  return {
    cjkEntityLabels: [...cjkEntityLabels].sort((a, b) => b.length - a.length),
    boundedLabels: [...boundedLabels].sort((a, b) => b.length - a.length)
  };
}

const KV_PAIR_RE =
  /(?<![A-Za-z0-9_\u4e00-\u9fff])([a-zA-Z][a-zA-Z0-9_]{1,28})\s*(?:([:=：])\s*(?:"([^"]+)"|'([^']+)'|「([^」]+)」|([^\s,;，；。]+))|(?:是|为)\s*(?:"([^"]+)"|'([^']+)'|「([^」]+)」|([A-Za-z0-9_@.-]{1,64})))/g;
const ZH_DAY_MAP = { 半: 0.5, 一: 1, 两: 2, 二: 2, 三: 3, 四: 4, 五: 5, 六: 6, 七: 7 };
const PROPER_NOUN_STOP = new Set([
  'GET', 'POST', 'PUT', 'DELETE', 'API', 'ERP', 'MCP', 'HTTP', 'JSON',
  'Check', 'Find', 'List', 'Show', 'Approve', 'Refund', 'Update', 'Search',
  'Orders', 'Order', 'Customers', 'Customer', 'Inventory', 'Stock'
]);

/**
 * Pre-parse all query-level regex hints ONCE per `matchUserIntent` call instead of
 * re-compiling and re-running regexes for every candidate capability.
 */
function parseQueryArgSignals(userText, userConcepts) {
  const text = String(userText || '');
  const lower = text.toLowerCase();

  /** @type {Array<{ rawKey: string, rawVal: string }>} */
  const kvPairs = [];
  for (const m of text.matchAll(KV_PAIR_RE)) {
    const rawKey = m[1].toLowerCase();
    const rawVal = (m[3] ?? m[4] ?? m[5] ?? m[6] ?? m[7] ?? m[8] ?? m[9] ?? m[10] ?? '').trim();
    if (rawKey && rawVal) kvPairs.push({ rawKey, rawVal });
  }

  const rawIdMatch =
    text.match(/\b([A-Z]{2,8}-[A-Za-z0-9_-]{2,})\b/) ||
    text.match(/\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b/i);
  const entityId = rawIdMatch && !/^[A-Z]{2}-[A-Z]{2,10}$/.test(rawIdMatch[1]) ? rawIdMatch[1] : null;

  const phoneMatch = text.match(/(?<!\d)(1[3-9]\d{9}|\+\d{8,15})(?!\d)/);
  const emailMatch = text.match(/\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/);
  const pageMatch = text.match(/(?:第\s*(\d+)\s*页|\bpage\s*(?:no|num|number)?\s*[=:]?\s*(\d+))/i);
  const sizeMatch = text.match(/(?:每页\s*(\d+)\s*条?|\b(?:pageSize|limit|perPage)\s*[=:]?\s*(\d+))/i);

  let daysVal = undefined;
  const numDayM = text.match(/(\d+(?:\.\d+)?)\s*(?:天|个工作日|days?\b)/i);
  if (numDayM) {
    daysVal = Number(numDayM[1]);
  } else {
    const zhDayM = text.match(/([半一两二三四五六七])\s*天/);
    if (zhDayM && ZH_DAY_MAP[zhDayM[1]] !== undefined) daysVal = ZH_DAY_MAP[zhDayM[1]];
  }

  const isoDateM = text.match(/\b(20\d{2}-\d{2}-\d{2})\b/);
  const regionMatch = text.match(/\b([A-Z]{2}-[A-Z]{2,10})\b/);
  const amtMatch = text.match(/(?:>|>=|over|above|min|大于|超过|高于)\s*\$?\s*(\d{2,9})/i);
  const quoted = text.match(/["'「」『』“”]([^"'「」『』“”]{2,40})["'「」『』“”]/);
  let searchCandidate = quoted ? quoted[1].trim() : null;
  if (!searchCandidate) {
    const proper = text.match(/\b([A-Z][a-z]{2,20})\b/g) || [];
    searchCandidate = proper.find((w) => !PROPER_NOUN_STOP.has(w) && w !== rawIdMatch?.[1]) || null;
  }

  return {
    text,
    lower,
    userConcepts,
    kvPairs,
    entityId,
    phone: phoneMatch ? phoneMatch[1] : null,
    email: emailMatch ? emailMatch[1] : null,
    page: pageMatch ? Number(pageMatch[1] || pageMatch[2]) : undefined,
    pageSize: sizeMatch ? Number(sizeMatch[1] || sizeMatch[2]) : undefined,
    daysVal,
    isoDate: isoDateM ? isoDateM[1] : null,
    region: regionMatch ? regionMatch[1] : null,
    amount: amtMatch ? Number(amtMatch[1]) : undefined,
    searchCandidate
  };
}

/**
 * Compile per-capability / per-workflow parameter matchers ONCE at index build time
 * so query-time argument extraction allocates zero dynamic RegExps.
 */
function compileParamHintDescriptor(capOrSynth) {
  const allParams = Object.assign(
    Object.create(null),
    capOrSynth.pathParams || {},
    capOrSynth.queryParams || {},
    capOrSynth.bodyParams || {}
  );
  const paramNames = Object.keys(allParams);
  if (paramNames.length === 0) {
    return {
      empty: true,
      allParams,
      paramNames,
      paramByLower: new Map(),
      naturalMatchers: [],
      enumMatchers: [],
      requiredParams: [],
      idParam: null,
      phoneKey: null,
      emailKey: null,
      pageKey: null,
      sizeKey: null,
      daysKey: null,
      dateKey: null,
      amtKey: null,
      searchKey: null,
      hasStatus: false,
      hasTier: false,
      hasWarehouse: false
    };
  }

  const paramByLower = new Map();
  for (const p of paramNames) {
    paramByLower.set(p.toLowerCase(), p);
    const leaf = p.split('.').pop()?.replace(/\[\d+\]$/, '');
    if (leaf && !paramByLower.has(leaf.toLowerCase())) {
      paramByLower.set(leaf.toLowerCase(), p);
    }
  }

  const idLikeParams = paramNames.filter((p) => {
    const leaf = p.split('.').pop()?.replace(/\[\d+\]$/, '') || '';
    return /^(?:id|code|no)$/i.test(leaf) || /(?:[a-z0-9](?:Id|No|Code|Key)|_(?:id|no|code|key))$/.test(leaf);
  });
  const isSingleIdLike = idLikeParams.length === 1;

  const naturalMatchers = [];
  const enumMatchers = [];
  const requiredParams = [];

  for (const pName of paramNames) {
    const meta = allParams[pName];
    if (meta && typeof meta === 'object' && meta.required) {
      requiredParams.push(pName);
    }

    const { cjkEntityLabels, boundedLabels } = buildNaturalLabelsForParam(
      pName,
      isSingleIdLike && idLikeParams[0] === pName
    );
    let cjkRe = null;
    let boundedRe = null;
    if (cjkEntityLabels.length > 0) {
      const labelGroup = cjkEntityLabels.map(escapeRegExp).join('|');
      cjkRe = new RegExp(
        `(?:${labelGroup})\\s*(?:是|为|叫|[:：=])\\s*(?:"([^"]+)"|'([^']+)'|「([^」]+)」|([A-Za-z0-9_@.-]{1,64}))`,
        'i'
      );
    }
    if (boundedLabels.length > 0) {
      const labelGroup = boundedLabels.map(escapeRegExp).join('|');
      boundedRe = new RegExp(
        `(?:^|[，,；;。\\s（(])(?:${labelGroup})\\s*(?:是|为|叫|[:：=])\\s*(?:"([^"]+)"|'([^']+)'|「([^」]+)」|([A-Za-z0-9_@.-]{1,64}))`,
        'i'
      );
    }
    if (cjkRe || boundedRe) {
      naturalMatchers.push({ pName, meta, cjkRe, boundedRe, cjkEntityLabels, boundedLabels });
    }

    if (meta && typeof meta === 'object' && Array.isArray(meta.enum) && meta.enum.length > 0) {
      const labelChecks = [];
      if (meta.enumLabels && typeof meta.enumLabels === 'object') {
        for (const enumVal of meta.enum) {
          const evStr = String(enumVal);
          const label = Object.hasOwn(meta.enumLabels, evStr) ? meta.enumLabels[evStr] : '';
          const labelLower = String(label || '').trim().toLowerCase();
          if (labelLower.length >= 2) {
            labelChecks.push({ enumVal, labelLower });
          }
        }
      }
      const rawChecks = [];
      for (const enumVal of meta.enum) {
        const evLower = String(enumVal).trim().toLowerCase();
        if (!evLower) continue;
        let boundaryRe = null;
        if (evLower.length >= 2 && !/^\d+$/.test(evLower) && /^[a-z0-9_-]+$/.test(evLower)) {
          boundaryRe = new RegExp(`(?<![a-z0-9])${escapeRegExp(evLower)}(?![a-z0-9])`, 'i');
        }
        rawChecks.push({
          enumVal,
          evLower,
          boundaryRe,
          substrOk: evLower.length >= 2 && !/^\d+$/.test(evLower) && !boundaryRe
        });
      }
      enumMatchers.push({ pName, labelChecks, rawChecks });
    }
  }

  return {
    empty: false,
    allParams,
    paramNames,
    paramByLower,
    naturalMatchers,
    enumMatchers,
    requiredParams,
    idParam: Object.keys(capOrSynth.pathParams || {})[0] || paramNames.find((p) => /^id$|Id$|_id$/i.test(p)) || null,
    phoneKey: paramNames.find((p) => /^(callee|phone|mobile|tel|telephone|phoneNumber)$/i.test(p)) || null,
    emailKey: paramNames.find((p) => /email|mail/i.test(p)) || null,
    pageKey: paramNames.find((p) => /^(page|pageNo|pageNum|pageNumber|current)$/i.test(p)) || null,
    sizeKey: paramNames.find((p) => /^(pageSize|limit|size|perPage)$/i.test(p)) || null,
    daysKey: paramNames.find((p) => /^(days|leaveDays|durationDays|numDays)$/i.test(p)) || null,
    dateKey: paramNames.find((p) => /^(startDate|date|beginDate|fromDate)$/i.test(p)) || null,
    amtKey: paramNames.find((p) => /amount|price|total|min/i.test(p)) || null,
    searchKey: paramNames.find((p) => /^(keyword|searchTerm|search|q|query|name)$/i.test(p)) || null,
    hasStatus: 'status' in allParams,
    hasTier: 'tier' in allParams,
    hasWarehouse: 'warehouse' in allParams
  };
}

function extractInlineArgHintsFast(qSig, desc) {
  if (desc.empty) {
    return { suggestedArgs: {}, missingRequired: [] };
  }

  const suggested = {};
  const { text, lower, userConcepts } = qSig;

  // 0. Explicit key=value / key: value
  for (let i = 0; i < qSig.kvPairs.length; i++) {
    const { rawKey, rawVal } = qSig.kvPairs[i];
    const targetParam = desc.paramByLower.get(rawKey);
    if (targetParam) {
      const coerced = coerceExtractedParamValue(rawVal, desc.allParams[targetParam]);
      if (coerced !== undefined) suggested[targetParam] = coerced;
    }
  }

  // 0b. Natural Chinese/bilingual "<语义字段> 是/为/:/： <ID或编码>"
  for (let i = 0; i < desc.naturalMatchers.length; i++) {
    const nm = desc.naturalMatchers[i];
    if (suggested[nm.pName] !== undefined) continue;
    let hit = nm.cjkRe ? text.match(nm.cjkRe) : null;
    if (!hit && nm.boundedRe) hit = text.match(nm.boundedRe);
    if (hit) {
      const rawVal = (hit[1] ?? hit[2] ?? hit[3] ?? hit[4] ?? '').trim();
      const coerced = coerceExtractedParamValue(rawVal, nm.meta);
      if (coerced !== undefined) suggested[nm.pName] = coerced;
    }
  }

  // 1. Entity ID, phone, email, pagination
  if (qSig.entityId && desc.idParam && suggested[desc.idParam] === undefined) {
    suggested[desc.idParam] = qSig.entityId;
  }
  if (qSig.phone && desc.phoneKey && suggested[desc.phoneKey] === undefined) {
    suggested[desc.phoneKey] = qSig.phone;
  }
  if (qSig.email && desc.emailKey && suggested[desc.emailKey] === undefined) {
    suggested[desc.emailKey] = qSig.email;
  }
  if (qSig.page !== undefined && desc.pageKey && suggested[desc.pageKey] === undefined) {
    suggested[desc.pageKey] = qSig.page;
  }
  if (qSig.pageSize !== undefined && desc.sizeKey && suggested[desc.sizeKey] === undefined) {
    suggested[desc.sizeKey] = qSig.pageSize;
  }

  // 2. Enum matching (Pass 1: enumLabels priority; Pass 2: bounded raw enum values)
  for (let i = 0; i < desc.enumMatchers.length; i++) {
    const em = desc.enumMatchers[i];
    if (suggested[em.pName] !== undefined) continue;
    for (let j = 0; j < em.labelChecks.length; j++) {
      const lc = em.labelChecks[j];
      if (lower.includes(lc.labelLower)) {
        suggested[em.pName] = lc.enumVal;
        break;
      }
    }
    if (suggested[em.pName] === undefined) {
      for (let j = 0; j < em.rawChecks.length; j++) {
        const rc = em.rawChecks[j];
        if (userConcepts.has(rc.evLower)) {
          suggested[em.pName] = rc.enumVal;
          break;
        }
        if (rc.boundaryRe) {
          if (rc.boundaryRe.test(lower)) {
            suggested[em.pName] = rc.enumVal;
            break;
          }
        } else if (rc.substrOk && lower.includes(rc.evLower)) {
          suggested[em.pName] = rc.enumVal;
          break;
        }
      }
    }
  }

  // 2b. Duration days & ISO dates
  if (qSig.daysVal !== undefined && desc.daysKey && suggested[desc.daysKey] === undefined) {
    suggested[desc.daysKey] = qSig.daysVal;
  }
  if (qSig.isoDate && desc.dateKey && suggested[desc.dateKey] === undefined) {
    suggested[desc.dateKey] = qSig.isoDate;
  }

  // Fallback status / tier inference
  if (desc.hasStatus && !suggested.status) {
    if (userConcepts.has('pending')) suggested.status = 'pending';
    else if (userConcepts.has('approved')) suggested.status = 'approved';
    else if (userConcepts.has('refund')) suggested.status = 'refunded';
  }
  if (desc.hasTier && !suggested.tier) {
    if (userConcepts.has('enterprise')) suggested.tier = 'enterprise';
    else if (userConcepts.has('growth')) suggested.tier = 'growth';
  }

  // 3. Warehouse / region
  if (qSig.region && desc.hasWarehouse) {
    suggested.warehouse = qSig.region;
  }

  // 4. Amount thresholds
  if (qSig.amount !== undefined && desc.amtKey) {
    suggested[desc.amtKey] = qSig.amount;
  }

  // 5. Quoted keyword / capitalized proper noun
  if (qSig.searchCandidate && desc.searchKey && !suggested[desc.searchKey]) {
    suggested[desc.searchKey] = qSig.searchCandidate;
  }

  // Missing required parameters
  const missingRequired = [];
  for (let i = 0; i < desc.requiredParams.length; i++) {
    const pName = desc.requiredParams[i];
    if (suggested[pName] === undefined || suggested[pName] === '') {
      missingRequired.push(pName);
    }
  }

  return { suggestedArgs: suggested, missingRequired };
}

// Per-IR compiled inverted-index cache (auto-invalidated by structural signature & GC'd when IR is collected)
/** @type {WeakMap<object, { sig: string, index: any }>} */
const ROUTER_INDEX_CACHE = new WeakMap();

const FLAG_IS_WRITE = 1 << 0;
const FLAG_IS_VERIFY = 1 << 1;
const FLAG_IS_PAY = 1 << 2;
const FLAG_IS_ACCOUNT = 1 << 3;
const FLAG_IS_WORKFLOW = 1 << 4;
const FLAG_WF_GOAL_READ = 1 << 5;

function computeRouterIndexSig(ir, activePrincipal) {
  const caps = ir?.capabilities || [];
  const wfs = Array.isArray(ir?.workflows) ? ir.workflows : [];
  const sys = activePrincipal?.systems || ir?.personalProfile?.systems || [];
  const menus = activePrincipal?.menus || ir?.personalProfile?.menus || [];
  const sysSig = sys.map((s) => `${s?.code || s?.systemKey || ''}:${s?.name || ''}`).join(',');
  const menuSig = menus
    .map((m) => (typeof m === 'string' ? m : `${m?.code || ''}:${m?.name || m?.title || ''}`))
    .join(',');
  return [
    caps.length,
    caps[0]?.id || '',
    caps[caps.length - 1]?.id || '',
    caps[0]?.pathTemplate || '',
    wfs.length,
    wfs[0]?.id || '',
    wfs[wfs.length - 1]?.id || '',
    activePrincipal?.username || activePrincipal?.userId || '',
    activePrincipal?.detectedFrom || '',
    activePrincipal?.updatedAt || '',
    sysSig,
    menuSig,
    ir?.target?.bundleHash || '',
    ir?.healHistory?.length || 0
  ].join('|');
}

function buildCompiledRouterIndex(ir, activePrincipal) {
  const caps = ir?.capabilities || [];
  const workflows = Array.isArray(ir?.workflows) ? ir.workflows : [];
  const glossarySystems = activePrincipal?.systems || ir?.personalProfile?.systems || [];
  const glossaryMenus = activePrincipal?.menus || ir?.personalProfile?.menus || [];

  const capCount = caps.length;
  const wfCount = workflows.length;
  const totalDocs = capCount + wfCount;
  const N = Math.max(1, totalDocs);

  const docLens = new Float32Array(totalDocs);
  const conceptLo = new Uint32Array(totalDocs);
  const conceptHi = new Uint32Array(totalDocs);
  const flags = new Uint8Array(totalDocs);
  const docs = new Array(totalDocs);

  /** @type {Map<string, number[]>} */
  const rawTermPostings = new Map();
  /** @type {Array<number[]>} */
  const rawConceptPostings = Array.from({ length: CONCEPT_COUNT }, () => []);
  /** @type {Map<string, number[]>} */
  const rawLatinPostings = new Map();
  /** @type {Map<string, number[]>} */
  const rawParamKeyPostings = new Map();
  /** @type {Map<string, number[]>} */
  const rawEnumLabelPostings = new Map();
  const idParamDocs = [];

  const pushPosting = (map, key, docIdx) => {
    let arr = map.get(key);
    if (!arr) {
      arr = [];
      map.set(key, arr);
    }
    if (arr.length === 0 || arr[arr.length - 1] !== docIdx) arr.push(docIdx);
  };

  let totalDocLen = 0;

  for (let i = 0; i < capCount; i++) {
    const cap = caps[i];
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
    const dLen = Math.max(1, tok.bm25Terms.length);
    docLens[i] = dLen;
    totalDocLen += dLen;

    const tf = new Map();
    for (let t = 0; t < tok.bm25Terms.length; t++) {
      const term = tok.bm25Terms[t];
      tf.set(term, (tf.get(term) || 0) + 1);
    }
    for (const [term, freq] of tf.entries()) {
      let p = rawTermPostings.get(term);
      if (!p) {
        p = [];
        rawTermPostings.set(term, p);
      }
      p.push(i, freq);
    }

    const { lo, hi } = extractConceptMask(capText);
    conceptLo[i] = lo;
    conceptHi[i] = hi;
    for (let b = 0; b < CONCEPT_COUNT; b++) {
      if (hasBit(lo, hi, b)) rawConceptPostings[b].push(i);
    }

    const capLatinUnique = new Set();
    for (let t = 0; t < tok.latin.length; t++) {
      const w = tok.latin[t];
      if (w.length >= 3 && !BM25_STOPWORDS.has(w)) capLatinUnique.add(w);
    }
    for (let t = 0; t < tok.stemmed.length; t++) {
      const w = tok.stemmed[t];
      if (w.length >= 3 && !BM25_STOPWORDS.has(w)) capLatinUnique.add(w);
    }
    for (const w of capLatinUnique) {
      pushPosting(rawLatinPostings, w, i);
    }

    let f = 0;
    if (isMutatingSafety(cap.safety)) f |= FLAG_IS_WRITE;
    const capIdAndPathLower = `${cap.id} ${cap.pathTemplate} ${cap.symbolName || ''}`.toLowerCase();
    if (/(^|[_./-])(verify|check|validate)($|[_./-])/.test(capIdAndPathLower)) f |= FLAG_IS_VERIFY;
    if (/(^|[_./-])(pay|payment|payout|wallet)($|[_./-])/.test(capIdAndPathLower)) f |= FLAG_IS_PAY;
    if (/^account\./i.test(cap.id)) f |= FLAG_IS_ACCOUNT;
    flags[i] = f;

    const paramDesc = compileParamHintDescriptor(cap);
    for (const lowerKey of paramDesc.paramByLower.keys()) {
      pushPosting(rawParamKeyPostings, lowerKey, i);
    }
    for (const em of paramDesc.enumMatchers) {
      for (const lc of em.labelChecks) pushPosting(rawEnumLabelPostings, lc.labelLower, i);
      for (const rc of em.rawChecks) {
        if (rc.evLower.length >= 2) pushPosting(rawEnumLabelPostings, rc.evLower, i);
      }
    }
    if (paramDesc.idParam) idParamDocs.push(i);

    docs[i] = { kind: 'capability', cap, human, paramDesc };
  }

  for (let wIdx = 0; wIdx < wfCount; wIdx++) {
    const i = capCount + wIdx;
    const wf = workflows[wIdx];
    const inputTexts = (wf.inputs || []).flatMap((inp) => {
      const name = typeof inp === 'string' ? inp : inp?.name || '';
      const labels = inp?.enumLabels ? Object.values(inp.enumLabels) : [];
      return [name, ...labels];
    });
    const stepTexts = (wf.steps || []).flatMap((s) => [s.path || '', s.actionKey || '']);
    const wfText = [wf.id, wf.goal || '', ...stepTexts, ...inputTexts].join(' ');

    const tok = extractRawTokens(wfText);
    const dLen = Math.max(1, tok.bm25Terms.length);
    docLens[i] = dLen;
    totalDocLen += dLen;

    const tf = new Map();
    for (let t = 0; t < tok.bm25Terms.length; t++) {
      const term = tok.bm25Terms[t];
      tf.set(term, (tf.get(term) || 0) + 1);
    }
    for (const [term, freq] of tf.entries()) {
      let p = rawTermPostings.get(term);
      if (!p) {
        p = [];
        rawTermPostings.set(term, p);
      }
      p.push(i, freq);
    }

    const { lo, hi } = extractConceptMask(wfText);
    conceptLo[i] = lo;
    conceptHi[i] = hi;
    for (let b = 0; b < CONCEPT_COUNT; b++) {
      if (hasBit(lo, hi, b)) rawConceptPostings[b].push(i);
    }

    const wfLatinUnique = new Set();
    for (let t = 0; t < tok.latin.length; t++) {
      const w = tok.latin[t];
      if (w.length >= 3 && !BM25_STOPWORDS.has(w)) wfLatinUnique.add(w);
    }
    for (let t = 0; t < tok.stemmed.length; t++) {
      const w = tok.stemmed[t];
      if (w.length >= 3 && !BM25_STOPWORDS.has(w)) wfLatinUnique.add(w);
    }
    for (const w of wfLatinUnique) {
      pushPosting(rawLatinPostings, w, i);
    }

    const wfIsWrite = Boolean(
      wf.approvalCollapse?.requiresApproval || (wf.steps || []).some((s) => isMutatingSafety(s.safety))
    );
    const wfSafety = (wf.steps || []).some((s) => s.safety === 'DANGEROUS_WRITE')
      ? 'DANGEROUS_WRITE'
      : wfIsWrite
        ? 'WRITE'
        : 'READ';
    const goalMask = extractConceptMask(wf.goal || '');
    const wfGoalWantsWrite = (goalMask.lo & WRITE_MASK_LO) !== 0 || (goalMask.hi & WRITE_MASK_HI) !== 0;
    const wfGoalWantsRead =
      wfSafety !== 'DANGEROUS_WRITE' &&
      ((goalMask.lo & READ_MASK_LO) !== 0 || (goalMask.hi & READ_MASK_HI) !== 0) &&
      !wfGoalWantsWrite;

    let f = FLAG_IS_WORKFLOW;
    if (wfIsWrite) f |= FLAG_IS_WRITE;
    if (wfGoalWantsRead) f |= FLAG_WF_GOAL_READ;
    flags[i] = f;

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
    const paramDesc = compileParamHintDescriptor({ bodyParams: syntheticBodyParams });
    for (const lowerKey of paramDesc.paramByLower.keys()) {
      pushPosting(rawParamKeyPostings, lowerKey, i);
    }
    for (const em of paramDesc.enumMatchers) {
      for (const lc of em.labelChecks) pushPosting(rawEnumLabelPostings, lc.labelLower, i);
      for (const rc of em.rawChecks) {
        if (rc.evLower.length >= 2) pushPosting(rawEnumLabelPostings, rc.evLower, i);
      }
    }

    const goalTerms = wf.goal ? new Set(extractRawTokens(wf.goal).bm25Terms) : null;
    docs[i] = { kind: 'workflow', wf, wfSafety, goalTerms, paramDesc };
  }

  const avgDocLen = Math.max(1, totalDocLen / N);
  /** @type {Map<string, { idf: number, list: Int32Array }>} */
  const termPostings = new Map();
  for (const [term, arr] of rawTermPostings.entries()) {
    const df = arr.length >> 1;
    const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));
    termPostings.set(term, { idf, list: new Int32Array(arr) });
  }
  const conceptPostings = rawConceptPostings.map((arr) => new Int32Array(arr));
  /** @type {Map<string, Int32Array>} */
  const latinPostings = new Map();
  for (const [w, arr] of rawLatinPostings.entries()) {
    latinPostings.set(w, new Int32Array(arr));
  }
  /** @type {Map<string, Int32Array>} */
  const paramKeyPostings = new Map();
  for (const [k, arr] of rawParamKeyPostings.entries()) {
    paramKeyPostings.set(k, new Int32Array(arr));
  }
  /** @type {Array<{ label: string, list: Int32Array }>} */
  const enumLabelEntries = [];
  for (const [label, arr] of rawEnumLabelPostings.entries()) {
    enumLabelEntries.push({ label, list: new Int32Array(arr) });
  }

  return {
    totalDocs,
    capCount,
    wfCount,
    N,
    avgDocLen,
    docLens,
    conceptLo,
    conceptHi,
    flags,
    docs,
    termPostings,
    conceptPostings,
    latinPostings,
    paramKeyPostings,
    enumLabelEntries,
    idParamDocs: new Int32Array(idParamDocs),
    // Reusable scratch buffers for zero-GC query execution
    scratchBm25: new Float64Array(totalDocs),
    scratchLatinHits: new Uint16Array(totalDocs),
    scratchStamp: new Uint32Array(totalDocs),
    scratchTouched: new Int32Array(totalDocs),
    stampGen: 0
  };
}

function getCompiledRouterIndex(ir, activePrincipal) {
  if (!ir || typeof ir !== 'object') {
    return buildCompiledRouterIndex({ capabilities: [], workflows: [] }, activePrincipal);
  }
  const sig = computeRouterIndexSig(ir, activePrincipal);
  const cached = ROUTER_INDEX_CACHE.get(ir);
  if (cached && cached.sig === sig) {
    return cached.index;
  }
  const index = buildCompiledRouterIndex(ir, activePrincipal);
  ROUTER_INDEX_CACHE.set(ir, { sig, index });
  return index;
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
 *
 * Uses a per-IR precompiled inverted index + 54-bit double-word concept bitmap + admissible
 * Top-K pruning for sub-millisecond routing across 5,000–50,000+ capabilities with 100% score equivalence.
 */
export function matchUserIntent(ir, userPrompt, { limit = 5, principal = null, appId = '', appName = '' } = {}) {
  const queryText = String(userPrompt || '').trim();
  const userTokens = extractRawTokens(queryText);
  const { lo: uLo, hi: uHi } = extractConceptMask(queryText);
  const userConcepts = maskToConceptSet(uLo, uHi);
  const activePrincipal = principal || ir.personalProfile || null;

  const hasExplicitReadConcept = (uLo & READ_MASK_LO) !== 0 || (uHi & READ_MASK_HI) !== 0;
  const isImperativeDeleteLog = hasBit(uLo, uHi, BIT_DELETE) && !hasExplicitReadConcept;
  const isHistoryLogQuery =
    !isImperativeDeleteLog &&
    HISTORY_LOG_QUERY_RE.test(queryText) &&
    (hasExplicitReadConcept || hasBit(uLo, uHi, BIT_LOG));
  const userWriteLo = (uLo & WRITE_MASK_LO) >>> 0;
  const userWriteHi = (uHi & WRITE_MASK_HI) >>> 0;
  const hasUserWriteConcept = userWriteLo !== 0 || userWriteHi !== 0;
  const wantsWrite = !isHistoryLogQuery && hasUserWriteConcept;
  const userEntityLo = (uLo & ENTITY_MASK_LO) >>> 0;
  const userEntityHi = (uHi & ENTITY_MASK_HI) >>> 0;
  const hasUserEntity = userEntityLo !== 0 || userEntityHi !== 0;
  const wantsRead = hasExplicitReadConcept && !wantsWrite;

  const userSpecificLo = (uLo & ~GENERIC_MASK_LO) >>> 0;
  const userSpecificHi = (uHi & ~GENERIC_MASK_HI) >>> 0;
  const userGenericLo = (uLo & GENERIC_MASK_LO) >>> 0;
  const userGenericHi = (uHi & GENERIC_MASK_HI) >>> 0;

  const userHasChat = hasBit(uLo, uHi, BIT_CHAT_MESSAGE);
  const userHasUser = hasBit(uLo, uHi, BIT_USER) || userTokens.latin.includes('account');
  const userHasVerify = hasBit(uLo, uHi, BIT_VERIFY);
  const userHasPayFamily = hasBit(uLo, uHi, BIT_PAY) || hasBit(uLo, uHi, BIT_INVOICE) || hasBit(uLo, uHi, BIT_REFUND);
  const userHasLogin = hasBit(uLo, uHi, BIT_LOGIN);
  const userHasPassword = hasBit(uLo, uHi, BIT_PASSWORD);
  const userHasUpdate = hasBit(uLo, uHi, BIT_UPDATE);
  const userHasReset = hasBit(uLo, uHi, BIT_RESET);

  const index = getCompiledRouterIndex(ir, activePrincipal);
  const queryUniqueTerms = [...new Set(userTokens.bm25Terms)];
  const queryUniqueLatin = [...new Set([...userTokens.latin, ...userTokens.stemmed])].filter(
    (t) => t.length >= 3 && !BM25_STOPWORDS.has(t)
  );
  const qSig = parseQueryArgSignals(queryText, userConcepts);

  // Stage 1: Posting-list recall + zero-GC BM25 & Latin-hit accumulation
  index.stampGen = (index.stampGen + 1) >>> 0;
  if (index.stampGen === 0) {
    index.scratchStamp.fill(0);
    index.stampGen = 1;
  }
  const stamp = index.stampGen;
  const sStamp = index.scratchStamp;
  const sBm25 = index.scratchBm25;
  const sLatin = index.scratchLatinHits;
  const sTouched = index.scratchTouched;
  let touchedCount = 0;

  const touchDoc = (docIdx) => {
    if (sStamp[docIdx] !== stamp) {
      sStamp[docIdx] = stamp;
      sBm25[docIdx] = 0;
      sLatin[docIdx] = 0;
      sTouched[touchedCount++] = docIdx;
    }
  };

  // 1a. BM25 posting lists
  const k1 = 1.5;
  const b = 0.75;
  const avgDocLen = index.avgDocLen;
  const docLens = index.docLens;
  for (let q = 0; q < queryUniqueTerms.length; q++) {
    const entry = index.termPostings.get(queryUniqueTerms[q]);
    if (!entry) continue;
    const { idf, list } = entry;
    for (let j = 0; j < list.length; j += 2) {
      const docIdx = list[j];
      const freq = list[j + 1];
      touchDoc(docIdx);
      sBm25[docIdx] += idf * ((freq * (k1 + 1)) / (freq + k1 * (1 - b + b * (docLens[docIdx] / avgDocLen))));
    }
  }

  // 1b. Concept posting lists (when specific domain/action concepts exist, skip broad generic-only postings
  //     such as `list`/`search` during recall; generic bits are still scored identically on all recalled docs!)
  const hasSpecificConcept = userSpecificLo !== 0 || userSpecificHi !== 0;
  for (let bit = 0; bit < CONCEPT_COUNT; bit++) {
    if (!hasBit(uLo, uHi, bit)) continue;
    if (hasSpecificConcept && hasBit(GENERIC_MASK_LO, GENERIC_MASK_HI, bit)) continue;
    const plist = index.conceptPostings[bit];
    for (let j = 0; j < plist.length; j++) {
      touchDoc(plist[j]);
    }
  }

  // 1c. Direct Latin / stemmed token posting lists
  for (let q = 0; q < queryUniqueLatin.length; q++) {
    const plist = index.latinPostings.get(queryUniqueLatin[q]);
    if (!plist) continue;
    for (let j = 0; j < plist.length; j++) {
      const docIdx = plist[j];
      touchDoc(docIdx);
      sLatin[docIdx] += 1;
    }
  }

  // 1d. Explicit k=v param names & enum label recall (captures arg-driven matches too)
  for (let q = 0; q < qSig.kvPairs.length; q++) {
    const plist = index.paramKeyPostings.get(qSig.kvPairs[q].rawKey);
    if (!plist) continue;
    for (let j = 0; j < plist.length; j++) touchDoc(plist[j]);
  }
  if (index.enumLabelEntries.length > 0) {
    const qLower = qSig.lower;
    for (let e = 0; e < index.enumLabelEntries.length; e++) {
      const ent = index.enumLabelEntries[e];
      if (qLower.includes(ent.label)) {
        const plist = ent.list;
        for (let j = 0; j < plist.length; j++) touchDoc(plist[j]);
      }
    }
  }
  // 1e. Pure-ID fallback if query had an entity ID but zero lexical/concept overlap
  if (touchedCount === 0 && qSig.entityId) {
    for (let j = 0; j < index.idParamDocs.length; j++) touchDoc(index.idParamDocs[j]);
  }

  // Stage 1.5: Fast bitmask filtering & exact baseScore calculation over touched candidates
  /** @type {Array<{ docIdx: number, baseScore: number, bm25Score: number, directLatinHits: number, specificCount: number, genericCount: number }>} */
  const preScored = [];
  const cLoArr = index.conceptLo;
  const cHiArr = index.conceptHi;
  const fArr = index.flags;

  for (let t = 0; t < touchedCount; t++) {
    const docIdx = sTouched[t];
    const f = fArr[docIdx];
    const docIsWrite = (f & FLAG_IS_WRITE) !== 0;

    // P0 SAFETY INVARIANT: A detected write intent must NEVER route to a READ / READ_POST capability or workflow!
    if (wantsWrite && !docIsWrite) continue;

    const dLo = cLoArr[docIdx];
    const dHi = cHiArr[docIdx];

    // Channel safety: never hijack an explicit external chat/email request onto an unrelated internal API!
    if (userHasChat && !hasBit(dLo, dHi, BIT_CHAT_MESSAGE)) continue;

    const directLatinHits = sLatin[docIdx];

    // P0 WRITE-ACTION PRECISION INVARIANT (O(1) bitwise!)
    if (wantsWrite) {
      const docWriteLo = (dLo & WRITE_MASK_LO) >>> 0;
      const docWriteHi = (dHi & WRITE_MASK_HI) >>> 0;
      if (docWriteLo !== 0 || docWriteHi !== 0) {
        let actionCompatible = (userWriteLo & docWriteLo) !== 0 || (userWriteHi & docWriteHi) !== 0;
        if (!actionCompatible && userHasPassword) {
          if (
            (userHasUpdate && hasBit(dLo, dHi, BIT_RESET)) ||
            (userHasReset && hasBit(dLo, dHi, BIT_UPDATE))
          ) {
            actionCompatible = true;
          }
        }
        if (!actionCompatible) continue;
      }
      if (hasUserEntity) {
        const hasEntityOverlap = (userEntityLo & dLo) !== 0 || (userEntityHi & dHi) !== 0;
        if (!hasEntityOverlap && directLatinHits === 0) continue;
      }
    }

    const specificCount = popcount32(userSpecificLo & dLo) + popcount32(userSpecificHi & dHi);
    const genericCount = popcount32(userGenericLo & dLo) + popcount32(userGenericHi & dHi);
    const bm25Score = sBm25[docIdx];

    let baseScore = specificCount * 35 + genericCount * 14;
    if (bm25Score > 0) baseScore += Math.min(60, Math.round(bm25Score * 14));
    if (directLatinHits > 0) baseScore += directLatinHits * 10;

    const isWorkflow = (f & FLAG_IS_WORKFLOW) !== 0;
    if (!isWorkflow) {
      if (wantsWrite && docIsWrite) baseScore += 20;
      if (wantsRead && !docIsWrite) baseScore += 16;
      if (wantsRead && docIsWrite) baseScore -= 18;
      if ((f & FLAG_IS_ACCOUNT) !== 0 && !userHasUser) baseScore -= 10;
      if (wantsWrite && !userHasVerify && (f & FLAG_IS_VERIFY) !== 0) baseScore -= 36;
      if ((f & FLAG_IS_PAY) !== 0 && !userHasPayFamily) baseScore -= 18;
      if (hasBit(dLo, dHi, BIT_LOGIN) && !userHasLogin) baseScore -= 30;
    } else {
      const wfGoalWantsRead = (f & FLAG_WF_GOAL_READ) !== 0;
      const strongCompositeMatch = specificCount >= 2 || bm25Score >= 2.2;
      const doc = index.docs[docIdx];
      if (doc.goalTerms && doc.goalTerms.size >= 2 && (specificCount >= 1 || directLatinHits > 0)) {
        let overlap = 0;
        for (let q = 0; q < queryUniqueTerms.length; q++) {
          if (doc.goalTerms.has(queryUniqueTerms[q])) overlap += 1;
        }
        const goalRecall = overlap / doc.goalTerms.size;
        if (overlap >= 3 && goalRecall >= 0.45 && (!wantsRead || !docIsWrite || wfGoalWantsRead)) {
          baseScore += Math.min(24, Math.round(goalRecall * 26));
        }
      }
      if (wantsWrite && docIsWrite) baseScore += 20 + 16;
      else if (wantsRead && !docIsWrite) baseScore += 16 + (strongCompositeMatch ? 14 : 0);
      else if (wantsRead && docIsWrite && wfGoalWantsRead) baseScore += 14 + (strongCompositeMatch ? 12 : 0);
      else if (!wantsWrite && !wantsRead && !docIsWrite) baseScore += strongCompositeMatch ? 12 : 0;
      else if (wantsRead && docIsWrite) baseScore -= 24;
    }

    // Admissible lower-bound discard: even with max +24 arg bonus, score <= 10 can never survive
    if (baseScore + 24 <= 10) continue;

    preScored.push({ docIdx, baseScore, bm25Score, directLatinHits, specificCount, genericCount });
  }

  // Stage 2: Exact admissible Top-K pruning before inline arg extraction & feasibility assembly.
  // `extractInlineArgHintsFast` adds at most +24 points. Track the `limit`-th highest SURVIVING
  // score (after `hasSpecificSignal` and `score > 10` filters); once `scored.length >= limit`,
  // any remaining candidate with `baseScore + 24 < kthSurvivingScore` can NEVER enter Top-K!
  preScored.sort((a, b) => b.baseScore - a.baseScore);

  const authCapturedForCaps = Boolean(ir.target?.authHints?.authCaptured || activePrincipal);
  const authCapturedForWf =
    ir.target?.authHints?.authCaptured !== false && Boolean(ir.target?.authHints?.authCaptured || activePrincipal);

  const scored = [];
  /** @type {number[]} */
  const topScoresDesc = [];
  const insertSurvivingScore = (s) => {
    let pos = topScoresDesc.length;
    while (pos > 0 && topScoresDesc[pos - 1] < s) pos--;
    topScoresDesc.splice(pos, 0, s);
    if (topScoresDesc.length > limit) topScoresDesc.length = limit;
  };

  for (let i = 0; i < preScored.length; i++) {
    const item = preScored[i];
    if (topScoresDesc.length >= limit && item.baseScore + 24 < topScoresDesc[limit - 1]) break;

    const doc = index.docs[item.docIdx];
    const { suggestedArgs, missingRequired } = extractInlineArgHintsFast(qSig, doc.paramDesc);
    const extractedKeysCount = Object.keys(suggestedArgs).length;

    const hasSpecificSignal =
      item.bm25Score > 0 || item.specificCount > 0 || item.directLatinHits > 0 || extractedKeysCount > 0;
    if (!hasSpecificSignal) continue;

    const score = item.baseScore + (extractedKeysCount > 0 ? Math.min(24, extractedKeysCount * 9) : 0);
    if (score <= 10) continue;
    insertSurvivingScore(score);

    const dLo = cLoArr[item.docIdx];
    const dHi = cHiArr[item.docIdx];
    const matchedConcepts = maskToConceptList((uLo & dLo) >>> 0, (uHi & dHi) >>> 0);
    const specificMatchedConcepts = maskToConceptList((userSpecificLo & dLo) >>> 0, (userSpecificHi & dHi) >>> 0);
    const lowSpecificity = item.bm25Score === 0 && item.specificCount === 0 && item.directLatinHits === 0;

    if (doc.kind === 'capability') {
      const { cap, human } = doc;
      const capIsWrite = (fArr[item.docIdx] & FLAG_IS_WRITE) !== 0;
      const access = evaluateCapabilityAccess(cap, activePrincipal, { authCaptured: authCapturedForCaps });
      const resolutionPlan = buildResolutionPlan(ir, cap, missingRequired);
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
        bm25Score: Math.round(item.bm25Score * 100) / 100,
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
    } else {
      const { wf, wfSafety } = doc;
      const wfIsWrite = (fArr[item.docIdx] & FLAG_IS_WRITE) !== 0;
      const title = wf.goal || wf.id;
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
          logicalSteps: [
            ...(missingRequired.length > 0 ? [`1. 补齐业务入参：${missingRequired.join('、')}`] : []),
            `调用 run_workflow(workflowId="${wf.id}") 自动执行全部只读步骤并汇总结论。`
          ],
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
        bm25Score: Math.round(item.bm25Score * 100) / 100,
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
