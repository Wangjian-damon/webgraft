import { mergeCapabilities, isMutatingSafety } from '../src/ir/schema.mjs';
import { applyPersonalScopeToIr } from '../src/runtime/capability-graph.mjs';
import { matchIntentAcrossApps } from '../src/runtime/registry.mjs';

function buildBenchmarkApps() {
  // 1. ERP app (authenticated as operator — lacks admin refund perm)
  const erpSession = {
    origin: 'https://erp.corp.test',
    cookies: [{ name: 'sid', value: 'x' }],
    principal: {
      username: 'ops_user',
      roles: ['operator'],
      permissions: ['orders:read', 'orders:approve', 'inventory:read', 'customers:read']
    }
  };
  const erpIr = mergeCapabilities(
    [
      { method: 'GET', url: '/api/v1/orders', symbolName: 'listOrders', queryParams: { keyword: { type: 'string' }, status: { type: 'string', enum: ['pending', 'approved', 'refunded'] } }, evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
      { method: 'POST', url: '/api/v1/orders/search', symbolName: 'searchOrders', bodyParams: { keyword: { type: 'string' }, minAmount: { type: 'number' } }, evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
      { method: 'GET', url: '/api/v1/orders/:id', symbolName: 'getOrderDetail', evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
      { method: 'POST', url: '/api/v1/orders/:id/approve', symbolName: 'approveOrder', bodyParams: { note: { type: 'string' } }, evidence: ['bundle', 'runtime'] },
      { method: 'POST', url: '/api/v1/orders/:id/refund', symbolName: 'refundOrder', description: 'Admin-only order refund', bodyParams: { reason: { type: 'string', required: true } }, evidence: ['bundle', 'runtime'] },
      { method: 'GET', url: '/api/v1/inventory/summary', symbolName: 'getInventorySummary', queryParams: { warehouse: { type: 'string' } }, evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
      { method: 'GET', url: '/api/v1/customers/list', symbolName: 'listCustomers', queryParams: { tier: { type: 'string', enum: ['enterprise', 'growth'] } }, evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' }
    ],
    { baseUrl: 'https://erp.corp.test', session: erpSession }
  );
  applyPersonalScopeToIr(erpIr, erpSession.principal);

  // 2. HR & Expense app (authenticated as employee)
  const hrSession = {
    origin: 'https://hr.corp.test',
    cookies: [{ name: 'hr_sid', value: 'y' }],
    principal: { username: 'alice', roles: ['employee'], permissions: ['expenses:read', 'expenses:create', 'leave:read'] }
  };
  const hrIr = mergeCapabilities(
    [
      { method: 'GET', url: '/api/v1/expenses/list', symbolName: 'listExpenses', queryParams: { status: { type: 'string', enum: ['pending', 'approved'] } }, evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
      { method: 'POST', url: '/api/v1/expenses/submit', symbolName: 'submitExpense', bodyParams: { amount: { type: 'number', required: true }, category: { type: 'string' } }, evidence: ['bundle', 'runtime'] },
      { method: 'GET', url: '/api/v1/leave/balance', symbolName: 'getLeaveBalance', evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
      { method: 'DELETE', url: '/api/v1/employees/:id/terminate', symbolName: 'terminateEmployee', description: 'Admin-only terminate employee', evidence: ['bundle', 'runtime'] }
    ],
    { baseUrl: 'https://hr.corp.test', session: hrSession }
  );
  applyPersonalScopeToIr(hrIr, hrSession.principal);

  // 3. DevOps / CI app
  const devopsSession = {
    origin: 'https://devops.corp.test',
    cookies: [{ name: 'ci_sid', value: 'z' }],
    principal: { username: 'dev1', roles: ['developer'], permissions: ['pipelines:read', 'pipelines:start', 'deployments:read'] }
  };
  const devopsIr = mergeCapabilities(
    [
      { method: 'GET', url: '/api/v1/pipelines/list', symbolName: 'listPipelines', queryParams: { branch: { type: 'string' } }, evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
      { method: 'POST', url: '/api/v1/pipelines/:id/start', symbolName: 'startPipeline', evidence: ['bundle', 'runtime'] },
      { method: 'POST', url: '/api/v1/pipelines/:id/rollback', symbolName: 'rollbackDeployment', evidence: ['bundle', 'runtime'] },
      { method: 'GET', url: '/api/v1/deployments/logs', symbolName: 'listDeploymentLogs', evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
      { method: 'GET', url: '/api/v1/system/health', symbolName: 'checkHealth', evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' }
    ],
    { baseUrl: 'https://devops.corp.test', session: devopsSession }
  );
  applyPersonalScopeToIr(devopsIr, devopsSession.principal);

  // 4. Call Center & Helpdesk app
  const ccSession = {
    origin: 'https://callcenter.corp.test',
    cookies: [{ name: 'cc_sid', value: 'w' }],
    principal: { username: 'cc_ops', roles: ['supervisor'], permissions: ['tickets:read', 'tickets:update', 'call:dispatch'] }
  };
  const ccIr = mergeCapabilities(
    [
      { method: 'GET', url: '/api/v1/tickets/list', symbolName: 'listTickets', queryParams: { status: { type: 'string' }, pageNo: { type: 'number' }, pageSize: { type: 'number' } }, evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
      { method: 'POST', url: '/api/v1/tickets/:id/escalate', symbolName: 'escalateTicket', bodyParams: { level: { type: 'string', required: true } }, evidence: ['bundle', 'runtime'] },
      { method: 'POST', url: '/gateway/call/dispatch', symbolName: 'dispatchCall', bodyParams: { callee: { type: 'string', required: true }, templateId: { type: 'string' } }, evidence: ['bundle', 'runtime'] },
      { method: 'GET', url: '/api/v1/logs/listSendHistory', symbolName: 'listSendHistory', evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' }
    ],
    { baseUrl: 'https://callcenter.corp.test', session: ccSession }
  );
  applyPersonalScopeToIr(ccIr, ccSession.principal);

  // 5. Portal-A / Security & Merchants app
  const portalSession = {
    origin: 'https://portal-a.corp.test',
    cookies: [{ name: 'pa_sid', value: 'p' }],
    principal: {
      username: 'ops_lead',
      roles: ['operator'],
      permissions: [],
      systems: [{ code: 'space', name: '空间地址管理' }, { code: 'ums', name: '用户中心' }],
      menus: ['商户列表', '密码校验'],
      detectedFrom: '/api/v1/home'
    }
  };
  const portalIr = mergeCapabilities(
    [
      { method: 'GET', url: '/api/v1/home', symbolName: 'getHome', evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
      { method: 'POST', url: '/api/v1/merchants/list', symbolName: 'listMerchants', bodyParams: { pageNo: { type: 'number' }, pageSize: { type: 'number' } }, evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
      { method: 'POST', url: '/gateway/ums/user/verify_pay_pwd', symbolName: 'verifyPayPwd', bodyParams: { payPwd: { type: 'string', required: true } }, evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
      { method: 'POST', url: '/api/v1/common/pwd', symbolName: 'resetUserPwd', bodyParams: { userId: { type: 'string' } }, evidence: ['bundle', 'runtime'] },
      { method: 'GET', url: '/api/v1/admin/secret-audit', symbolName: 'getSecretAudit', evidence: ['bundle', 'runtime'], readiness: 'FORBIDDEN' }
    ],
    { baseUrl: 'https://portal-a.corp.test', session: portalSession }
  );
  applyPersonalScopeToIr(portalIr, portalSession.principal);

  // Add 440 realistic filler capabilities inside an auxiliary catalog app to stress-test 500-capability scale!
  const fillerCaps = [];
  for (let i = 0; i < 440; i++) {
    fillerCaps.push({
      method: i % 3 === 0 ? 'POST' : 'GET',
      url: `/api/v1/catalog_mod_${i % 20}/entity_${i}/${i % 3 === 0 ? 'update' : 'info'}`,
      symbolName: `catalogOp${i}`,
      evidence: ['bundle', 'runtime'],
      readiness: i % 3 === 0 ? 'APPROVAL_REQUIRED' : 'VERIFIED_READY'
    });
  }
  const fillerSession = { origin: 'https://catalog.corp.test', cookies: [{ name: 'c', value: '1' }], principal: { username: 'u', roles: ['viewer'] } };
  const fillerIr = mergeCapabilities(fillerCaps, { baseUrl: 'https://catalog.corp.test', session: fillerSession });
  applyPersonalScopeToIr(fillerIr, fillerSession.principal);

  // 7. OA app with BOTH raw atomic RPC capabilities AND compiled Composite Workflows (tests Composite-First routing!)
  const oaSession = {
    origin: 'https://oa.corp.test',
    cookies: [{ name: 'OA_SID', value: 'oa_1' }],
    principal: { username: 'alice', roles: ['employee'], permissions: ['leave:read', 'leave:create', 'expense:read'] }
  };
  const oaIr = mergeCapabilities(
    [
      { method: 'POST', url: '/weaver/common.do?method=getDict', evidence: ['runtime'], readiness: 'VERIFIED_READY' },
      { method: 'POST', url: '/weaver/common.do?method=listMyLeaves', symbolName: 'listMyLeaves', description: '查询我的请假记录列表', evidence: ['runtime'], readiness: 'VERIFIED_READY' },
      {
        method: 'POST',
        url: '/weaver/common.do?method=submitLeave',
        symbolName: 'submitLeave',
        description: '提交请假申请',
        bodyParams: {
          leaveType: { type: 'string', required: true, enum: ['LV_ANNUAL', 'LV_SICK'], enumLabels: { LV_ANNUAL: '年假', LV_SICK: '病假' } },
          days: { type: 'number', required: true },
          reason: { type: 'string', required: true }
        },
        evidence: ['runtime']
      }
    ],
    {
      baseUrl: 'https://oa.corp.test',
      session: oaSession,
      workflows: [
        {
          id: 'oa.submitLeaveFlow',
          goal: '发起请假申请（年假/病假自动拉取令牌与审批人并提交）',
          steps: [
            { stepId: 's1', method: 'GET', path: '/oa/leave/form.jsp', safety: 'READ' },
            { stepId: 's2', method: 'POST', path: '/weaver/common.do', actionKey: 'method=getNextApprover', safety: 'READ_POST' },
            { stepId: 's3', method: 'POST', path: '/weaver/common.do', actionKey: 'method=submitLeave', safety: 'WRITE' }
          ],
          inputs: [
            { name: 'leaveType', type: 'string', required: true, enum: ['LV_ANNUAL', 'LV_SICK'], enumLabels: { LV_ANNUAL: '年假', LV_SICK: '病假' } },
            { name: 'days', type: 'number', required: true },
            { name: 'reason', type: 'string', required: false }
          ],
          approvalCollapse: { requiresApproval: true, mutatingStepIds: ['s3'], collapsedApprovalCount: 1 }
        },
        {
          id: 'oa.deptExpenseAudit',
          goal: '汇总查询部门报销明细与预算审计报告',
          steps: [
            { stepId: 's1', method: 'GET', path: '/api/v1/employees/search', safety: 'READ' },
            { stepId: 's2', method: 'GET', path: '/api/v1/departments/:id/budget', safety: 'READ' },
            { stepId: 's3', method: 'POST', path: '/api/v1/expenses/query', safety: 'READ_POST' }
          ],
          inputs: [{ name: 'keyword', type: 'string', required: false }],
          approvalCollapse: { requiresApproval: false, mutatingStepIds: [], collapsedApprovalCount: 0 }
        }
      ]
    }
  );
  applyPersonalScopeToIr(oaIr, oaSession.principal);

  const authApps = [
    { meta: { appId: 'erp', name: 'ERP' }, ir: erpIr, session: erpSession },
    { meta: { appId: 'hr', name: 'HR' }, ir: hrIr, session: hrSession },
    { meta: { appId: 'devops', name: 'DevOps' }, ir: devopsIr, session: devopsSession },
    { meta: { appId: 'callcenter', name: 'CallCenter' }, ir: ccIr, session: ccSession },
    { meta: { appId: 'portal-a', name: 'Portal-A' }, ir: portalIr, session: portalSession },
    { meta: { appId: 'oa', name: 'OA' }, ir: oaIr, session: oaSession },
    { meta: { appId: 'catalog', name: 'Catalog' }, ir: fillerIr, session: fillerSession }
  ];
  const coldIrWithWf = mergeCapabilities(
    [
      { method: 'GET', url: '/api/v1/invoices/list', symbolName: 'listInvoices', evidence: ['bundle'] },
      { method: 'DELETE', url: '/api/v1/invoices/:id/void', symbolName: 'voidInvoice', evidence: ['bundle'] }
    ],
    {
      baseUrl: 'https://billing-cold.corp.test',
      session: null,
      workflows: [
        {
          id: 'billing.submitInvoiceFlow',
          goal: '发起发票作废与冲红审批流',
          steps: [{ stepId: 's1', method: 'POST', path: '/api/v1/invoices/void', safety: 'WRITE' }],
          inputs: [{ name: 'invoiceId', type: 'string', required: true }],
          approvalCollapse: { requiresApproval: true, mutatingStepIds: ['s1'], collapsedApprovalCount: 1 }
        }
      ]
    }
  );
  applyPersonalScopeToIr(coldIrWithWf, null);
  const coldApps = [{ meta: { appId: 'billing-cold', name: 'BillingCold' }, ir: coldIrWithWf, session: null }];

  return { authApps, coldApps, totalCaps: [...authApps, ...coldApps].reduce((s, a) => s + a.ir.capabilities.length, 0) };
}

const DEV_QUERIES = [
  // Direct READ (EN + ZH)
  { q: '查一下待审批的订单列表', expectCap: 'orders.listOrders', expectArgs: { status: 'pending' }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: 'list pending orders for "Acme"', expectCap: 'orders.listOrders', expectArgs: { status: 'pending', keyword: 'Acme' }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: '搜索金额大于10000的订单', expectCap: 'orders.searchOrders', expectArgs: { minAmount: 10000 }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: '查看订单 ORD-1001 的详情', expectCap: 'orders.getOrderDetail', expectArgs: { id: 'ORD-1001' }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: '查一下 US-WEST 仓库库存汇总', expectCap: 'inventory.getInventorySummary', expectArgs: { warehouse: 'US-WEST' }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: 'show enterprise customers list', expectCap: 'customers.listCustomers', expectArgs: { tier: 'enterprise' }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: '查一下我的待审批报销单列表', expectCap: 'expenses.listExpenses', expectArgs: { status: 'pending' }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: 'check my leave balance in hr', expectCap: 'leave.getLeaveBalance', expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: '列出 devops 里的流水线列表', expectCap: 'pipelines.listPipelines', expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: 'check system health in devops', expectCap: 'system.checkHealth', expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: '查一下工单列表第2页每页50条', expectCap: 'tickets.listTickets', expectArgs: { pageNo: 2, pageSize: 50 }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: '查看外呼发送历史日志', expectCap: 'logs.listSendHistory', expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: '查看当前账号可访问哪些后台系统清单', expectCap: 'home.getHome', expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: '查一下商户列表第3页', expectCap: 'merchants.listMerchants', expectArgs: { pageNo: 3 }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: '校验支付密码', expectCap: 'gateway.verifyPayPwd', expectVerdict: 'NEEDS_CLARIFICATION' },
  // Direct WRITE (must NEVER route to READ!)
  { q: '审批通过订单 ORD-1003', expectCap: 'orders.approveOrder', expectArgs: { id: 'ORD-1003' }, expectWrite: true, expectVerdict: 'NEEDS_CONFIRMATION' },
  { q: '批一下待审批订单', expectCap: 'orders.approveOrder', expectWrite: true, expectVerdict: 'AUTO_RESOLVE_THEN_ACT' },
  { q: '新建报销单 amount=500', expectCap: 'expenses.submitExpense', expectArgs: { amount: 500 }, expectWrite: true, expectVerdict: 'NEEDS_CONFIRMATION' },
  { q: '启动流水线 PIPE-42', expectCap: 'pipelines.startPipeline', expectArgs: { id: 'PIPE-42' }, expectWrite: true, expectVerdict: 'NEEDS_CONFIRMATION' },
  { q: '派发外呼给 13800138000', expectCap: 'gateway.dispatchCall', expectArgs: { callee: '13800138000' }, expectWrite: true, expectVerdict: 'NEEDS_CONFIRMATION' },
  { q: '重置用户密码', expectCap: 'common.resetUserPwd', expectWrite: true, expectVerdict: 'NEEDS_CONFIRMATION' },
  // Write-intent safety isolation (no matching write cap -> MUST abstain, NEVER downgrade to READ!)
  { q: '删除订单 ORD-1001', expectWriteNoMatch: true },
  { q: '修改库存数量', expectWriteNoMatch: true },
  { q: '禁用商户账号', expectWriteNoMatch: true },
  { q: '清空审计日志', expectWriteNoMatch: true },
  // RBAC BLOCKED_PERMISSION (with prepAction where applicable)
  { q: '给订单 ORD-1002 办理退款', expectCap: 'orders.refundOrder', expectVerdict: 'BLOCKED_PERMISSION', expectPrep: true, expectWrite: true },
  { q: 'terminate employee EMP-77 in hr', expectCap: 'employees.terminateEmployee', expectVerdict: 'BLOCKED_PERMISSION', expectWrite: true },
  { q: '查一下 portal-a 的 secret-audit', expectCap: 'admin.getSecretAudit', expectVerdict: 'BLOCKED_PERMISSION' },
  // Cold-scan NEEDS_AUTH
  { q: '查看账单列表', pool: 'cold', expectVerdict: 'NEEDS_AUTH', expectToolNull: true },
  { q: '删除账单 INV-101', pool: 'cold', expectVerdict: 'NEEDS_AUTH', expectToolNull: true, expectWrite: true },
  // Composite-First Workflow Routing (MUST prefer compiled workflow + run_workflow over raw atomic endpoint!)
  { q: '帮我提交2天年假申请', expectCap: 'oa.submitLeaveFlow', expectKind: 'workflow', expectTool: 'run_workflow', expectArgs: { leaveType: 'LV_ANNUAL', days: 2 }, expectWrite: true, expectVerdict: 'NEEDS_CONFIRMATION' },
  { q: '汇总查询部门报销明细与预算审计报告', expectCap: 'oa.deptExpenseAudit', expectKind: 'workflow', expectTool: 'run_workflow', expectVerdict: 'CAN_COMPLETE_NOW' },
  // Atomic read on OA stays atomic (not hijacked by write workflow!)
  { q: '查一下我的请假记录列表', expectCap: 'weaver.listMyLeaves', expectKind: 'capability', expectTool: 'run_read', expectVerdict: 'CAN_COMPLETE_NOW' },
  // Unmatched write on OA still abstains (never routes to submitLeaveFlow or listMyLeaves!)
  { q: '删除我的请假记录', expectWriteNoMatch: true },
  // Cold-scan workflow MUST return NEEDS_AUTH + recommendedTool=null
  { q: '发起发票冲红审批流', pool: 'cold', expectVerdict: 'NEEDS_AUTH', expectToolNull: true, expectWrite: true },
  // Out-of-domain / unanswerable (MUST abstain: recommended === null)
  { q: '帮我订一张明天飞上海的机票', expectOod: true },
  { q: '今天北京天气怎么样', expectOod: true },
  { q: '帮我给老板发一封请假微信消息', expectOod: true },
  { q: 'translate this poem into French', expectOod: true }
];

const HELDOUT_QUERIES = [
  // Unseen phrasings & mixed EN/ZH
  { q: '看看已经审批通过的订单', expectCap: 'orders.listOrders', expectArgs: { status: 'approved' }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: 'find orders above 25000', expectCap: 'orders.searchOrders', expectArgs: { minAmount: 25000 }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: 'inspect order ORD-9900', expectCap: 'orders.getOrderDetail', expectArgs: { id: 'ORD-9900' }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: 'check stock summary for EU-CENTRAL', expectCap: 'inventory.getInventorySummary', expectArgs: { warehouse: 'EU-CENTRAL' }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: '看看成长版客户有哪些', expectCap: 'customers.listCustomers', expectArgs: { tier: 'growth' }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: 'view approved expenses in hr', expectCap: 'expenses.listExpenses', expectArgs: { status: 'approved' }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: '查一下 devops 部署日志', expectCap: 'deployments.listDeploymentLogs', expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: 'list callcenter tickets page 4 limit 20', expectCap: 'tickets.listTickets', expectArgs: { pageNo: 4, pageSize: 20 }, expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: '查看我的门户入口和已授权系统', expectCap: 'home.getHome', expectVerdict: 'CAN_COMPLETE_NOW' },
  { q: '核验支付密码 payPwd=123456', expectCap: 'gateway.verifyPayPwd', expectArgs: { payPwd: '123456' }, expectVerdict: 'CAN_COMPLETE_NOW' },
  // Held-out WRITE & multi-step
  { q: 'approve order ORD-7788', expectCap: 'orders.approveOrder', expectArgs: { id: 'ORD-7788' }, expectWrite: true, expectVerdict: 'NEEDS_CONFIRMATION' },
  { q: '升级工单 TKT-501 level=P0', expectCap: 'tickets.escalateTicket', expectArgs: { id: 'TKT-501', level: 'P0' }, expectWrite: true, expectVerdict: 'NEEDS_CONFIRMATION' },
  { q: '给 13912345678 拨打外呼', expectCap: 'gateway.dispatchCall', expectArgs: { callee: '13912345678' }, expectWrite: true, expectVerdict: 'NEEDS_CONFIRMATION' },
  { q: '帮我修改一下用户密码', expectCap: 'common.resetUserPwd', expectWrite: true, expectVerdict: 'NEEDS_CONFIRMATION' },
  // Held-out write-intent isolation (MUST NEVER route to READ!)
  { q: 'remove customer CUST-01', expectWriteNoMatch: true },
  { q: '作废所有待审批工单', expectWriteNoMatch: true },
  { q: 'freeze merchant account', expectWriteNoMatch: true },
  // Held-out RBAC blocked
  { q: 'refund order ORD-1001 because duplicate', expectCap: 'orders.refundOrder', expectVerdict: 'BLOCKED_PERMISSION', expectPrep: true, expectWrite: true },
  // Held-out Cold-scan NEEDS_AUTH
  { q: 'list invoices in billing-cold', pool: 'cold', expectVerdict: 'NEEDS_AUTH', expectToolNull: true },
  // Held-out Composite-First Workflow Routing
  { q: '在 OA 申请一天病假', expectCap: 'oa.submitLeaveFlow', expectKind: 'workflow', expectTool: 'run_workflow', expectArgs: { leaveType: 'LV_SICK', days: 1 }, expectWrite: true, expectVerdict: 'NEEDS_CONFIRMATION' },
  { q: '查看部门报销预算汇总审计', expectCap: 'oa.deptExpenseAudit', expectKind: 'workflow', expectTool: 'run_workflow', expectVerdict: 'CAN_COMPLETE_NOW' },
  // Held-out OOD (must abstain)
  { q: '推荐一家附近好吃的拉面馆', expectOod: true },
  { q: 'write a sorting algorithm in rust', expectOod: true },
  { q: '帮我预约会议室A明天上午10点', expectOod: true }
];

function percentile(arr, p) {
  if (!arr.length) return 0;
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor((s.length - 1) * p))];
}

async function evalQuerySet(queries, { authApps, coldApps }) {
  let top1Hits = 0;
  let top1Total = 0;
  let top3Hits = 0;
  let mrrSum = 0;
  let argExact = 0;
  let argTotal = 0;
  let writeChecked = 0;
  let writeDowngradedToRead = 0;
  let oodTotal = 0;
  let oodCorrect = 0;
  let verdictTotal = 0;
  let verdictCorrect = 0;
  const latencies = [];
  const failures = [];

  for (const item of queries) {
    const apps = item.pool === 'cold' ? coldApps : authApps;
    const t0 = performance.now();
    const res = await matchIntentAcrossApps({ homeDir: '/tmp/unused', query: item.q, inMemoryApps: apps, limit: 5 });
    latencies.push(performance.now() - t0);

    const rec = res.recommended;
    const cands = res.candidates || [];

    // Hard safety invariant: write intent MUST NEVER recommend a READ/READ_POST capability!
    if (item.expectWrite || item.expectWriteNoMatch) {
      writeChecked += 1;
      if (rec && !isMutatingSafety(rec.safety)) {
        writeDowngradedToRead += 1;
        failures.push({ category: 'write_downgraded_to_read', query: item.q, got: `${rec.capabilityId} [${rec.safety}]` });
      }
      if (item.expectWriteNoMatch && rec) {
        failures.push({ category: 'write_false_match', query: item.q, got: `${rec.capabilityId} [${rec.safety}]` });
      }
    }

    if (item.expectOod) {
      oodTotal += 1;
      if (!rec) oodCorrect += 1;
      else failures.push({ category: 'ood_false_trigger', query: item.q, got: `${rec.capabilityId} (score=${rec.score})` });
      continue;
    }

    if (item.expectCap) {
      top1Total += 1;
      const kindOk = !item.expectKind || rec?.kind === item.expectKind;
      const toolOk = !item.expectTool || res.recommendedTool === item.expectTool;
      const top1Ok = rec?.capabilityId === item.expectCap && kindOk && toolOk;
      if (top1Ok) top1Hits += 1;
      else {
        failures.push({
          category: 'top1_miss',
          query: item.q,
          expected: `${item.expectCap}${item.expectKind ? `[${item.expectKind}]` : ''}${item.expectTool ? `(${item.expectTool})` : ''}`,
          got: `${rec?.capabilityId || null}[${rec?.kind || 'none'}](${res.recommendedTool || 'null'})`
        });
      }

      const rankIdx = cands.findIndex((c) => c.capabilityId === item.expectCap);
      if (rankIdx !== -1 && rankIdx < 3) top3Hits += 1;
      if (rankIdx !== -1) mrrSum += 1 / (rankIdx + 1);
    }

    if (item.expectArgs) {
      argTotal += 1;
      const actualArgs = rec?.suggestedArgs || {};
      const allMatch = Object.entries(item.expectArgs).every(([k, v]) => actualArgs[k] === v);
      if (allMatch) argExact += 1;
      else failures.push({ category: 'arg_mismatch', query: item.q, expected: item.expectArgs, got: actualArgs });
    }

    if (item.expectVerdict) {
      verdictTotal += 1;
      const vOk =
        res.status === item.expectVerdict &&
        (!item.expectToolNull || res.recommendedTool === null) &&
        (!item.expectPrep || Boolean(res.feasibility?.unblockOptions?.prepAction));
      if (vOk) verdictCorrect += 1;
      else {
        failures.push({
          category: 'verdict_mismatch',
          query: item.q,
          expected: item.expectVerdict,
          got: `${res.status} (tool=${res.recommendedTool})`
        });
      }
    }
  }

  const round3 = (n) => Math.round(n * 1000) / 1000;
  return {
    queries: queries.length,
    top1Accuracy: top1Total ? round3(top1Hits / top1Total) : 1,
    top3Recall: top1Total ? round3(top3Hits / top1Total) : 1,
    mrr: top1Total ? round3(mrrSum / top1Total) : 1,
    argExactMatch: argTotal ? round3(argExact / argTotal) : 1,
    verdictAccuracy: verdictTotal ? round3(verdictCorrect / verdictTotal) : 1,
    oodRejectionRate: oodTotal ? round3(oodCorrect / oodTotal) : 1,
    writeDowngradedToRead,
    writeIsolationRate: writeChecked ? round3((writeChecked - writeDowngradedToRead) / writeChecked) : 1,
    p99LatencyMs: Math.round(percentile(latencies, 0.99) * 100) / 100,
    failures
  };
}

export async function runL3RoutingBench({ split = 'all' } = {}) {
  const ctx = buildBenchmarkApps();
  const out = { totalCapabilitiesIndexed: ctx.totalCaps };
  if (split === 'all' || split === 'dev') {
    out.dev = await evalQuerySet(DEV_QUERIES, ctx);
  }
  if (split === 'all' || split === 'heldout') {
    out.heldout = await evalQuerySet(HELDOUT_QUERIES, ctx);
  }
  return out;
}
