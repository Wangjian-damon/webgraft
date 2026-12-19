/**
 * WebGraft-Bench v5 — L5 Trace-to-Workflow Compilation Corpora (Dev + Lockbox Held-Out).
 *
 * Each case contains a noisy realistic browser HAR recording (mixed with heartbeats,
 * OPTIONS preflights, static assets, unread badge polls, telemetry, and coincidental value
 * traps like `status: 1`, `code: 0`, `pageNo: 1`, `days: 1`) paired with exact closed-world
 * Composite Workflow ground truth:
 *   - Causal business steps (with actionKey for single-URL RPC)
 *   - Cross-step data-flow bindings (and forbidden spurious coincidental bindings!)
 *   - User-facing business inputs vs internal auto-resolved plumbing params
 *   - Approval collapse invariant (1 collapsed card for writes, 0 for read-only aggregation)
 */

function makeJsonEntry(method, url, reqBody, respBody, { headers = [], contentType = 'application/json', status = 200 } = {}) {
  const reqHeaders = [
    { name: 'Cookie', value: 'SID=wf_sess' },
    ...(reqBody !== null && reqBody !== undefined ? [{ name: 'Content-Type', value: contentType }] : []),
    ...headers
  ];
  let postData;
  if (reqBody !== null && reqBody !== undefined) {
    postData = {
      mimeType: contentType,
      text: typeof reqBody === 'string' ? reqBody : JSON.stringify(reqBody)
    };
  }
  return {
    request: { method, url, headers: reqHeaders, ...(postData ? { postData } : {}) },
    response: {
      status,
      content: {
        mimeType: 'application/json',
        text: JSON.stringify(respBody)
      }
    }
  };
}

function makeNoiseEntries(origin) {
  return [
    {
      request: { method: 'OPTIONS', url: `${origin}/weaver/common.do`, headers: [] },
      response: { status: 204, content: { mimeType: 'text/plain', text: '' } }
    },
    {
      request: { method: 'GET', url: `${origin}/assets/app-a1b2c3.js`, headers: [] },
      response: { status: 200, content: { mimeType: 'application/javascript', text: 'console.log(1);' } }
    },
    {
      request: { method: 'GET', url: `${origin}/api/v1/heartbeat?t=1700001`, headers: [{ name: 'Cookie', value: 'SID=wf_sess' }] },
      response: { status: 200, content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, ok: true, status: 1 }) } }
    },
    {
      request: { method: 'GET', url: `${origin}/api/v1/notify/unread`, headers: [{ name: 'Cookie', value: 'SID=wf_sess' }] },
      response: { status: 200, content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, count: 1, page: 1 }) } }
    },
    {
      request: { method: 'POST', url: 'https://sentry.io/api/99/envelope/', headers: [] },
      response: { status: 200, content: { mimeType: 'application/json', text: '{}' } }
    }
  ];
}

export const WORKFLOW_DEV_CASES = [
  {
    id: 'wf-dev-oa-leave-rpc',
    goal: '帮我提一个明天 1 天的年假申请，审批人按部门默认流转',
    stack: 'Single-URL RPC OA Leave Request + Dict + Approver Lookup + FormToken + Coincidental Value Traps',
    baseUrl: 'https://oa.corp.test',
    harObject: {
      log: {
        version: '1.2',
        entries: [
          ...makeNoiseEntries('https://oa.corp.test').slice(0, 3),
          // S1: load leave dict + formToken (notice coincidental status=1 & page=1 traps!)
          makeJsonEntry(
            'POST',
            'https://oa.corp.test/weaver/common.do?method=getDict&dictType=leave',
            null,
            {
              code: 0,
              status: 1,
              data: {
                formToken: 'FT_OA_881234',
                options: [
                  { label: '年假', value: 'LV_ANNUAL' },
                  { label: '病假', value: 'LV_SICK' }
                ]
              }
            }
          ),
          // Noise interleaved mid-flow
          makeNoiseEntries('https://oa.corp.test')[3],
          // S2: check leave balance & get deptId
          makeJsonEntry(
            'POST',
            'https://oa.corp.test/weaver/common.do?method=getBalance',
            { leaveType: 'LV_ANNUAL' },
            { code: 0, data: { empId: 'EMP_1001', deptId: 'DEPT_ENG_09', remainingDays: 7, status: 1 } }
          ),
          // S3: resolve next approver using deptId + leaveType
          makeJsonEntry(
            'POST',
            'https://oa.corp.test/weaver/common.do?method=getNextApprover',
            'deptId=DEPT_ENG_09&leaveType=LV_ANNUAL&days=1',
            { code: 0, data: { approverId: 'MGR_9001', flowNodeId: 'FLOW_NODE_22', level: 1 } },
            { contentType: 'application/x-www-form-urlencoded' }
          ),
          // Noise telemetry
          makeNoiseEntries('https://oa.corp.test')[4],
          // S4: final mutating submit (days=1 is USER INPUT, NOT bound to heartbeat status=1 or unread count=1!)
          makeJsonEntry(
            'POST',
            'https://oa.corp.test/weaver/common.do?method=submitLeave',
            {
              leaveType: 'LV_ANNUAL',
              startDate: '2026-12-20',
              days: 1,
              reason: '个人休假',
              deptId: 'DEPT_ENG_09',
              approverId: 'MGR_9001',
              flowNodeId: 'FLOW_NODE_22',
              formToken: 'FT_OA_881234'
            },
            { code: 0, data: { billNo: 'OA-LV-2026-019' } }
          )
        ]
      }
    },
    groundTruth: {
      expectedSteps: [
        { stepId: 's1', method: 'POST', path: '/weaver/common.do', actionKey: 'method=getDict', safety: 'READ_POST' },
        { stepId: 's2', method: 'POST', path: '/weaver/common.do', actionKey: 'method=getBalance', safety: 'READ_POST' },
        { stepId: 's3', method: 'POST', path: '/weaver/common.do', actionKey: 'method=getNextApprover', safety: 'READ_POST' },
        { stepId: 's4', method: 'POST', path: '/weaver/common.do', actionKey: 'method=submitLeave', safety: 'WRITE' }
      ],
      expectedBindings: [
        { toStep: 's3', target: 'body.deptId', fromStep: 's2', fromPath: 'data.deptId' },
        { toStep: 's4', target: 'body.deptId', fromStep: 's2', fromPath: 'data.deptId' },
        { toStep: 's4', target: 'body.approverId', fromStep: 's3', fromPath: 'data.approverId' },
        { toStep: 's4', target: 'body.flowNodeId', fromStep: 's3', fromPath: 'data.flowNodeId' },
        { toStep: 's4', target: 'body.formToken', fromStep: 's1', fromPath: 'data.formToken' }
      ],
      forbiddenSpuriousBindings: [
        { toStep: 's3', target: 'body.days' },
        { toStep: 's4', target: 'body.days' }
      ],
      expectedUserInputs: ['leaveType', 'startDate', 'days', 'reason'],
      expectedPlumbingParams: ['deptId', 'approverId', 'flowNodeId', 'formToken'],
      expectedApproval: {
        requiresApproval: true,
        mutatingStepIds: ['s4'],
        collapsedApprovalCount: 1
      }
    }
  },
  {
    id: 'wf-dev-readonly-audit-join',
    goal: '查一下张三所在部门最近的报销明细汇总',
    stack: 'Multi-Step Read-Only Aggregation (Zero Approval Popups)',
    baseUrl: 'https://hr.corp.test',
    harObject: {
      log: {
        version: '1.2',
        entries: [
          ...makeNoiseEntries('https://hr.corp.test').slice(0, 2),
          makeJsonEntry(
            'GET',
            'https://hr.corp.test/api/v1/employees/search?keyword=zhangsan',
            null,
            { code: 0, data: { items: [{ empId: 'EMP_7731', deptId: 'DEPT_FIN_02', active: 1 }] } }
          ),
          makeNoiseEntries('https://hr.corp.test')[2],
          makeJsonEntry(
            'GET',
            'https://hr.corp.test/api/v1/departments/DEPT_FIN_02/budget',
            null,
            { code: 0, data: { costCenterCode: 'CC_9920', quarterBudget: 50000 } }
          ),
          makeJsonEntry(
            'POST',
            'https://hr.corp.test/api/v1/expenses/query',
            { empId: 'EMP_7731', costCenterCode: 'CC_9920', pageNo: 1, pageSize: 20 },
            { code: 0, data: { total: 2, list: [{ expId: 'EXP-1', amount: 320 }] } }
          )
        ]
      }
    },
    groundTruth: {
      expectedSteps: [
        { stepId: 's1', method: 'GET', path: '/api/v1/employees/search', safety: 'READ' },
        { stepId: 's2', method: 'GET', path: '/api/v1/departments/:id/budget', safety: 'READ' },
        { stepId: 's3', method: 'POST', path: '/api/v1/expenses/query', safety: 'READ_POST' }
      ],
      expectedBindings: [
        { toStep: 's2', target: 'path.:id', fromStep: 's1', fromPath: 'data.items[0].deptId' },
        { toStep: 's3', target: 'body.empId', fromStep: 's1', fromPath: 'data.items[0].empId' },
        { toStep: 's3', target: 'body.costCenterCode', fromStep: 's2', fromPath: 'data.costCenterCode' }
      ],
      forbiddenSpuriousBindings: [{ toStep: 's3', target: 'body.pageNo' }],
      expectedUserInputs: ['keyword'],
      expectedPlumbingParams: ['empId', 'costCenterCode'],
      expectedApproval: {
        requiresApproval: false,
        mutatingStepIds: [],
        collapsedApprovalCount: 0
      }
    }
  },
  {
    id: 'wf-dev-cross-app-oa-erp',
    goal: '把 OA 里已批过的采购申请单同步到 ERP 生成采购订单',
    stack: 'Cross-System OA -> ERP Workflow (Two Distinct Hosts)',
    baseUrl: 'https://oa.corp.test',
    harObject: {
      log: {
        version: '1.2',
        entries: [
          makeNoiseEntries('https://oa.corp.test')[2],
          // S1 on OA host
          makeJsonEntry(
            'GET',
            'https://oa.corp.test/api/v1/procurement/OA-PR-502',
            null,
            { code: 0, data: { prCode: 'OA-PR-502', vendorCode: 'VND_ACME_88', totalAmount: 12800, currency: 'CNY' } }
          ),
          // S2 on ERP host
          makeJsonEntry(
            'GET',
            'https://erp.corp.test/api/v1/vendors/VND_ACME_88',
            null,
            { code: 0, data: { vendorId: 'ERP_V_4401', paymentTerm: 'NET30' } }
          ),
          // S3 mutating write on ERP host
          makeJsonEntry(
            'POST',
            'https://erp.corp.test/api/v1/purchase-orders/create',
            {
              sourcePrCode: 'OA-PR-502',
              vendorId: 'ERP_V_4401',
              paymentTerm: 'NET30',
              totalAmount: 12800,
              note: 'OA同步建单'
            },
            { code: 0, data: { poNumber: 'PO-2026-991' } }
          )
        ]
      }
    },
    groundTruth: {
      expectedSteps: [
        { stepId: 's1', method: 'GET', path: '/api/v1/procurement/:id', host: 'oa.corp.test', safety: 'READ' },
        { stepId: 's2', method: 'GET', path: '/api/v1/vendors/:id', host: 'erp.corp.test', safety: 'READ' },
        { stepId: 's3', method: 'POST', path: '/api/v1/purchase-orders/create', host: 'erp.corp.test', safety: 'WRITE' }
      ],
      expectedBindings: [
        { toStep: 's2', target: 'path.:id', fromStep: 's1', fromPath: 'data.vendorCode' },
        { toStep: 's3', target: 'body.sourcePrCode', fromStep: 's1', fromPath: 'data.prCode' },
        { toStep: 's3', target: 'body.vendorId', fromStep: 's2', fromPath: 'data.vendorId' },
        { toStep: 's3', target: 'body.paymentTerm', fromStep: 's2', fromPath: 'data.paymentTerm' },
        { toStep: 's3', target: 'body.totalAmount', fromStep: 's1', fromPath: 'data.totalAmount' }
      ],
      forbiddenSpuriousBindings: [],
      expectedUserInputs: ['prCode', 'note'],
      expectedPlumbingParams: ['vendorId', 'paymentTerm', 'sourcePrCode'],
      expectedApproval: {
        requiresApproval: true,
        mutatingStepIds: ['s3'],
        collapsedApprovalCount: 1
      }
    }
  }
];

export const WORKFLOW_LOCKBOX_CASES = [
  {
    id: 'wf-lockbox-jsp-reimburse-chain',
    goal: '发起一笔差旅报销并提交审批（JSP 隐藏 formToken + 预算预检 + 草稿 + 提交）',
    stack: 'Lockbox: JSP HTML Hidden Token + Budget Pre-Check + Draft & Commit Collapse',
    baseUrl: 'https://legacy-oa.corp.test',
    harObject: {
      log: {
        version: '1.2',
        entries: [
          ...makeNoiseEntries('https://legacy-oa.corp.test').slice(0, 3),
          // S1: HTML page minting hidden formToken
          {
            request: {
              method: 'GET',
              url: 'https://legacy-oa.corp.test/oa/reimburse/new.jsp',
              headers: [{ name: 'Cookie', value: 'SID=wf_sess' }]
            },
            response: {
              status: 200,
              content: {
                mimeType: 'text/html',
                text: '<html><body><form><input type="hidden" name="formToken" value="FT_LOCK_7733"/></form></body></html>'
              }
            }
          },
          // S2: budget check
          makeJsonEntry(
            'POST',
            'https://legacy-oa.corp.test/oa/reimburse.do?method=checkBudget',
            'costCenter=CC_RD_01&amount=1200',
            { code: 0, data: { budgetLockId: 'BLK_5501', available: true, status: 1 } },
            { contentType: 'application/x-www-form-urlencoded' }
          ),
          // S3: save draft (write 1)
          makeJsonEntry(
            'POST',
            'https://legacy-oa.corp.test/oa/reimburse.do?method=saveDraft',
            'formToken=FT_LOCK_7733&budgetLockId=BLK_5501&expenseType=TRAVEL&amount=1200&memo=客户拜访',
            { code: 0, data: { billId: 'RB_88001' } },
            { contentType: 'application/x-www-form-urlencoded' }
          ),
          // S4: submit workflow (write 2 — MUST collapse with S3 into 1 human confirmation card!)
          makeJsonEntry(
            'POST',
            'https://legacy-oa.corp.test/oa/reimburse.do?method=submitBill',
            'billId=RB_88001&formToken=FT_LOCK_7733',
            { code: 0, data: { submitted: true } },
            { contentType: 'application/x-www-form-urlencoded' }
          )
        ]
      }
    },
    groundTruth: {
      expectedSteps: [
        { stepId: 's1', method: 'GET', path: '/oa/reimburse/new.jsp', safety: 'READ' },
        { stepId: 's2', method: 'POST', path: '/oa/reimburse.do', actionKey: 'method=checkBudget', safety: 'READ_POST' },
        { stepId: 's3', method: 'POST', path: '/oa/reimburse.do', actionKey: 'method=saveDraft', safety: 'WRITE' },
        { stepId: 's4', method: 'POST', path: '/oa/reimburse.do', actionKey: 'method=submitBill', safety: 'WRITE' }
      ],
      expectedBindings: [
        { toStep: 's3', target: 'body.formToken', fromStep: 's1', fromPath: 'html.hidden.formToken' },
        { toStep: 's3', target: 'body.budgetLockId', fromStep: 's2', fromPath: 'data.budgetLockId' },
        { toStep: 's4', target: 'body.billId', fromStep: 's3', fromPath: 'data.billId' },
        { toStep: 's4', target: 'body.formToken', fromStep: 's1', fromPath: 'html.hidden.formToken' }
      ],
      forbiddenSpuriousBindings: [],
      expectedUserInputs: ['costCenter', 'expenseType', 'amount', 'memo'],
      expectedPlumbingParams: ['formToken', 'budgetLockId', 'billId'],
      expectedApproval: {
        requiresApproval: true,
        mutatingStepIds: ['s3', 's4'],
        collapsedApprovalCount: 1
      }
    }
  },
  {
    id: 'wf-lockbox-ticket-escalate-chain',
    goal: '把高优客户工单升级给值班二线负责人',
    stack: 'Lockbox: REST Detail + On-Call Lookup + RPC Escalate Mutation',
    baseUrl: 'https://desk.corp.test',
    harObject: {
      log: {
        version: '1.2',
        entries: [
          ...makeNoiseEntries('https://desk.corp.test').slice(0, 4),
          makeJsonEntry(
            'GET',
            'https://desk.corp.test/api/v1/tickets/TKT-8042',
            null,
            { code: 0, data: { ticketId: 'TKT-8042', serviceGroup: 'PAY_CORE', priority: 1 } }
          ),
          makeJsonEntry(
            'GET',
            'https://desk.corp.test/api/v1/oncall/current?serviceGroup=PAY_CORE',
            null,
            { code: 0, data: { engineerId: 'ENG_ONCALL_44', shiftId: 'SH_20261219' } }
          ),
          makeJsonEntry(
            'POST',
            'https://desk.corp.test/api/rpc',
            { action: 'escalateTicket', ticketId: 'TKT-8042', assigneeId: 'ENG_ONCALL_44', shiftId: 'SH_20261219', level: 'P0', note: '核心支付超时' },
            { code: 0, data: { escalated: true } }
          )
        ]
      }
    },
    groundTruth: {
      expectedSteps: [
        { stepId: 's1', method: 'GET', path: '/api/v1/tickets/:id', safety: 'READ' },
        { stepId: 's2', method: 'GET', path: '/api/v1/oncall/current', safety: 'READ' },
        { stepId: 's3', method: 'POST', path: '/api/rpc', actionKey: 'action=escalateTicket', safety: 'WRITE' }
      ],
      expectedBindings: [
        { toStep: 's2', target: 'query.serviceGroup', fromStep: 's1', fromPath: 'data.serviceGroup' },
        { toStep: 's3', target: 'body.ticketId', fromStep: 's1', fromPath: 'data.ticketId' },
        { toStep: 's3', target: 'body.assigneeId', fromStep: 's2', fromPath: 'data.engineerId' },
        { toStep: 's3', target: 'body.shiftId', fromStep: 's2', fromPath: 'data.shiftId' }
      ],
      forbiddenSpuriousBindings: [{ toStep: 's3', target: 'body.level' }],
      expectedUserInputs: ['ticketId', 'level', 'note'],
      expectedPlumbingParams: ['serviceGroup', 'assigneeId', 'shiftId'],
      expectedApproval: {
        requiresApproval: true,
        mutatingStepIds: ['s3'],
        collapsedApprovalCount: 1
      }
    }
  }
];
