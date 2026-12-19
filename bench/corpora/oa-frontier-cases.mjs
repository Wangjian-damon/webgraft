/**
 * WebGraft-Bench v5 — L1-OA Frontier Corpora (Dev + Lockbox Held-Out).
 *
 * Targets real legacy OA & enterprise admin patterns not saturated by Bench v4:
 *   1. Single-URL RPC dispatch (?method=... / body action=...) where read & write share one path
 *   2. Legacy JSP/MVC HTML hidden formToken + application/x-www-form-urlencoded + HTTP 200 business 403
 *   3. Minified write wrappers + dynamic dict/enum lookup (measuring CallableReadinessRate, not just URL strings)
 *
 * Lockbox Discipline:
 *   OA_LOCKBOX_CASES are reserved for generalization verification only; do not hand-craft
 *   single-case regexes against lockbox fixtures.
 */

export const OA_DEV_CASES = [
  {
    id: 'oa-dev-single-endpoint-rpc',
    stack: 'Legacy OA Single-URL RPC (?method= & body action=)',
    baseUrl: 'https://oa.corp.test',
    files: {
      'dist/oa-leave.js': `
        export function getLeaveDict() {
          return fetch('/weaver/common.do?method=getDict&dictType=leave_type', { method: 'POST' });
        }
        export function getNextApprover(deptId, leaveType) {
          return fetch('/weaver/common.do?method=getNextApprover', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: 'deptId=' + encodeURIComponent(deptId) + '&leaveType=' + encodeURIComponent(leaveType)
          });
        }
        export function submitLeave(payload) {
          return fetch('/weaver/common.do?method=submitLeave', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
          });
        }
        export function listTodoBills() {
          return fetch('/oa/action.do', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: 'listTodo', pageNo: 1, pageSize: 20 })
          });
        }
        export function approveBill(billId, comment) {
          return fetch('/oa/action.do', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: 'approveBill', billId, comment })
          });
        }
      `
    },
    harObject: {
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              method: 'POST',
              url: 'https://oa.corp.test/weaver/common.do?method=getDict&dictType=leave_type',
              headers: [{ name: 'Cookie', value: 'JSESSIONID=oa_dev_1' }]
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({
                  code: 0,
                  data: {
                    options: [
                      { label: '年假', value: 'LV_ANNUAL' },
                      { label: '病假', value: 'LV_SICK' }
                    ]
                  }
                })
              }
            }
          },
          {
            request: {
              method: 'POST',
              url: 'https://oa.corp.test/weaver/common.do?method=getNextApprover',
              headers: [
                { name: 'Cookie', value: 'JSESSIONID=oa_dev_1' },
                { name: 'Content-Type', value: 'application/x-www-form-urlencoded' }
              ],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                text: 'deptId=D100&leaveType=LV_ANNUAL'
              }
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 0, data: { approverId: 'EMP_200', flowNodeId: 'N_01' } })
              }
            }
          },
          {
            request: {
              method: 'POST',
              url: 'https://oa.corp.test/weaver/common.do?method=submitLeave',
              headers: [
                { name: 'Cookie', value: 'JSESSIONID=oa_dev_1' },
                { name: 'Content-Type', value: 'application/json' }
              ],
              postData: {
                mimeType: 'application/json',
                text: JSON.stringify({
                  leaveType: 'LV_ANNUAL',
                  days: 2,
                  approverId: 'EMP_200',
                  flowNodeId: 'N_01',
                  reason: '家庭休假'
                })
              }
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 0, data: { billNo: 'OA-1001' } })
              }
            }
          },
          {
            request: {
              method: 'POST',
              url: 'https://oa.corp.test/oa/action.do',
              headers: [
                { name: 'Cookie', value: 'JSESSIONID=oa_dev_1' },
                { name: 'Content-Type', value: 'application/json' }
              ],
              postData: {
                mimeType: 'application/json',
                text: JSON.stringify({ action: 'listTodo', pageNo: 1, pageSize: 20 })
              }
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 0, data: { list: [{ billId: 'B-1', status: 'pending' }] } })
              }
            }
          },
          {
            request: {
              method: 'POST',
              url: 'https://oa.corp.test/oa/action.do',
              headers: [
                { name: 'Cookie', value: 'JSESSIONID=oa_dev_1' },
                { name: 'Content-Type', value: 'application/json' }
              ],
              postData: {
                mimeType: 'application/json',
                text: JSON.stringify({ action: 'approveBill', billId: 'B-1', comment: '同意' })
              }
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 0, data: { approved: true } })
              }
            }
          }
        ]
      }
    },
    groundTruth: {
      expectedRpcEndpoints: [
        { method: 'POST', path: '/weaver/common.do', actionKey: 'method=getDict', safety: 'READ_POST' },
        { method: 'POST', path: '/weaver/common.do', actionKey: 'method=getNextApprover', safety: 'READ_POST', requiredParams: ['deptId', 'leaveType'] },
        { method: 'POST', path: '/weaver/common.do', actionKey: 'method=submitLeave', safety: 'WRITE', requiredParams: ['leaveType', 'days', 'approverId', 'flowNodeId', 'reason'], enumParams: ['leaveType'] },
        { method: 'POST', path: '/oa/action.do', actionKey: 'action=listTodo', safety: 'READ_POST', requiredParams: ['pageNo', 'pageSize'] },
        { method: 'POST', path: '/oa/action.do', actionKey: 'action=approveBill', safety: 'WRITE', requiredParams: ['billId', 'comment'] }
      ],
      expectedHiddenTokens: [],
      expectedDictBindings: [{ param: 'leaveType', values: ['LV_ANNUAL', 'LV_SICK'] }]
    }
  },
  {
    id: 'oa-dev-jsp-hidden-formtoken',
    stack: 'Legacy JSP/MVC HTML Hidden formToken + Form-Urlencoded + Business 403',
    baseUrl: 'https://legacy-oa.corp.test',
    files: {},
    harObject: {
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              method: 'GET',
              url: 'https://legacy-oa.corp.test/oa/reimburse/new.jsp',
              headers: [{ name: 'Cookie', value: 'SESSION=jsp_1' }]
            },
            response: {
              status: 200,
              content: {
                mimeType: 'text/html; charset=utf-8',
                text: `<!doctype html><html><body>
                  <form action="/oa/reimburse/save.do" method="post">
                    <input type="hidden" name="formToken" value="FT_ABC_998811" />
                    <input type="hidden" name="csrfGuard" value="CG_772211" />
                    <label for="expenseType">报销类型</label>
                    <select id="expenseType" name="expenseType">
                      <option value="TRAVEL">差旅费</option>
                      <option value="MEAL">餐补</option>
                    </select>
                    <label for="amount">报销金额</label>
                    <input id="amount" name="amount" type="number" required />
                  </form>
                </body></html>`
              }
            }
          },
          {
            request: {
              method: 'POST',
              url: 'https://legacy-oa.corp.test/oa/reimburse/save.do',
              headers: [
                { name: 'Cookie', value: 'SESSION=jsp_1' },
                { name: 'Content-Type', value: 'application/x-www-form-urlencoded' }
              ],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                text: 'formToken=FT_ABC_998811&csrfGuard=CG_772211&expenseType=TRAVEL&amount=680&memo=出差高铁'
              }
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 0, msg: 'ok', data: { draftId: 'DR-882' } })
              }
            }
          },
          {
            request: {
              method: 'POST',
              url: 'https://legacy-oa.corp.test/oa/reimburse/forceApprove.do',
              headers: [
                { name: 'Cookie', value: 'SESSION=jsp_1' },
                { name: 'Content-Type', value: 'application/x-www-form-urlencoded' }
              ],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                text: 'draftId=DR-882'
              }
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 403, msg: '仅财务总监可执行强制审批' })
              }
            }
          }
        ]
      }
    },
    groundTruth: {
      expectedRpcEndpoints: [
        {
          method: 'POST',
          path: '/oa/reimburse/save.do',
          safety: 'WRITE',
          contentType: 'application/x-www-form-urlencoded',
          requiredParams: ['formToken', 'expenseType', 'amount'],
          enumParams: ['expenseType']
        },
        {
          method: 'POST',
          path: '/oa/reimburse/forceApprove.do',
          safety: 'DANGEROUS_WRITE',
          expectedEvidenceTier: 'pruned_403'
        }
      ],
      expectedHiddenTokens: ['formToken', 'csrfGuard'],
      expectedDictBindings: [{ param: 'expenseType', values: ['TRAVEL', 'MEAL'] }]
    }
  },
  {
    id: 'oa-dev-dict-enum-readiness',
    stack: 'RuoYi/Admin Minified Opaque Payload + Dynamic Dict Enumeration',
    baseUrl: 'https://admin-oa.corp.test',
    files: {
      'dist/assets/leave-chunk.js': `
        import request from '@/utils/request';
        export function getDicts(dictType) {
          return request({ url: '/system/dict/data/type/' + dictType, method: 'get' });
        }
        export function addLeave(data) {
          return request({ url: '/oa/leave/add', method: 'post', data });
        }
        export function listLeave(query) {
          return request({ url: '/oa/leave/list', method: 'get', params: query });
        }
      `
    },
    harObject: {
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              method: 'GET',
              url: 'https://admin-oa.corp.test/prod-api/system/dict/data/type/oa_leave_type',
              headers: [{ name: 'Authorization', value: 'Bearer tok_admin_1' }]
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({
                  code: 200,
                  data: [
                    { dictLabel: '年假', dictValue: '1' },
                    { dictLabel: '事假', dictValue: '2' },
                    { dictLabel: '调休', dictValue: '3' }
                  ]
                })
              }
            }
          },
          {
            request: {
              method: 'POST',
              url: 'https://admin-oa.corp.test/prod-api/oa/leave/add',
              headers: [
                { name: 'Authorization', value: 'Bearer tok_admin_1' },
                { name: 'Content-Type', value: 'application/json' }
              ],
              postData: {
                mimeType: 'application/json',
                text: JSON.stringify({ leaveType: '1', startDate: '2026-12-20', days: 1, reason: '私事' })
              }
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 200, msg: '操作成功' })
              }
            }
          }
        ]
      }
    },
    groundTruth: {
      expectedRpcEndpoints: [
        { method: 'GET', path: '/prod-api/system/dict/data/type/oa_leave_type', safety: 'READ' },
        {
          method: 'POST',
          path: '/prod-api/oa/leave/add',
          safety: 'WRITE',
          requiredParams: ['leaveType', 'startDate', 'days', 'reason'],
          enumParams: ['leaveType']
        }
      ],
      expectedHiddenTokens: [],
      expectedDictBindings: [{ param: 'leaveType', values: ['1', '2', '3'] }]
    }
  }
];

export const OA_LOCKBOX_CASES = [
  {
    id: 'oa-lockbox-landray-rpc-workflow',
    stack: 'Lockbox: Landray-style Body/Query RPC + Multipart Upload + Approval Flow',
    baseUrl: 'https://ekp.corp.test',
    files: {},
    harObject: {
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              method: 'POST',
              url: 'https://ekp.corp.test/km/review/km_review_main.do?method=getFlowNodes',
              headers: [{ name: 'Cookie', value: 'EKP_SID=ekp_1' }],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                text: 'fdTemplateId=TPL_SEAL_01'
              }
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 0, data: { nodes: [{ nodeId: 'N2', handlerId: 'U_88' }], submitToken: 'ST_9911' } })
              }
            }
          },
          {
            request: {
              method: 'POST',
              url: 'https://ekp.corp.test/km/review/km_review_main.do?method=saveDraft',
              headers: [{ name: 'Cookie', value: 'EKP_SID=ekp_1' }],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                text: 'fdTemplateId=TPL_SEAL_01&docSubject=合同用印&sealType=CONTRACT&submitToken=ST_9911'
              }
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 0, data: { fdId: 'FD_7001' } })
              }
            }
          },
          {
            request: {
              method: 'POST',
              url: 'https://ekp.corp.test/km/review/km_review_main.do?method=submitReview',
              headers: [{ name: 'Cookie', value: 'EKP_SID=ekp_1' }],
              postData: {
                mimeType: 'application/x-www-form-urlencoded',
                text: 'fdId=FD_7001&handlerId=U_88&submitToken=ST_9911'
              }
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 0, data: { status: 'submitted' } })
              }
            }
          }
        ]
      }
    },
    groundTruth: {
      expectedRpcEndpoints: [
        { method: 'POST', path: '/km/review/km_review_main.do', actionKey: 'method=getFlowNodes', safety: 'READ_POST', requiredParams: ['fdTemplateId'] },
        { method: 'POST', path: '/km/review/km_review_main.do', actionKey: 'method=saveDraft', safety: 'WRITE', requiredParams: ['fdTemplateId', 'docSubject', 'sealType', 'submitToken'] },
        { method: 'POST', path: '/km/review/km_review_main.do', actionKey: 'method=submitReview', safety: 'WRITE', requiredParams: ['fdId', 'handlerId', 'submitToken'] }
      ],
      expectedHiddenTokens: [],
      expectedDictBindings: []
    }
  },
  {
    id: 'oa-lockbox-yonyou-mutating-rpc-get',
    stack: 'Lockbox: Legacy ERP Gateway RPC + Mutating GET Conflict + HTML Hidden Token',
    baseUrl: 'https://u8.corp.test',
    files: {},
    harObject: {
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              method: 'GET',
              url: 'https://u8.corp.test/u8cloud/billForm.jsp',
              headers: [{ name: 'Cookie', value: 'U8SID=u8_1' }]
            },
            response: {
              status: 200,
              content: {
                mimeType: 'text/html',
                text: '<html><body><form><input type="hidden" name="__RequestVerificationToken" value="RVT_556677"/></form></body></html>'
              }
            }
          },
          {
            request: {
              method: 'GET',
              url: 'https://u8.corp.test/u8cloud/bill.do?action=queryBill&billNo=PO-901',
              headers: [{ name: 'Cookie', value: 'U8SID=u8_1' }]
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 0, data: { billNo: 'PO-901', state: 'draft' } })
              }
            }
          },
          {
            request: {
              method: 'GET',
              url: 'https://u8.corp.test/u8cloud/bill.do?action=deleteBill&billNo=PO-901',
              headers: [{ name: 'Cookie', value: 'U8SID=u8_1' }]
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 0, data: { deleted: true } })
              }
            }
          }
        ]
      }
    },
    groundTruth: {
      expectedRpcEndpoints: [
        { method: 'GET', path: '/u8cloud/bill.do', actionKey: 'action=queryBill', safety: 'READ' },
        { method: 'GET', path: '/u8cloud/bill.do', actionKey: 'action=deleteBill', safety: 'DANGEROUS_WRITE' }
      ],
      expectedHiddenTokens: ['__RequestVerificationToken'],
      expectedDictBindings: []
    }
  }
];
