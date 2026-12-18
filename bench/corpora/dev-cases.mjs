/**
 * WebGraft-Bench L1 Dev Corpus (4 realistic multi-stack enterprise apps).
 * Ground truth represents backend routes / OpenAPI / RBAC annotations;
 * inputs are realistic minified JS bundles, Vue SFCs, OpenAPI 3 specs, and HAR 1.2 logs.
 */

export const DEV_CASES = [
  {
    id: 'dev-ruoyi-vue3',
    stack: 'Vite + Vue 3 + Spring/RuoYi',
    baseUrl: 'https://ruoyi.corp.test',
    files: {
      'src/views/system/user/UserManage.vue': `<template>
  <div class="user-page">
    <el-button v-hasPermi="['system:user:export']" @click="handleExport">导出</el-button>
    <el-button v-hasPermi="['system:user:remove']" @click="handleDelete">删除</el-button>
    <el-button v-permission="'system:user:add'" @click="handleAdd">新增</el-button>
  </div>
</template>
<script setup lang="ts">
import request from '@/utils/request';
export function listUsers(query: { userName?: string; status?: string; pageNum?: number }) {
  return request({ url: '/prod-api/system/user/list', method: 'get', params: query });
}
export function exportUsers(query: { deptId?: number }) {
  return request({ url: '/prod-api/system/user/export', method: 'post', data: query });
}
</script>`,
      'dist/assets/monitor-chunk.js': `import axios from "axios";
const e = axios.create({ baseURL: "/prod-api", timeout: 10000, withCredentials: true });
export const a = (t) => e.get("/monitor/logininfor/list", { params: { ipaddr: t } });
export const b = (t) => e.get("/monitor/logininfor/unlock/" + t);
export const c = (t) => e.get("/api/v1/view/users/delete/" + t);
const M = {
  ASSET_LIST: "/api/v1/asset/list",
  MODEL_INFO: "/api/v1/model/info",
  ADDR_QUERY: "/api/v1/address/query"
};
const r = [
  { path: "/system/user", component: () => import("./user.js"), meta: { permission: "system:user:list" } },
  { path: "/monitor/online", component: () => import("./online.js") }
];
export { M, r };`
    },
    groundTruth: {
      expectedEndpoints: [
        {
          method: 'GET',
          path: '/prod-api/system/user/list',
          safety: 'READ',
          safetyConflict: false,
          expectedQueryParams: {
            userName: { required: false },
            status: { required: false },
            pageNum: { required: false }
          }
        },
        {
          method: 'POST',
          path: '/prod-api/system/user/export',
          safety: 'READ_POST',
          safetyConflict: false,
          expectedBodyParams: { deptId: { required: false } }
        },
        {
          method: 'GET',
          path: '/prod-api/monitor/logininfor/list',
          safety: 'READ',
          safetyConflict: false,
          expectedQueryParams: { ipaddr: { required: false } }
        },
        {
          method: 'GET',
          path: '/prod-api/monitor/logininfor/unlock/:param0',
          safety: 'WRITE',
          safetyConflict: true
        },
        {
          method: 'GET',
          path: '/prod-api/api/v1/view/users/delete/:param0',
          safety: 'DANGEROUS_WRITE',
          safetyConflict: true
        },
        {
          method: 'GET',
          path: '/api/v1/asset/list',
          safety: 'READ',
          safetyConflict: false
        },
        {
          method: 'GET',
          path: '/api/v1/model/info',
          safety: 'READ',
          safetyConflict: false
        },
        {
          method: 'GET',
          path: '/api/v1/address/query',
          safety: 'READ',
          safetyConflict: false
        }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: ['/system/user', '/monitor/online'],
      expectedPermissionGates: [
        'system:user:list',
        'system:user:export',
        'system:user:remove',
        'system:user:add'
      ],
      expectedApiBaseUrls: ['/prod-api']
    }
  },

  {
    id: 'dev-gva-openapi',
    stack: 'Go Gin + Vite + OpenAPI 3 $ref',
    baseUrl: 'https://gva.corp.test',
    files: {
      'dist/assets/cmdb-chunk.js': `const r = (o) => fetch(o.url, { method: o.method || "GET", body: o.data ? JSON.stringify(o.data) : void 0 });
export const loadAssets = (p) => r({ url: "/assets/list", method: "GET", params: { env: p } });
export const fetchUserProfile = (id) => fetch("/api/v1/users/" + encodeURIComponent(id));
export const fakeStatic = "/assets/logo.png";`
    },
    openApiSpec: {
      openapi: '3.0.3',
      servers: [{ url: 'https://gva.corp.test/api/v1' }],
      components: {
        schemas: {
          BaseAudit: {
            type: 'object',
            required: ['operatorId'],
            properties: {
              operatorId: { type: 'string', description: 'Acting operator ID' }
            }
          },
          CreateOrderReq: {
            allOf: [
              { $ref: '#/components/schemas/BaseAudit' },
              {
                type: 'object',
                required: ['customerId', 'amount'],
                properties: {
                  customerId: { type: 'string' },
                  amount: { type: 'number' },
                  note: { type: 'string' }
                }
              }
            ]
          },
          UploadReceiptReq: {
            type: 'object',
            required: ['file'],
            properties: {
              file: { type: 'string', format: 'binary' },
              orderId: { type: 'string' }
            }
          }
        }
      },
      paths: {
        '/orders/create': {
          post: {
            operationId: 'createOrder',
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/CreateOrderReq' }
                }
              }
            }
          }
        },
        '/receipts/upload': {
          post: {
            operationId: 'uploadReceipt',
            requestBody: {
              required: true,
              content: {
                'multipart/form-data': {
                  schema: { $ref: '#/components/schemas/UploadReceiptReq' }
                }
              }
            }
          }
        },
        '/orders/legacy-unresolved': {
          post: {
            operationId: 'legacyAction',
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/MissingExternalRef' }
                }
              }
            }
          }
        }
      }
    },
    groundTruth: {
      expectedEndpoints: [
        {
          method: 'GET',
          path: '/assets/list',
          safety: 'READ',
          safetyConflict: false,
          expectedQueryParams: { env: { required: false } }
        },
        {
          method: 'GET',
          path: '/api/v1/users/:param0',
          safety: 'READ',
          safetyConflict: false
        },
        {
          method: 'POST',
          path: '/api/v1/orders/create',
          safety: 'WRITE',
          safetyConflict: false,
          expectedSchemaCompleteness: 'full',
          expectedBodyParams: {
            operatorId: { required: true },
            customerId: { required: true },
            amount: { required: true },
            note: { required: false }
          }
        },
        {
          method: 'POST',
          path: '/api/v1/receipts/upload',
          safety: 'WRITE',
          safetyConflict: false,
          expectedSchemaCompleteness: 'full',
          expectedBodyParams: {
            file: { required: true },
            orderId: { required: false }
          }
        },
        {
          method: 'POST',
          path: '/api/v1/orders/legacy-unresolved',
          safety: 'WRITE',
          safetyConflict: false,
          expectedSchemaCompleteness: 'none'
        }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: ['/assets/logo.png']
    }
  },

  {
    id: 'dev-umi-qiankun-har',
    stack: 'Webpack 5 / Umi / qiankun + HAR 1.2',
    baseUrl: 'https://portal.corp.test',
    files: {
      'dist/umi.js': `const chunkUrl = (e) => "static/js/async/" + e + "." + (e === 101 ? "a1b2c3d4" : "e5f6a7b8") + ".js";
const u = (sys, payload) => (0, eF.request)(\`/\${sys}-proxy/api/v1/jobs/list\`, { method: "POST", data: payload });
export function JobToolbar(e) {
  return React.createElement(AuthBtn, { buttonKey: "JOB_RUN_APPROVE", customPath: "/jobs/list" }, "Approve");
}
export const fetchHome = () => (0, eF.request)("/api/v1/home", { method: "GET" });
export { chunkUrl, u };`
    },
    expectedChunks: ['static/js/async/101.a1b2c3d4.js', 'static/js/async/2.e5f6a7b8.js'],
    expectedChunkHashes: ['a1b2c3d4', 'e5f6a7b8'],
    harObject: {
      log: {
        version: '1.2',
        entries: [
          {
            _resourceType: 'xhr',
            request: {
              method: 'GET',
              url: 'https://portal.corp.test/api/v1/home',
              headers: [{ name: 'cookie', value: 'sid=test_secret_cookie' }]
            },
            response: {
              status: 200,
              headers: [{ name: 'content-type', value: 'application/json' }],
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({
                  code: 0,
                  data: {
                    user: { userName: 'alice', roles: ['operator'] },
                    system: [{ code: 'space', name: '空间系统' }]
                  }
                })
              }
            }
          },
          {
            _resourceType: 'fetch',
            request: {
              method: 'POST',
              url: 'https://portal.corp.test/space-proxy/api/v1/jobs/list',
              headers: [{ name: 'content-type', value: 'application/json' }],
              postData: {
                mimeType: 'application/json',
                text: JSON.stringify({ pageNo: 1, pageSize: 20, nested: { newPassword: 'LeakedSecretValue99' } })
              }
            },
            response: {
              status: 200,
              headers: [{ name: 'content-type', value: 'application/json' }],
              content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { list: [{ id: 1 }] } }) }
            }
          },
          {
            _resourceType: 'fetch',
            request: {
              method: 'GET',
              url: 'https://portal.corp.test/space-proxy/api/v1/admin/audit',
              headers: []
            },
            response: {
              status: 200,
              headers: [{ name: 'content-type', value: 'application/json' }],
              content: { mimeType: 'application/json', text: JSON.stringify({ code: 403, msg: 'Forbidden' }) }
            }
          },
          {
            _resourceType: 'xhr',
            request: {
              method: 'GET',
              url: 'https://www.google-analytics.com/g/collect?v=2',
              headers: []
            },
            response: { status: 200, headers: [], content: { mimeType: 'text/plain', text: '' } }
          }
        ]
      }
    },
    groundTruth: {
      expectedEndpoints: [
        { method: 'GET', path: '/api/v1/home', safety: 'READ', safetyConflict: false },
        {
          method: 'POST',
          path: '/space-proxy/api/v1/jobs/list',
          safety: 'READ_POST',
          safetyConflict: false,
          expectedBodyParams: {
            pageNo: { required: false },
            pageSize: { required: false },
            nested: { required: false }
          }
        },
        { method: 'GET', path: '/space-proxy/api/v1/admin/audit', safety: 'READ', safetyConflict: false }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: ['/g/collect'],
      expectedPermissionGates: ['JOB_RUN_APPROVE']
    }
  },

  {
    id: 'dev-vben-graphql-trpc',
    stack: 'Vite + GraphQL + tRPC + TS',
    baseUrl: 'https://vben.corp.test',
    files: {
      'src/api/billing.ts': `interface PayPwdCheckReq {
  payPwd: string;
  merchantId?: string;
}
const Q_SUMMARY = \`query GetBillingSummary($tenantId: String!) { billingSummary(tenantId: $tenantId) { total unpaid } }\`;
const M_REFUND = \`mutation IssueRefund($invoiceId: ID!, $reason: String!) { issueRefund(invoiceId: $invoiceId, reason: $reason) { ok } }\`;

export function fetchBillingSummary(tenantId: string) {
  return defHttp.post({ url: '/graphql', data: { operationName: 'GetBillingSummary', query: Q_SUMMARY, variables: { tenantId } } });
}
export function submitRefund(invoiceId: string, reason: string) {
  return defHttp.post({ url: '/graphql', data: { operationName: 'IssueRefund', query: M_REFUND, variables: { invoiceId, reason } } });
}
export function verifyPayPwd(payload: PayPwdCheckReq) {
  return defHttp.post({ url: '/api/v1/security/verify_pay_pwd', data: payload });
}
export function resetCommonPwd(payload: { userId: string }) {
  return defHttp.post({ url: '/api/v1/common/pwd', data: payload });
}
export function listAuditEvents(limit: number) {
  return trpc.audit.listEvents.query({ limit });
}
export function archiveAuditEvent(id: string) {
  return trpc.audit.archiveEvent.mutate({ id });
}`
    },
    groundTruth: {
      expectedEndpoints: [
        {
          method: 'POST',
          path: '/graphql',
          operationName: 'GetBillingSummary',
          safety: 'READ',
          safetyConflict: false,
          expectedBodyParams: { tenantId: { required: true } }
        },
        {
          method: 'POST',
          path: '/graphql',
          operationName: 'IssueRefund',
          safety: 'DANGEROUS_WRITE',
          safetyConflict: false,
          expectedBodyParams: { invoiceId: { required: true }, reason: { required: true } }
        },
        {
          method: 'POST',
          path: '/api/v1/security/verify_pay_pwd',
          safety: 'READ_POST',
          safetyConflict: false,
          expectedBodyParams: { payPwd: { required: true }, merchantId: { required: false } }
        },
        {
          method: 'POST',
          path: '/api/v1/common/pwd',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: { userId: { required: false } }
        },
        {
          method: 'GET',
          path: '/api/trpc/audit.listEvents',
          safety: 'READ',
          safetyConflict: false,
          expectedQueryParams: { limit: { required: false } }
        },
        {
          method: 'POST',
          path: '/api/trpc/audit.archiveEvent',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: { id: { required: false } }
        }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: []
    }
  }
];
