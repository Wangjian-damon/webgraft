/**
 * WebGraft-Bench v4 L1 Dev Corpus (10 realistic multi-stack enterprise apps).
 * Ground truth represents backend routes / OpenAPI / Swagger 2.0 / RBAC annotations;
 * inputs cover single-file bundles, multi-file TS monorepos, Vite 5/6 ESM multi-chunk bundles,
 * Ant Design Pro (@umijs/max request + declare namespace + TS utility types), RuoYi-Vue3
 * (proxy.download + parseStrEmpty param wrapping), GraphQL fragments, OpenAPI/Swagger, and HAR 1.2 logs.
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
          safety: 'DANGEROUS_WRITE',
          safetyConflict: false,
          expectedBodyParams: { userId: { required: true, type: 'string' } }
        },
        {
          method: 'GET',
          path: '/api/trpc/audit.listEvents',
          safety: 'READ',
          safetyConflict: false,
          expectedQueryParams: { limit: { required: true, type: 'number' } }
        },
        {
          method: 'POST',
          path: '/api/trpc/audit.archiveEvent',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: { id: { required: true, type: 'string' } }
        }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: []
    }
  },

  {
    id: 'dev-minified-scope-perm-chunks',
    stack: 'Webpack 5 / Rspack Minified Multi-Module Bundle',
    baseUrl: 'https://erp-min.corp.test',
    files: {
      'dist/assets/erp-bundle.js': `function moduleOrders() {
  const e = "/api/v1";
  const c = "/orders";
  return fetch(e + c + "/list");
}
function moduleInvoices() {
  const e = "/api/v2";
  const c = "/invoices";
  return fetch(e + c + "/search", { method: "POST", body: JSON.stringify({ page: 1 }) });
}
const APP_CONSTS = {
  PERM_ORDER_APPROVE: "erp:order:approve",
  STATUS_OPEN: "open",
  THEME_DARK: "dark",
  DEFAULT_LOCALE: "zh_CN",
  TAB_OVERVIEW: "overview"
};
const AUTH_CODES = {
  INVOICE_EXPORT: "erp:invoice:export"
};
export function canApproveOrder() {
  return hasPermission(APP_CONSTS.PERM_ORDER_APPROVE);
}
const h = { 12: "aa11bb22", 34: "cc33dd44" };
const n = { 12: "orders-chunk", 34: "invoices-chunk" };
export const loadChunkUrl = (id) => "assets/" + (n[id] || id) + "." + h[id] + ".js";
export { moduleOrders, moduleInvoices, AUTH_CODES };`
    },
    expectedChunkHashes: ['aa11bb22', 'cc33dd44'],
    groundTruth: {
      expectedEndpoints: [
        {
          method: 'GET',
          path: '/api/v1/orders/list',
          safety: 'READ',
          safetyConflict: false
        },
        {
          method: 'POST',
          path: '/api/v2/invoices/search',
          safety: 'READ_POST',
          safetyConflict: false,
          expectedBodyParams: { page: { required: false, type: 'number' } }
        }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: ['/api/v2/invoices/list', '/api/v1/orders/search'],
      expectedPermissionGates: ['erp:order:approve', 'erp:invoice:export']
    }
  },

  {
    id: 'dev-ts-modern-swagger2',
    stack: 'Modern TypeScript (type/extends/destructure/nullable) + Swagger 2.0 + oneOf/anyOf',
    baseUrl: 'https://crm-v2.corp.test',
    files: {
      'src/api/crm.ts': `interface BaseAuditReq {
  tenantId: string;
  operatorId?: string;
}
interface CloseDealReq extends BaseAuditReq {
  dealId: string;
  reason?: string | null;
}
type UpdateTicketReq = {
  ticketId: string;
  priority: 'low' | 'high';
  retryCount?: number | null;
  urgent?: boolean | null;
};
export function updateTicket({ ticketId, priority, retryCount, urgent }: UpdateTicketReq) {
  return request({ url: '/api/v1/tickets/update', method: 'post', data: { ticketId, priority, retryCount, urgent } });
}
export function closeDeal(payload: CloseDealReq) {
  return request({ url: '/api/v1/deals/close', method: 'post', data: payload });
}`
    },
    openApiSpec: {
      swagger: '2.0',
      basePath: '/crm-api',
      definitions: {
        ContactEmailChannel: {
          type: 'object',
          required: ['tenantId', 'email'],
          properties: {
            tenantId: { type: 'string' },
            email: { type: 'string' }
          }
        },
        ContactPhoneChannel: {
          type: 'object',
          required: ['tenantId', 'phone'],
          properties: {
            tenantId: { type: 'string' },
            phone: { type: 'string' }
          }
        },
        NotifyContactReq: {
          anyOf: [
            { $ref: '#/definitions/ContactEmailChannel' },
            { $ref: '#/definitions/ContactPhoneChannel' }
          ]
        },
        CreateLeadReq: {
          type: 'object',
          required: ['companyName', 'ownerId'],
          properties: {
            companyName: { type: 'string' },
            ownerId: { type: 'number' },
            source: { type: 'string' }
          }
        }
      },
      paths: {
        '/leads/create': {
          post: {
            operationId: 'createLead',
            parameters: [
              {
                name: 'body',
                in: 'body',
                required: true,
                schema: { $ref: '#/definitions/CreateLeadReq' }
              }
            ]
          }
        },
        '/contacts/notify': {
          post: {
            operationId: 'notifyContact',
            parameters: [
              {
                name: 'body',
                in: 'body',
                required: true,
                schema: { $ref: '#/definitions/NotifyContactReq' }
              }
            ]
          }
        }
      }
    },
    groundTruth: {
      expectedEndpoints: [
        {
          method: 'POST',
          path: '/api/v1/tickets/update',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: {
            ticketId: { required: true, type: 'string' },
            priority: { required: true, type: 'string' },
            retryCount: { required: false, type: 'number' },
            urgent: { required: false, type: 'boolean' }
          }
        },
        {
          method: 'POST',
          path: '/api/v1/deals/close',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: {
            tenantId: { required: true, type: 'string' },
            operatorId: { required: false, type: 'string' },
            dealId: { required: true, type: 'string' },
            reason: { required: false, type: 'string' }
          }
        },
        {
          method: 'POST',
          path: '/crm-api/leads/create',
          safety: 'WRITE',
          safetyConflict: false,
          expectedSchemaCompleteness: 'full',
          expectedBodyParams: {
            companyName: { required: true, type: 'string' },
            ownerId: { required: true, type: 'number' },
            source: { required: false, type: 'string' }
          }
        },
        {
          method: 'POST',
          path: '/crm-api/contacts/notify',
          safety: 'WRITE',
          safetyConflict: false,
          expectedSchemaCompleteness: 'full',
          expectedBodyParams: {
            tenantId: { required: true, type: 'string' },
            email: { required: false, type: 'string' },
            phone: { required: false, type: 'string' }
          }
        }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: []
    }
  },

  {
    id: 'dev-crossfile-ts-monorepo',
    stack: 'Multi-File TS Repo (barrel index.ts + @/ alias + cross-file axios clients/constants/types)',
    baseUrl: 'https://erp-mono.corp.test',
    files: {
      'src/utils/http.ts': `import axios from 'axios';
export const erpClient = axios.create({ baseURL: '/erp-api', withCredentials: true });
export const billingClient = axios.create({ baseURL: '/billing-api', withCredentials: true });
export default erpClient;`,
      'src/api/shared/base.ts': `export interface AuditMeta {
  tenantId: string;
  traceId?: string | null;
}`,
      'src/api/shared/urls.ts': `export const API_VER = '/v2';
export const ORDER_URLS = {
  LIST: '/orders/list',
  CANCEL: '/orders/cancel'
};
export const BILLING_URLS = {
  SUMMARY: '/invoices/summary'
};`,
      'src/api/shared/index.ts': `export * from './base';
export { ORDER_URLS as ORDERS_API, API_VER } from './urls';`,
      'src/api/orders/types.ts': `import type { AuditMeta } from '../shared';
export interface CancelOrderReq extends AuditMeta {
  orderId: string;
  reason: string;
  refundAmount?: number | null;
}`,
      'src/api/orders/service.ts': `import erpHttp, { billingClient } from '@/utils/http';
import { ORDERS_API, API_VER } from '../shared';
import { BILLING_URLS } from '../shared/urls';
import type { CancelOrderReq } from './types';

export function listOrders() {
  return erpHttp.get(API_VER + ORDERS_API.LIST);
}
export function cancelOrder(payload: CancelOrderReq) {
  return erpHttp.post(API_VER + ORDERS_API.CANCEL, payload);
}
export function getBillingSummary(month: string) {
  return billingClient.get(BILLING_URLS.SUMMARY, { params: { month } });
}`
    },
    groundTruth: {
      expectedEndpoints: [
        {
          method: 'GET',
          path: '/erp-api/v2/orders/list',
          safety: 'READ',
          safetyConflict: false
        },
        {
          method: 'POST',
          path: '/erp-api/v2/orders/cancel',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: {
            tenantId: { required: true, type: 'string' },
            traceId: { required: false, type: 'string' },
            orderId: { required: true, type: 'string' },
            reason: { required: true, type: 'string' },
            refundAmount: { required: false, type: 'number' }
          }
        },
        {
          method: 'GET',
          path: '/billing-api/invoices/summary',
          safety: 'READ',
          safetyConflict: false,
          expectedQueryParams: {
            month: { required: true, type: 'string' }
          }
        }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: []
    }
  },

  {
    id: 'dev-vite-esm-gql-fragments',
    stack: 'Vite 5/6 ESM Multi-Chunk + Base64url Chunk Hashes + GraphQL Fragments + Array.join/new URL',
    baseUrl: 'https://jobs-saas.corp.test',
    files: {
      'dist/assets/shared-Cg3fK9pL.js': `import axios from "axios";
export const c = axios.create({ baseURL: "/saas-api" });
export const P = { JOBS: "/jobs", EXPORTS: "/exports" };
export const U = "fragment JobFields on Job { id status updatedAt }";`,
      'dist/assets/jobs-B9xK2m4p.js': `import { c as r, P as p, U as f } from "./shared-Cg3fK9pL.js";
const Q_JOB = \`\${f}
  query GetJobDetail($jobId: ID!, $includeLogs: Boolean) {
    job(id: $jobId, includeLogs: $includeLogs) { ...JobFields }
  }\`;
const M_RETRY = gql\`
  mutation RetryJob($jobId: ID!) {
    retryJob(id: $jobId) { ...JobFields }
  }
  \${f}
\`;
export const getJob = (jobId, includeLogs) => r.post("/graphql", { query: Q_JOB, variables: { jobId, includeLogs } });
export const cancelJob = (id) => fetch(["/saas-api", "jobs", id, "cancel"].join("/"), { method: "POST" });
export const downloadExport = (id) => fetch(new URL("/saas-api" + p.EXPORTS + "/" + encodeURIComponent(id), window.location.origin).toString());
const viteChunks = { 1: "B9xK2m4p", 2: "Cg3fK9pL" };
export const preload = (k) => "assets/view-" + viteChunks[k] + ".js";
export const lazyMap = ["assets/billing-Dx7rT4qN.js", "assets/audit-Hp2wV8mK.js"];
export { M_RETRY };`
    },
    expectedChunkHashes: ['B9xK2m4p', 'Cg3fK9pL', 'Dx7rT4qN', 'Hp2wV8mK'],
    groundTruth: {
      expectedEndpoints: [
        {
          method: 'POST',
          path: '/saas-api/graphql',
          operationName: 'GetJobDetail',
          safety: 'READ',
          safetyConflict: false,
          expectedBodyParams: {
            jobId: { required: true },
            includeLogs: { required: false }
          }
        },
        {
          method: 'POST',
          path: '/graphql',
          operationName: 'RetryJob',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: {
            jobId: { required: true }
          }
        },
        {
          method: 'POST',
          path: '/saas-api/jobs/:id/cancel',
          safety: 'WRITE',
          safetyConflict: false
        },
        {
          method: 'GET',
          path: '/saas-api/exports/:id',
          safety: 'READ',
          safetyConflict: false
        }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: []
    }
  },

  {
    id: 'dev-antdesign-pro-umi',
    stack: 'Ant Design Pro (@umijs/max bare request(url, opts) + declare namespace + TS utility types + test exclusion)',
    baseUrl: 'https://pro-admin.corp.test',
    files: {
      'src/services/typings.d.ts': `declare namespace API {
  type LoginParams = {
    username: string;
    password: string;
    autoLogin?: boolean;
  };
  type RuleItem = {
    id: string;
    name: string;
    status: string;
    callNo?: number;
  };
}`,
      'src/services/api.ts': `import { request } from '@umijs/max';

type RuleQuery = { current?: number; pageSize?: number } & Partial<Pick<API.RuleItem, 'name' | 'status'>>;
type CreateRuleInput = Omit<API.RuleItem, 'id'>;

export async function currentUser() {
  return request<{ data: API.LoginParams }>('/api/currentUser', { method: 'GET' });
}
export async function loginAccount(body: API.LoginParams) {
  return request('/api/login/account', { method: 'POST', data: body });
}
export async function listTags() {
  return request('/api/tags');
}
export async function queryRules(params: RuleQuery) {
  return request('/api/rule', { params });
}
export async function createRule(payload: CreateRuleInput) {
  return request('/api/rule/create', { method: 'POST', data: payload });
}`,
      'src/services/api.test.tsx': `import { request } from '@umijs/max';
export const fakeUnitTestCall = () => request('/api/unit-test-only-mock', { method: 'POST' });`
    },
    groundTruth: {
      expectedEndpoints: [
        { method: 'GET', path: '/api/currentUser', safety: 'READ', safetyConflict: false },
        {
          method: 'POST',
          path: '/api/login/account',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: {
            username: { required: true, type: 'string' },
            password: { required: true, type: 'string' },
            autoLogin: { required: false, type: 'boolean' }
          }
        },
        { method: 'GET', path: '/api/tags', safety: 'READ', safetyConflict: false },
        {
          method: 'GET',
          path: '/api/rule',
          safety: 'READ',
          safetyConflict: false,
          expectedQueryParams: {
            current: { required: false, type: 'number' },
            pageSize: { required: false, type: 'number' },
            name: { required: false, type: 'string' },
            status: { required: false, type: 'string' }
          }
        },
        {
          method: 'POST',
          path: '/api/rule/create',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: {
            name: { required: true, type: 'string' },
            status: { required: true, type: 'string' },
            callNo: { required: false, type: 'number' }
          }
        }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: ['/api/unit-test-only-mock']
    }
  },

  {
    id: 'dev-ruoyi-real-export',
    stack: 'RuoYi-Vue3 Field Idioms (proxy.download relative export + parseStrEmpty semantic path param)',
    baseUrl: 'https://ruoyi-field.corp.test',
    files: {
      'src/api/system/user.js': `import request from '@/utils/request';
import { parseStrEmpty } from '@/utils/ruoyi';

export function getUser(userId) {
  return request({ url: '/system/user/' + parseStrEmpty(userId), method: 'get' });
}`,
      'src/views/system/user/index.vue': `<template>
  <el-button v-hasPermi="['system:user:export']" @click="handleExport">导出</el-button>
</template>
<script setup>
function handleExport() {
  proxy.download("system/user/export", { status: "0" }, "user_export.xlsx");
}
</script>`
    },
    groundTruth: {
      expectedEndpoints: [
        {
          method: 'GET',
          path: '/system/user/:userId',
          safety: 'READ',
          safetyConflict: false,
          expectedPathParams: { userId: { required: true } }
        },
        {
          method: 'POST',
          path: '/system/user/export',
          safety: 'READ_POST',
          safetyConflict: false,
          expectedBodyParams: { status: { required: false, type: 'string' } }
        }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: [],
      expectedPermissionGates: ['system:user:export']
    }
  }
];
