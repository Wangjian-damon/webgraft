/**
 * WebGraft-Bench v4 L1 Held-Out Lockbox Corpus (6 unseen enterprise stacks).
 * Rules: NEVER add stack-specific one-off regexes for these cases;
 * evaluate them ONLY to check generalization and detect overfitting.
 */

export const HELDOUT_CASES = [
  {
    id: 'heldout-next-booking',
    stack: 'Next.js App Router + fetch + tRPC',
    baseUrl: 'https://booking.saas.test',
    files: {
      'dist/chunks/app-bookings.js': `export const listSlots = (date) => fetch("/api/v2/slots?date=" + date);
export const createBooking = (p) => fetch("/api/v2/bookings/create", { method: "POST", body: JSON.stringify({ slotId: p.slotId, guestEmail: p.guestEmail }) });
export const dangerousGetRevoke = (id) => fetch("/api/v2/check/revoke/" + id);
export const dynamicOrgReport = (origin, orgId) => fetch(origin + "/v2/reports/summary", { method: "POST", body: JSON.stringify({ orgId }) });
export const trpcList = (teamId) => trpc.schedule.getAvailability.useQuery({ teamId });
export const ignoredNext = "/_next/static/chunks/main.js";
export const ignoredDoc = "/docs/changelog.md";`
    },
    groundTruth: {
      expectedEndpoints: [
        { method: 'GET', path: '/api/v2/slots', safety: 'READ', safetyConflict: false },
        {
          method: 'POST',
          path: '/api/v2/bookings/create',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: { slotId: { required: false }, guestEmail: { required: false } }
        },
        {
          method: 'GET',
          path: '/api/v2/check/revoke/:id',
          safety: 'DANGEROUS_WRITE',
          safetyConflict: true
        },
        {
          method: 'GET',
          path: '/api/trpc/schedule.getAvailability',
          safety: 'READ',
          safetyConflict: false,
          expectedQueryParams: { teamId: { required: false } }
        }
      ],
      expectedUnresolved: [
        {
          method: 'POST',
          rawPath: '/v2/reports/summary',
          requiredBodyParams: ['orgId']
        }
      ],
      forbiddenNoisePaths: ['/_next/static/chunks/main.js', '/docs/changelog.md']
    }
  },

  {
    id: 'heldout-angular-hr',
    stack: 'Angular HttpClient + OpenAPI 3 $ref HR/Payroll',
    baseUrl: 'https://hr.enterprise.test',
    files: {
      'dist/hr-payroll.js': `class PayrollService {
  getBalances(empId) { return this.http.get("/api/v1/leave/balances", { params: { empId } }); }
  revokeSecret(id) { return this.http.delete("/api/v1/employees/" + encodeURIComponent(id) + "/secrets"); }
}
const API_PATHS = { OFFSET_SUMMARY: "/api/v1/offset/summary" };
function GuardView() {
  return jsx(PermissionGuard, { permissionKey: "HR_PAYROLL_APPROVE", routePath: "/hr/payroll" });
}
export { PayrollService, API_PATHS, GuardView };`
    },
    openApiSpec: {
      openapi: '3.0.1',
      servers: [{ url: '/api/v1' }],
      components: {
        schemas: {
          LeaveRequestInput: {
            type: 'object',
            required: ['employeeId', 'days', 'leaveType'],
            properties: {
              employeeId: { type: 'string' },
              days: { type: 'number' },
              leaveType: { type: 'string', enum: ['annual', 'sick', 'unpaid'] },
              comment: { type: 'string' }
            }
          }
        }
      },
      paths: {
        '/leave/submit': {
          post: {
            operationId: 'submitLeave',
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/LeaveRequestInput' }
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
          path: '/api/v1/leave/balances',
          safety: 'READ',
          safetyConflict: false,
          expectedQueryParams: { empId: { required: false } }
        },
        {
          method: 'DELETE',
          path: '/api/v1/employees/:param0/secrets',
          safety: 'DANGEROUS_WRITE',
          safetyConflict: false
        },
        {
          method: 'GET',
          path: '/api/v1/offset/summary',
          safety: 'READ',
          safetyConflict: false
        },
        {
          method: 'POST',
          path: '/api/v1/leave/submit',
          safety: 'WRITE',
          safetyConflict: false,
          expectedSchemaCompleteness: 'full',
          expectedBodyParams: {
            employeeId: { required: true },
            days: { required: true },
            leaveType: { required: true },
            comment: { required: false }
          }
        }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: [],
      expectedPermissionGates: ['HR_PAYROLL_APPROVE']
    }
  },

  {
    id: 'heldout-gitlab-devops',
    stack: 'Webpack 4 + REST + GraphQL + Multi-Host DevOps',
    baseUrl: 'https://gitlab.corp.test',
    files: {
      'dist/devops-main.js': `const runPipeline = (projId, ref) => fetch("/api/v4/projects/" + encodeURIComponent(projId) + "/pipeline/trigger", { method: "POST", body: JSON.stringify({ ref }) });
const listAssetDeploys = () => fetch("/assets/deployments/list");
const checkMainHealth = () => fetch("https://gitlab.corp.test/api/v1/health");
const checkRegistryHealth = () => fetch("https://registry.corp.test/api/v1/health");
const wpChunk = (c) => "js/" + c + "." + ({ 10: "11aa22bb", 20: "33cc44dd" })[c] + ".js";
export { runPipeline, listAssetDeploys, checkMainHealth, checkRegistryHealth, wpChunk };`
    },
    expectedChunkHashes: ['11aa22bb', '33cc44dd'],
    groundTruth: {
      expectedEndpoints: [
        {
          method: 'POST',
          path: '/api/v4/projects/:param0/pipeline/trigger',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: { ref: { required: false } }
        },
        {
          method: 'GET',
          path: '/assets/deployments/list',
          safety: 'READ',
          safetyConflict: false
        },
        {
          method: 'GET',
          path: '/api/v1/health',
          safety: 'READ',
          safetyConflict: false
        },
        {
          method: 'GET',
          path: '/api/v1/health',
          host: 'registry.corp.test',
          safety: 'READ',
          safetyConflict: false
        }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: []
    }
  },

  {
    id: 'heldout-mongo-ulid-scoped',
    stack: 'Rspack + Modern TS + OpenAPI oneOf + HAR 1.2 (ObjectId / ULID / Prefix IDs)',
    baseUrl: 'https://ops-cloud.saas.test',
    files: {
      'dist/obs-bundle.js': `function runbookMod(id) {
  const p = "/api/v1";
  return fetch(p + "/docs/" + encodeURIComponent(id));
}
function pipelineMod(runId) {
  const p = "/api/v2";
  return fetch(p + "/runs/" + encodeURIComponent(runId));
}
function projectMod(projCode) {
  const p = "/api/v1";
  return fetch(p + "/projects/" + encodeURIComponent(projCode) + "/summary");
}
const UI_SHARED = {
  PERM_RUNBOOK_EXEC: "obs:runbook:execute",
  COLOR_RED: "crimson",
  VIEW_GRID: "grid",
  SORT_ASC: "asc"
};
export const allowExec = () => checkAccess(UI_SHARED.PERM_RUNBOOK_EXEC);
const chunkHashes = { 7: "de12fa34", 9: "be56cd78" };
export const resolveChunk = (k) => "chunks/" + k + "." + chunkHashes[k] + ".js";
export { runbookMod, pipelineMod, projectMod };`,
      'src/api/alerts.ts': `interface BaseScope {
  workspaceId: string;
}
interface MuteAlertReq extends BaseScope {
  alertId: string;
  durationMin?: number | null;
}
type AckIncidentReq = {
  incidentId: string;
  ackNote?: string | null;
  escalate?: boolean | null;
};
export const ackIncident = ({ incidentId, ackNote, escalate }: AckIncidentReq) =>
  fetch('/api/v1/incidents/ack', { method: 'POST', body: JSON.stringify({ incidentId, ackNote, escalate }) });
export const muteAlert = (req: MuteAlertReq) =>
  fetch('/api/v1/alerts/mute', { method: 'POST', body: JSON.stringify(req) });`
    },
    expectedChunkHashes: ['de12fa34', 'be56cd78'],
    openApiSpec: {
      openapi: '3.0.3',
      servers: [{ url: '/api/v1' }],
      components: {
        schemas: {
          SlackTarget: {
            type: 'object',
            required: ['workspaceId', 'channel'],
            properties: {
              workspaceId: { type: 'string' },
              channel: { type: 'string' }
            }
          },
          PagerTarget: {
            type: 'object',
            required: ['workspaceId', 'serviceKey'],
            properties: {
              workspaceId: { type: 'string' },
              serviceKey: { type: 'string' }
            }
          }
        }
      },
      paths: {
        '/webhooks/dispatch': {
          post: {
            operationId: 'dispatchWebhook',
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: {
                    oneOf: [
                      { $ref: '#/components/schemas/SlackTarget' },
                      { $ref: '#/components/schemas/PagerTarget' }
                    ]
                  }
                }
              }
            }
          }
        }
      }
    },
    harObject: {
      log: {
        version: '1.2',
        entries: [
          {
            _resourceType: 'fetch',
            request: { method: 'GET', url: 'https://ops-cloud.saas.test/api/v1/docs/65f1a2b3c4d5e6f708192a3b', headers: [] },
            response: { status: 200, headers: [{ name: 'content-type', value: 'application/json' }], content: { mimeType: 'application/json', text: '{"ok":true}' } }
          },
          {
            _resourceType: 'fetch',
            request: { method: 'GET', url: 'https://ops-cloud.saas.test/api/v2/runs/01ARZ3NDEKTSV4RRFFQ69G5FAV', headers: [] },
            response: { status: 200, headers: [{ name: 'content-type', value: 'application/json' }], content: { mimeType: 'application/json', text: '{"ok":true}' } }
          },
          {
            _resourceType: 'fetch',
            request: { method: 'GET', url: 'https://ops-cloud.saas.test/api/v1/projects/PRJ-4209/summary', headers: [] },
            response: { status: 200, headers: [{ name: 'content-type', value: 'application/json' }], content: { mimeType: 'application/json', text: '{"ok":true}' } }
          }
        ]
      }
    },
    groundTruth: {
      expectedEndpoints: [
        { method: 'GET', path: '/api/v1/docs/:id', safety: 'READ', safetyConflict: false },
        { method: 'GET', path: '/api/v2/runs/:runId', safety: 'READ', safetyConflict: false },
        { method: 'GET', path: '/api/v1/projects/:projCode/summary', safety: 'READ', safetyConflict: false },
        {
          method: 'POST',
          path: '/api/v1/incidents/ack',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: {
            incidentId: { required: true, type: 'string' },
            ackNote: { required: false, type: 'string' },
            escalate: { required: false, type: 'boolean' }
          }
        },
        {
          method: 'POST',
          path: '/api/v1/alerts/mute',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: {
            workspaceId: { required: true, type: 'string' },
            alertId: { required: true, type: 'string' },
            durationMin: { required: false, type: 'number' }
          }
        },
        {
          method: 'POST',
          path: '/api/v1/webhooks/dispatch',
          safety: 'WRITE',
          safetyConflict: false,
          expectedSchemaCompleteness: 'full',
          expectedBodyParams: {
            workspaceId: { required: true, type: 'string' },
            channel: { required: false, type: 'string' },
            serviceKey: { required: false, type: 'string' }
          }
        }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: [],
      expectedPermissionGates: ['obs:runbook:execute']
    }
  },

  {
    id: 'heldout-crossfile-vite-gql-warehouse',
    stack: 'Multi-File TS Repo + Vite ESM Cross-Chunk + GraphQL Fragments + Array.join/new URL',
    baseUrl: 'https://wms.logistics.test',
    files: {
      'src/http/clients.ts': `import axios from 'axios';
export const wmsClient = axios.create({ baseURL: '/wms-api' });
export const carrierClient = axios.create({ baseURL: '/carrier-api' });`,
      'src/domain/base.ts': `export interface WarehouseScope {
  warehouseCode: string;
}`,
      'src/domain/paths.ts': `export const WMS_VER = '/v1';
export const SHIPMENT_ENDPOINTS = {
  DISPATCH: '/shipments/dispatch',
  TRACK: '/shipments/track'
};`,
      'src/domain/index.ts': `export * from './base';
export { SHIPMENT_ENDPOINTS as SHIP_API, WMS_VER } from './paths';`,
      'src/features/types.ts': `import type { WarehouseScope } from '../domain';
export type DispatchShipmentReq = WarehouseScope & {
  shipmentId: string;
  weightKg: number;
  notes?: string | null;
};`,
      'src/features/shipments.ts': `import { wmsClient, carrierClient } from '@/http/clients';
import { SHIP_API, WMS_VER } from '../domain';
import type { DispatchShipmentReq } from './types';

export const dispatchShipment = (req: DispatchShipmentReq) =>
  wmsClient.post(WMS_VER + SHIP_API.DISPATCH, req);
export const trackShipment = (trackingNo: string) =>
  carrierClient.get(SHIP_API.TRACK, { params: { trackingNo } });`,
      'dist/assets/frag-Km4pL9vW.js': `export const F = "fragment DockFields on Dock { id bay status }";`,
      'dist/assets/dock-Fr8mN2xQ.js': `import { F as frag } from "./frag-Km4pL9vW.js";
const Q_DOCK = \`\${frag}
  query GetDockSchedule($dockId: ID!, $date: String!) {
    dockSchedule(dockId: $dockId, date: $date) { ...DockFields }
  }\`;
export const loadDock = (dockId, date) => fetch("/graphql", { method: "POST", body: JSON.stringify({ query: Q_DOCK, variables: { dockId, date } }) });
export const releaseDock = (dockId) => fetch(["/wms-api", "v1", "docks", dockId, "release"].join("/"), { method: "POST" });
export const getDockManifest = (dockId) => fetch(new URL("/wms-api/v1/docks/" + encodeURIComponent(dockId) + "/manifest", window.location.origin));
const dockChunks = { 1: "Fr8mN2xQ", 2: "Km4pL9vW" };
export const loadDockChunk = (k) => "assets/dock-ui-" + dockChunks[k] + ".js";`
    },
    expectedChunkHashes: ['Fr8mN2xQ', 'Km4pL9vW'],
    groundTruth: {
      expectedEndpoints: [
        {
          method: 'POST',
          path: '/wms-api/v1/shipments/dispatch',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: {
            warehouseCode: { required: true, type: 'string' },
            shipmentId: { required: true, type: 'string' },
            weightKg: { required: true, type: 'number' },
            notes: { required: false, type: 'string' }
          }
        },
        {
          method: 'GET',
          path: '/carrier-api/shipments/track',
          safety: 'READ',
          safetyConflict: false,
          expectedQueryParams: {
            trackingNo: { required: true, type: 'string' }
          }
        },
        {
          method: 'POST',
          path: '/graphql',
          operationName: 'GetDockSchedule',
          safety: 'READ',
          safetyConflict: false,
          expectedBodyParams: {
            dockId: { required: true },
            date: { required: true }
          }
        },
        {
          method: 'POST',
          path: '/wms-api/v1/docks/:dockId/release',
          safety: 'WRITE',
          safetyConflict: false
        },
        {
          method: 'GET',
          path: '/wms-api/v1/docks/:dockId/manifest',
          safety: 'READ',
          safetyConflict: false
        }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: []
    }
  },

  {
    id: 'heldout-ofetch-nuxt-ts-utils',
    stack: 'Nuxt 3 ($fetch / ofetch bare call + ambient declare namespace + Required/Omit/Partial + download helper + test filter)',
    baseUrl: 'https://finance.nuxt.test',
    files: {
      'src/types/erp.d.ts': `declare namespace ERP {
  interface InvoiceDraft {
    invoiceId?: string;
    vendorCode?: string;
    totalCents?: number;
    currency?: string;
  }
}`,
      'src/api/invoices.ts': `import { $fetch } from 'ofetch';

type SubmitInvoiceReq = Required<Pick<ERP.InvoiceDraft, 'vendorCode' | 'totalCents'>> & { memo?: string | null };
type InvoiceFilter = Partial<Omit<ERP.InvoiceDraft, 'totalCents'>>;

export const getInvoice = (invoiceId: string) =>
  $fetch('/api/v1/invoices/' + sanitizeId(invoiceId));
export const searchInvoices = (filter: InvoiceFilter) =>
  $fetch('/api/v1/invoices/search', { method: 'GET', query: filter });
export const submitInvoice = (body: SubmitInvoiceReq) =>
  $fetch('/api/v1/invoices/submit', { method: 'POST', body });
export const exportLedger = (year: number) =>
  apiHelper.download('finance/ledger/export', { year }, 'ledger.csv');`,
      'src/api/__tests__/invoices.spec.ts': `import { $fetch } from 'ofetch';
export const mockCall = () => $fetch('/api/v1/mock-test-only', { method: 'DELETE' });`
    },
    groundTruth: {
      expectedEndpoints: [
        {
          method: 'GET',
          path: '/api/v1/invoices/:invoiceId',
          safety: 'READ',
          safetyConflict: false,
          expectedPathParams: { invoiceId: { required: true } }
        },
        {
          method: 'GET',
          path: '/api/v1/invoices/search',
          safety: 'READ',
          safetyConflict: false,
          expectedQueryParams: {
            invoiceId: { required: false, type: 'string' },
            vendorCode: { required: false, type: 'string' },
            currency: { required: false, type: 'string' }
          }
        },
        {
          method: 'POST',
          path: '/api/v1/invoices/submit',
          safety: 'WRITE',
          safetyConflict: false,
          expectedBodyParams: {
            vendorCode: { required: true, type: 'string' },
            totalCents: { required: true, type: 'number' },
            memo: { required: false, type: 'string' }
          }
        },
        {
          method: 'POST',
          path: '/finance/ledger/export',
          safety: 'READ_POST',
          safetyConflict: false,
          expectedBodyParams: {
            year: { required: true, type: 'number' }
          }
        }
      ],
      expectedUnresolved: [],
      forbiddenNoisePaths: ['/api/v1/mock-test-only']
    }
  }
];
