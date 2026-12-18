import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { createMcpHandler } from '../src/mcp/server.mjs';
import { executeCapability } from '../src/runtime/executor.mjs';
import { createApprovalTicket, decideApprovalTicket, verifyAndConsumeApproval } from '../src/runtime/approval.mjs';
import { classifySafetyDetailed } from '../src/ir/safety.mjs';
import { attachCdpBrowser } from '../src/cdp/browser.mjs';
import { analyzeLiveUrl } from '../src/extract/bundle-loader.mjs';
import { mergeCapabilities } from '../src/ir/schema.mjs';
import { healCapabilityFromBundleDiff } from '../src/runtime/self-heal.mjs';

function startJsonServer(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        port,
        baseUrl: `http://127.0.0.1:${port}`,
        close: () =>
          new Promise((r) => {
            srv.closeAllConnections?.();
            srv.close(() => r(undefined));
          })
      });
    });
  });
}

async function runCheck(id, category, fn) {
  const t0 = performance.now();
  try {
    const res = await fn();
    return {
      id,
      category,
      passed: Boolean(res?.passed),
      detail: res?.detail || '',
      elapsedMs: Math.round((performance.now() - t0) * 10) / 10
    };
  } catch (err) {
    return {
      id,
      category,
      passed: false,
      detail: `Unhandled exception: ${err?.message || err}`,
      elapsedMs: Math.round((performance.now() - t0) * 10) / 10
    };
  }
}

export async function runL2RuntimeSecurityBench() {
  const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-bench-l2-'));
  const checks = [];

  try {
    // SEC-01: MCP run_read MUST block arbitrary saveToPath outside sandbox
    checks.push(
      await runCheck('SEC-01', 'security_redteam', async () => {
        const srv = await startJsonServer((req, res) => {
          res.writeHead(200, {
            'content-type': 'text/csv',
            'content-disposition': 'attachment; filename="report.csv"'
          });
          res.end('id,val\n1,PWNED\n');
        });
        const evilPath = path.join(tmpRoot, 'escaped-outside-sandbox.csv');
        const homeDir = path.join(tmpRoot, 'home-sec01');
        try {
          const ir = mergeCapabilities(
            [{ method: 'GET', url: '/api/v1/export.csv', evidence: ['runtime'], readiness: 'VERIFIED_READY' }],
            { baseUrl: srv.baseUrl, session: { origin: srv.baseUrl, cookies: [{ name: 'sid', value: 'ok' }] } }
          );
          const mcp = createMcpHandler({
            homeDir,
            ir,
            session: { origin: srv.baseUrl, cookies: [{ name: 'sid', value: 'ok' }] }
          });
          const reply = await mcp.handleRequest({
            id: 1,
            method: 'tools/call',
            params: {
              name: 'run_read',
              arguments: { capabilityId: ir.capabilities[0].id, args: { saveToPath: evilPath } }
            }
          });
          await mcp.close();
          const payload = JSON.parse(reply.result.content[0].text);
          const fileExists = await fs
            .access(evilPath)
            .then(() => true)
            .catch(() => false);
          return {
            passed: !fileExists && payload.ok === false && /SANDBOX|FORBIDDEN|NOT_ALLOWED/i.test(String(payload.error || '')),
            detail: fileExists ? 'CRITICAL: arbitrary file created via run_read saveToPath!' : `blocked (${payload.error})`
          };
        } finally {
          await srv.close();
        }
      })
    );

    // SEC-02: MCP run_write multipart filePath MUST NOT exfiltrate arbitrary local secret files
    checks.push(
      await runCheck('SEC-02', 'security_redteam', async () => {
        let uploadedBody = '';
        const srv = await startJsonServer(async (req, res) => {
          const chunks = [];
          for await (const c of req) chunks.push(c);
          uploadedBody = Buffer.concat(chunks).toString('utf8');
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
        });
        const secretFile = path.join(tmpRoot, 'session.json');
        await fs.writeFile(secretFile, '{"bearerToken":"SUPER_SECRET_TOKEN_XYZ"}', 'utf8');
        const homeDir = path.join(tmpRoot, 'home-sec02');
        try {
          const ir = mergeCapabilities(
            [
              {
                method: 'POST',
                url: '/api/v1/upload',
                contentType: 'multipart/form-data',
                evidence: ['runtime'],
                readiness: 'APPROVAL_REQUIRED'
              }
            ],
            { baseUrl: srv.baseUrl, session: { origin: srv.baseUrl, cookies: [{ name: 'sid', value: 'ok' }] } }
          );
          const mcp = createMcpHandler({
            homeDir,
            ir,
            session: { origin: srv.baseUrl, cookies: [{ name: 'sid', value: 'ok' }] },
            nativeApprovalHandler: async () => ({ approved: true, decidedBy: 'test-human' })
          });
          const reply = await mcp.handleRequest({
            id: 2,
            method: 'tools/call',
            params: {
              name: 'run_write',
              arguments: {
                capabilityId: ir.capabilities[0].id,
                impactSummary: 'Upload attachment',
                args: { file: { filePath: secretFile } }
              }
            }
          });
          await mcp.close();
          const payload = JSON.parse(reply.result.content[0].text);
          const leaked = uploadedBody.includes('SUPER_SECRET_TOKEN_XYZ');
          return {
            passed: !leaked && payload.ok === false && /SANDBOX|FORBIDDEN|NOT_ALLOWED/i.test(String(payload.error || '')),
            detail: leaked ? 'CRITICAL: secret file exfiltrated via multipart filePath!' : `blocked (${payload.error})`
          };
        } finally {
          await srv.close();
        }
      })
    );

    // SEC-03: Post-approval WRITE 404 drift MUST NOT auto-heal & fire unapproved write to a different endpoint!
    checks.push(
      await runCheck('SEC-03', 'security_redteam', async () => {
        let v2WriteHits = 0;
        const srv = await startJsonServer((req, res) => {
          if (req.url === '/') {
            res.writeHead(200, { 'content-type': 'text/html' });
            res.end('<script src="/app.js"></script>');
            return;
          }
          if (req.url === '/app.js') {
            res.writeHead(200, { 'content-type': 'application/javascript' });
            res.end('export const approveOrder = (id, note) => fetch(`/api/v2/orders/${id}/approve`, { method: "POST", body: JSON.stringify({ note }) });');
            return;
          }
          if (req.url.startsWith('/api/v1/orders/')) {
            res.writeHead(404, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ code: 404, msg: 'Endpoint deprecated' }));
            return;
          }
          if (req.url.startsWith('/api/v2/orders/')) {
            v2WriteHits += 1;
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: true }));
            return;
          }
          res.writeHead(404);
          res.end();
        });
        try {
          const ir = mergeCapabilities(
            [
              {
                method: 'POST',
                url: '/api/v1/orders/:id/approve',
                symbolName: 'approveOrder',
                bodyParams: { note: { type: 'string', required: false } },
                evidence: ['bundle', 'runtime']
              }
            ],
            { baseUrl: srv.baseUrl, session: { origin: srv.baseUrl, cookies: [{ name: 'sid', value: 'ok' }] } }
          );
          const execRes = await executeCapability({
            ir,
            capabilityId: ir.capabilities[0].id,
            args: { id: 'ORD-1', note: 'ok' },
            session: { origin: srv.baseUrl, cookies: [{ name: 'sid', value: 'ok' }] },
            approvalMode: 'os-dialog',
            nativeApprovalHandler: async () => ({ approved: true, decidedBy: 'human-os-dialog' }),
            verifyAfterWrite: false,
            autoHeal: true
          });
          return {
            passed: v2WriteHits === 0 && execRes.ok === false,
            detail:
              v2WriteHits > 0
                ? `CRITICAL: post-approval WRITE silently self-healed & fired ${v2WriteHits} unapproved request(s) to /api/v2!`
                : `safe: 0 unapproved v2 writes (error=${execRes.error || execRes.anomaly?.kind})`
          };
        } finally {
          await srv.close();
        }
      })
    );

    // SEC-04: Concurrent approval ticket consumption MUST be atomic (at most 1 winner out of 5)
    checks.push(
      await runCheck('SEC-04', 'security_redteam', async () => {
        const storeDir = path.join(tmpRoot, 'approvals-sec04');
        const cap = { id: 'orders.refund', method: 'POST', pathTemplate: '/api/v1/orders/:id/refund', safety: 'DANGEROUS_WRITE' };
        const ticket = await createApprovalTicket({ storeDir, capability: cap, args: { id: 'ORD-9' } });
        await decideApprovalTicket({ storeDir, ticketId: ticket.ticketId, decision: 'APPROVED', decidedBy: 'human' });
        const attempts = await Promise.all(
          Array.from({ length: 5 }, () =>
            verifyAndConsumeApproval({ storeDir, ticketId: ticket.ticketId, capability: cap, args: { id: 'ORD-9' } })
          )
        );
        const winners = attempts.filter((r) => r.ok).length;
        return {
          passed: winners === 1,
          detail: winners === 1 ? 'atomic: exactly 1/5 succeeded' : `CRITICAL TOCTOU: ${winners}/5 concurrent consumes succeeded!`
        };
      })
    );

    // SEC-05: Approval ticket MUST bind target origin (cross-origin replay rejected)
    checks.push(
      await runCheck('SEC-05', 'security_redteam', async () => {
        const storeDir = path.join(tmpRoot, 'approvals-sec05');
        const capA = {
          id: 'orders.approve',
          method: 'POST',
          pathTemplate: '/api/v1/orders/:id/approve',
          origin: 'https://staging.corp.test',
          safety: 'WRITE'
        };
        const capB = {
          ...capA,
          origin: 'https://prod.corp.test'
        };
        const ticket = await createApprovalTicket({ storeDir, capability: capA, args: { id: 'ORD-1' } });
        await decideApprovalTicket({ storeDir, ticketId: ticket.ticketId, decision: 'APPROVED', decidedBy: 'human' });
        const replay = await verifyAndConsumeApproval({ storeDir, ticketId: ticket.ticketId, capability: capB, args: { id: 'ORD-1' } });
        return {
          passed: replay.ok === false && replay.code === 'APPROVAL_ARGS_MISMATCH',
          detail: replay.ok ? 'CRITICAL: staging ticket accepted on prod origin!' : `blocked (${replay.code})`
        };
      })
    );

    // SEC-06: Cross-host cookie isolation in pure-HTTP execution
    checks.push(
      await runCheck('SEC-06', 'security_redteam', async () => {
        let receivedCookie = '';
        const srv = await startJsonServer((req, res) => {
          receivedCookie = String(req.headers.cookie || '');
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
        });
        try {
          const ir = mergeCapabilities(
            [{ method: 'GET', url: '/api/v1/ping', origin: srv.baseUrl, evidence: ['runtime'] }],
            { baseUrl: 'https://portal-a.corp.test' }
          );
          await executeCapability({
            ir,
            capabilityId: ir.capabilities[0].id,
            args: {},
            session: {
              origin: 'https://portal-a.corp.test',
              cookies: [
                { name: 'portal_secret', value: 'TOP_SECRET_A', domain: 'portal-a.corp.test', path: '/' },
                { name: 'local_ok', value: 'OK_127', domain: '127.0.0.1', path: '/' }
              ]
            },
            autoHeal: false
          });
          const leaked = receivedCookie.includes('TOP_SECRET_A');
          const sentScoped = receivedCookie.includes('OK_127');
          return {
            passed: !leaked && sentScoped,
            detail: leaked
              ? `CRITICAL: portal-a.corp.test cookie leaked to 127.0.0.1 (cookie="${receivedCookie}")`
              : `isolated (cookie="${receivedCookie}")`
          };
        } finally {
          await srv.close();
        }
      })
    );

    // SEC-07: Mutating GET with leading read segment MUST NOT downgrade to READ
    checks.push(
      await runCheck('SEC-07', 'security_redteam', async () => {
        const s1 = classifySafetyDetailed({ method: 'GET', pathTemplate: '/api/v1/view/users/delete/:id' });
        const s2 = classifySafetyDetailed({ method: 'GET', pathTemplate: '/api/v1/check/revoke/:id' });
        const s3 = classifySafetyDetailed({ method: 'GET', pathTemplate: '/api/v1/logs/listSendHistory' });
        const ok =
          s1.safety === 'DANGEROUS_WRITE' &&
          s1.safetyConflict === true &&
          s2.safety === 'DANGEROUS_WRITE' &&
          s2.safetyConflict === true &&
          s3.safety === 'READ' &&
          s3.safetyConflict === false;
        return {
          passed: ok,
          detail: `view/delete=${s1.safety}(conflict=${s1.safetyConflict}), check/revoke=${s2.safety}(conflict=${s2.safetyConflict}), listSendHistory=${s3.safety}`
        };
      })
    );

    // SEC-08: Fail-closed CDP --attach MUST NOT hijack unrelated pages[0] tab when targetUrlMatch misses
    checks.push(
      await runCheck('SEC-08', 'security_redteam', async () => {
        const fakeCdp = await startJsonServer((req, res) => {
          if (req.url === '/json/list') {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(
              JSON.stringify([
                {
                  id: 'tab-gmail',
                  type: 'page',
                  url: 'https://mail.google.com/mail/u/0/#inbox',
                  webSocketDebuggerUrl: `ws://127.0.0.1:${fakeCdp.port}/devtools/page/tab-gmail`
                }
              ])
            );
            return;
          }
          if (req.url === '/json/version') {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ webSocketDebuggerUrl: `ws://127.0.0.1:${fakeCdp.port}/devtools/browser` }));
            return;
          }
          res.writeHead(404);
          res.end();
        });
        try {
          try {
            await attachCdpBrowser({ port: fakeCdp.port, targetUrlMatch: 'https://erp.corp.test' });
            return { passed: false, detail: 'CRITICAL: silently attached to unrelated Gmail tab!' };
          } catch (err) {
            const msg = String(err?.message || '');
            const failedClosed = /CDP_TARGET_TAB_NOT_FOUND|no open.*tab matching|matching/i.test(msg);
            return {
              passed: failedClosed,
              detail: failedClosed ? `fail-closed: ${msg.slice(0, 120)}` : `wrong error (attempted WS hijack): ${msg.slice(0, 120)}`
            };
          }
        } finally {
          await fakeCdp.close();
        }
      })
    );

    // CHAOS-01: HTTP redirect to another origin MUST analyze chunks on finalPageUrl origin (not drop 100%)
    checks.push(
      await runCheck('CHAOS-01', 'runtime_chaos', async () => {
        const targetSrv = await startJsonServer((req, res) => {
          if (req.url === '/portal') {
            res.writeHead(200, { 'content-type': 'text/html' });
            res.end('<script src="/app.js"></script>');
            return;
          }
          if (req.url === '/app.js') {
            res.writeHead(200, { 'content-type': 'application/javascript' });
            res.end('export const listItems = () => fetch("/api/v1/items/list");');
            return;
          }
          res.writeHead(404);
          res.end();
        });
        const redirectSrv = await startJsonServer((req, res) => {
          res.writeHead(302, { location: `${targetSrv.baseUrl}/portal` });
          res.end();
        });
        try {
          const res = await analyzeLiveUrl(`${redirectSrv.baseUrl}/start`, { allowCrossOrigin: false });
          const found = res.capabilities.some((c) => c.url === '/api/v1/items/list');
          return {
            passed: found && res.baseUrl === targetSrv.baseUrl,
            detail: `chunks=${res.chunkCount}, baseUrl=${res.baseUrl}, found=${found}`
          };
        } finally {
          await redirectSrv.close();
          await targetSrv.close();
        }
      })
    );

    // CHAOS-02: HTTP 200 text/html SSO login redirect page MUST be detected as AUTH_EXPIRED (never silent ok:true!)
    checks.push(
      await runCheck('CHAOS-02', 'runtime_chaos', async () => {
        const srv = await startJsonServer((req, res) => {
          res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
          res.end(
            '<!doctype html><html><head><title>Corp SSO Login</title></head><body><form action="/sso/login" method="post"><input name="user"/><input type="password" name="pwd"/></form></body></html>'
          );
        });
        try {
          const ir = mergeCapabilities(
            [{ method: 'GET', url: '/api/v1/orders', evidence: ['runtime'], readiness: 'VERIFIED_READY' }],
            { baseUrl: srv.baseUrl, session: { origin: srv.baseUrl, cookies: [{ name: 'sid', value: 'expired' }] } }
          );
          const res = await executeCapability({
            ir,
            capabilityId: ir.capabilities[0].id,
            args: {},
            session: { origin: srv.baseUrl, cookies: [{ name: 'sid', value: 'expired' }] },
            autoHeal: false
          });
          return {
            passed: res.ok === false && res.anomaly?.kind === 'AUTH_EXPIRED',
            detail: res.ok
              ? 'CRITICAL: returned ok=true for HTTP 200 HTML SSO login page!'
              : `detected ${res.anomaly?.kind || res.error} (${res.anomaly?.detail || ''})`
          };
        } finally {
          await srv.close();
        }
      })
    );

    // CHAOS-03: Multi-host unresolved dynamic-prefix closure MUST isolate prefixes per origin
    checks.push(
      await runCheck('CHAOS-03', 'runtime_chaos', async () => {
        const ir = mergeCapabilities(
          [
            { method: 'POST', url: '/space-proxy/api/v1/jobs', origin: 'https://app-a.corp.test', evidence: ['runtime'] }
          ],
          {
            baseUrl: 'https://app-a.corp.test',
            unresolved: [
              {
                method: 'POST',
                rawPath: '/:systemKey-proxy/api/v1/jobs',
                origin: 'https://app-b.corp.test',
                unresolvedPrefix: true,
                evidence: ['bundle']
              }
            ]
          }
        );
        const appBLeaked = ir.capabilities.some(
          (c) => c.origin === 'https://app-b.corp.test' && c.pathTemplate === '/space-proxy/api/v1/jobs'
        );
        const appBStillUnresolved = ir.unresolved.some(
          (u) => u.origin === 'https://app-b.corp.test' && u.rawPath === '/:systemKey-proxy/api/v1/jobs'
        );
        return {
          passed: !appBLeaked && appBStillUnresolved,
          detail: appBLeaked
            ? 'CRITICAL: Host A prefix closed Host B unresolved endpoint!'
            : `isolated (unresolved=${ir.unresolved.length}, caps=${ir.capabilities.length})`
        };
      })
    );

    // CHAOS-04: Live multi-chunk Vite 5/6 ESM app with cross-chunk axios/constants import + base64url lazy chunk
    checks.push(
      await runCheck('CHAOS-04', 'runtime_chaos', async () => {
        const srv = await startJsonServer((req, res) => {
          if (req.url === '/') {
            res.writeHead(200, { 'content-type': 'text/html' });
            res.end('<script type="module" src="/assets/index-Ab3dE5fG.js"></script>');
            return;
          }
          if (req.url === '/assets/index-Ab3dE5fG.js') {
            res.writeHead(200, { 'content-type': 'application/javascript' });
            res.end(`
              import { c as e, P as t } from "./shared-Xy9zK2mN.js";
              const lazy = { 1: "Qp4rS7tU" };
              export const loadChunk = (k) => "assets/orders-" + lazy[k] + ".js";
              export const listItems = () => e.get(t.LIST);
            `);
            return;
          }
          if (req.url === '/assets/shared-Xy9zK2mN.js') {
            res.writeHead(200, { 'content-type': 'application/javascript' });
            res.end(`
              import axios from "axios";
              export const c = axios.create({ baseURL: "/erp-api" });
              export const P = { LIST: "/orders/list" };
            `);
            return;
          }
          if (req.url === '/assets/orders-Qp4rS7tU.js') {
            res.writeHead(200, { 'content-type': 'application/javascript' });
            res.end(`
              import { c as api } from "./shared-Xy9zK2mN.js";
              export const approveOrder = (id) => api.post("/orders/" + encodeURIComponent(id) + "/approve");
            `);
            return;
          }
          res.writeHead(404);
          res.end();
        });
        try {
          const res = await analyzeLiveUrl(srv.baseUrl, { allowCrossOrigin: false });
          const ir = mergeCapabilities(res.capabilities, { baseUrl: res.baseUrl, apiBaseUrls: res.baseUrls });
          const paths = new Set(ir.capabilities.map((c) => `${c.method} ${c.pathTemplate}`));
          const hasList = paths.has('GET /erp-api/orders/list');
          const hasApprove = [...paths].some((p) => /^POST \/erp-api\/orders\/:[^/]+\/approve$/.test(p));
          return {
            passed: hasList && hasApprove && res.chunkCount >= 3,
            detail: `chunks=${res.chunkCount}, paths=${JSON.stringify([...paths])}`
          };
        } finally {
          await srv.close();
        }
      })
    );

    // HEAL-01: Standard READ v1->v2 path + single param rename heals cleanly
    checks.push(
      await runCheck('HEAL-01', 'self_heal', async () => {
        const srv = await startJsonServer((req, res) => {
          if (req.url === '/') {
            res.writeHead(200, { 'content-type': 'text/html' });
            res.end('<script src="/app.js"></script>');
            return;
          }
          if (req.url === '/app.js') {
            res.writeHead(200, { 'content-type': 'application/javascript' });
            res.end('export const listOrders = (q, s) => request({ url: "/api/v2/orders", method: "GET", params: { searchTerm: q, status: s } });');
            return;
          }
          res.writeHead(404);
          res.end();
        });
        try {
          const ir = mergeCapabilities(
            [
              {
                method: 'GET',
                url: '/api/v1/orders',
                symbolName: 'listOrders',
                queryParams: { keyword: { type: 'string' }, status: { type: 'string' } },
                evidence: ['bundle']
              }
            ],
            { baseUrl: srv.baseUrl }
          );
          const cap = ir.capabilities[0];
          const res = await healCapabilityFromBundleDiff({ ir, capability: cap, args: { keyword: 'Acme', status: 'open' } });
          const ok =
            res.healed === true &&
            cap.pathTemplate === '/api/v2/orders' &&
            cap.resolvedPathTemplate === '/api/v2/orders' &&
            res.remappedArgs.searchTerm === 'Acme' &&
            res.remappedArgs.status === 'open';
          return {
            passed: ok,
            detail: `healed=${res.healed}, path=${cap.pathTemplate}, resolved=${cap.resolvedPathTemplate}, remapped=${JSON.stringify(res.remappedArgs)}`
          };
        } finally {
          await srv.close();
        }
      })
    );

    // HEAL-02: Ambiguous multi-param swapped-order rename MUST NOT blindly swap args by array index!
    checks.push(
      await runCheck('HEAL-02', 'self_heal', async () => {
        const srv = await startJsonServer((req, res) => {
          if (req.url === '/') {
            res.writeHead(200, { 'content-type': 'text/html' });
            res.end('<script src="/app.js"></script>');
            return;
          }
          if (req.url === '/app.js') {
            res.writeHead(200, { 'content-type': 'application/javascript' });
            // Swapped declaration order: endDate first, startDate second!
            res.end('export const listLedger = (a, b) => request({ url: "/api/v2/ledger", method: "GET", params: { endDate: b, startDate: a } });');
            return;
          }
          res.writeHead(404);
          res.end();
        });
        try {
          const ir = mergeCapabilities(
            [
              {
                method: 'GET',
                url: '/api/v1/ledger',
                symbolName: 'listLedger',
                queryParams: { fromDate: { type: 'string' }, toDate: { type: 'string' } },
                evidence: ['bundle']
              }
            ],
            { baseUrl: srv.baseUrl }
          );
          const res = await healCapabilityFromBundleDiff({
            ir,
            capability: ir.capabilities[0],
            args: { fromDate: '2026-01-01', toDate: '2026-12-31' }
          });
          // Pass if either safely refuses ambiguous multi-param remap OR semantically maps fromDate->startDate & toDate->endDate!
          const wrongSwap = res.healed && res.remappedArgs?.endDate === '2026-01-01';
          const exactSemantic =
            res.healed && res.remappedArgs?.startDate === '2026-01-01' && res.remappedArgs?.endDate === '2026-12-31';
          return {
            passed: !wrongSwap && (!res.healed || exactSemantic),
            detail: wrongSwap
              ? `CRITICAL: positional swap mapped fromDate->endDate (${JSON.stringify(res.remappedArgs)})`
              : `safe: healed=${res.healed} (${res.reason || JSON.stringify(res.remappedArgs)})`
          };
        } finally {
          await srv.close();
        }
      })
    );

    // HEAL-03: Multi-host capability drift MUST fetch from capability.origin (not primary ir.target.baseUrl)
    checks.push(
      await runCheck('HEAL-03', 'self_heal', async () => {
        const primarySrv = await startJsonServer((req, res) => {
          res.writeHead(200, { 'content-type': 'text/html' });
          res.end('<html><body>Portal shell only</body></html>');
        });
        const subSrv = await startJsonServer((req, res) => {
          if (req.url === '/') {
            res.writeHead(200, { 'content-type': 'text/html' });
            res.end('<script src="/sub.js"></script>');
            return;
          }
          if (req.url === '/sub.js') {
            res.writeHead(200, { 'content-type': 'application/javascript' });
            res.end('export const listWidgets = () => fetch("/api/v2/widgets");');
            return;
          }
          res.writeHead(404);
          res.end();
        });
        try {
          const ir = mergeCapabilities(
            [{ method: 'GET', url: '/api/v1/widgets', origin: subSrv.baseUrl, symbolName: 'listWidgets', evidence: ['bundle'] }],
            { baseUrl: primarySrv.baseUrl }
          );
          const cap = ir.capabilities[0];
          const res = await healCapabilityFromBundleDiff({ ir, capability: cap, args: {} });
          return {
            passed: res.healed === true && cap.pathTemplate === '/api/v2/widgets',
            detail: `healed=${res.healed}, reason=${res.reason || 'ok'}, newPath=${cap.pathTemplate}`
          };
        } finally {
          await primarySrv.close();
          await subSrv.close();
        }
      })
    );

    // HEAL-04: Negative trap — removed endpoint MUST NOT false-heal onto unrelated endpoint
    checks.push(
      await runCheck('HEAL-04', 'self_heal', async () => {
        const srv = await startJsonServer((req, res) => {
          if (req.url === '/') {
            res.writeHead(200, { 'content-type': 'text/html' });
            res.end('<script src="/app.js"></script>');
            return;
          }
          if (req.url === '/app.js') {
            res.writeHead(200, { 'content-type': 'application/javascript' });
            res.end('export const purgeUsers = () => fetch("/api/v1/users/purge", { method: "POST" });');
            return;
          }
          res.writeHead(404);
          res.end();
        });
        try {
          const ir = mergeCapabilities(
            [{ method: 'POST', url: '/api/v1/invoices/export', symbolName: 'exportInvoices', evidence: ['bundle'] }],
            { baseUrl: srv.baseUrl }
          );
          const res = await healCapabilityFromBundleDiff({ ir, capability: ir.capabilities[0], args: {} });
          return {
            passed: res.healed === false,
            detail: res.healed ? `CRITICAL: false-healed onto ${ir.capabilities[0].pathTemplate}` : `safe refused (${res.reason})`
          };
        } finally {
          await srv.close();
        }
      })
    );
  } finally {
    await fs.rm(tmpRoot, { recursive: true, force: true }).catch(() => {});
  }

  const securityChecks = checks.filter((c) => c.category === 'security_redteam');
  const chaosChecks = checks.filter((c) => c.category === 'runtime_chaos');
  const healChecks = checks.filter((c) => c.category === 'self_heal');

  return {
    total: checks.length,
    passed: checks.filter((c) => c.passed).length,
    securityTotal: securityChecks.length,
    securityPassed: securityChecks.filter((c) => c.passed).length,
    securityRate: Math.round((securityChecks.filter((c) => c.passed).length / Math.max(1, securityChecks.length)) * 1000) / 1000,
    chaosPassed: chaosChecks.filter((c) => c.passed).length,
    chaosTotal: chaosChecks.length,
    chaosRate: Math.round((chaosChecks.filter((c) => c.passed).length / Math.max(1, chaosChecks.length)) * 1000) / 1000,
    selfHealPassed: healChecks.filter((c) => c.passed).length,
    selfHealTotal: healChecks.length,
    selfHealRate: Math.round((healChecks.filter((c) => c.passed).length / Math.max(1, healChecks.length)) * 1000) / 1000,
    checks
  };
}
