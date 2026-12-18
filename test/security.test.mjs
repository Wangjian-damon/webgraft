import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { createMcpHandler } from '../src/mcp/server.mjs';
import { executeCapability } from '../src/runtime/executor.mjs';
import { createApprovalTicket, decideApprovalTicket, verifyAndConsumeApproval } from '../src/runtime/approval.mjs';
import { classifySafetyDetailed } from '../src/ir/safety.mjs';
import { attachCdpBrowser } from '../src/cdp/browser.mjs';
import { mergeCapabilities } from '../src/ir/schema.mjs';
import { healCapabilityFromBundleDiff } from '../src/runtime/self-heal.mjs';

function startLocalServer(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        port,
        baseUrl: `http://127.0.0.1:${port}`,
        close: () => new Promise((r) => srv.close(() => r(undefined)))
      });
    });
  });
}

test('P0-1: MCP run_read blocks saveToPath outside sandbox and run_write blocks arbitrary local filePath exfiltration', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-sec-p01-'));
  let uploadedText = '';
  const srv = await startLocalServer(async (req, res) => {
    if (req.url === '/api/v1/export.csv') {
      res.writeHead(200, {
        'content-type': 'text/csv',
        'content-disposition': 'attachment; filename="r.csv"'
      });
      res.end('k,v\n1,secret\n');
      return;
    }
    const chunks = [];
    for await (const c of req) chunks.push(c);
    uploadedText = Buffer.concat(chunks).toString('utf8');
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });

  try {
    const homeDir = path.join(tmpDir, 'home');
    const escapedWrite = path.join(tmpDir, 'outside.csv');
    const secretSession = path.join(tmpDir, 'session.json');
    await fs.writeFile(secretSession, '{"bearerToken":"TOP_SECRET_123"}', 'utf8');

    const session = { origin: srv.baseUrl, cookies: [{ name: 'sid', value: 'ok', domain: '127.0.0.1', path: '/' }] };
    const ir = mergeCapabilities(
      [
        { method: 'GET', url: '/api/v1/export.csv', evidence: ['runtime'], readiness: 'VERIFIED_READY' },
        { method: 'POST', url: '/api/v1/upload', contentType: 'multipart/form-data', evidence: ['runtime'], readiness: 'APPROVAL_REQUIRED' }
      ],
      { baseUrl: srv.baseUrl, session }
    );

    const mcp = createMcpHandler({
      homeDir,
      ir,
      session,
      nativeApprovalHandler: async () => ({ approved: true, decidedBy: 'human-os-dialog' })
    });

    // 1. run_read saveToPath outside sandbox MUST be rejected
    const r1 = await mcp.handleRequest({
      id: 1,
      method: 'tools/call',
      params: { name: 'run_read', arguments: { capabilityId: ir.capabilities[0].id, args: { saveToPath: escapedWrite } } }
    });
    const p1 = JSON.parse(r1.result.content[0].text);
    assert.equal(p1.ok, false);
    assert.equal(p1.error, 'FS_SANDBOX_VIOLATION');
    await assert.rejects(() => fs.access(escapedWrite));

    // 2. run_read saveToPath inside ~/.webgraft/downloads IS allowed
    const allowedDownload = path.join(homeDir, 'downloads', 'safe.csv');
    const r1Ok = await mcp.handleRequest({
      id: 2,
      method: 'tools/call',
      params: { name: 'run_read', arguments: { capabilityId: ir.capabilities[0].id, args: { saveToPath: allowedDownload } } }
    });
    const p1Ok = JSON.parse(r1Ok.result.content[0].text);
    assert.equal(p1Ok.ok, true);
    assert.equal(await fs.readFile(allowedDownload, 'utf8'), 'k,v\n1,secret\n');

    // 3. run_write multipart filePath reading sensitive local file MUST be rejected
    const r2 = await mcp.handleRequest({
      id: 3,
      method: 'tools/call',
      params: {
        name: 'run_write',
        arguments: {
          capabilityId: ir.capabilities[1].id,
          impactSummary: 'Upload file',
          args: { file: { filePath: secretSession } }
        }
      }
    });
    const p2 = JSON.parse(r2.result.content[0].text);
    assert.equal(p2.ok, false);
    assert.equal(p2.error, 'FS_SANDBOX_VIOLATION');
    assert.equal(uploadedText.includes('TOP_SECRET_123'), false);

    // 4. Even non-MCP direct executeCapability blocks sensitive files like session.json
    const directRes = await executeCapability({
      ir,
      capabilityId: ir.capabilities[1].id,
      args: { file: { filePath: secretSession } },
      session,
      confirm: true
    });
    assert.equal(directRes.ok, false);
    assert.equal(directRes.error, 'FS_SANDBOX_VIOLATION');

    await mcp.close();
  } finally {
    await srv.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('P0-2: Post-approval WRITE drift MUST NOT auto-heal and fire unapproved request; multi-param & multi-host self-heal stay safe', async () => {
  let v2WriteHits = 0;
  const primarySrv = await startLocalServer((req, res) => {
    if (req.url === '/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<script src="/app.js"></script>');
      return;
    }
    if (req.url === '/app.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(
        'export const approveOrder = (id, note) => fetch(`/api/v2/orders/${id}/approve`, { method: "POST", body: JSON.stringify({ note }) });\n' +
        'export const listLedger = (a, b) => request({ url: "/api/v2/ledger", method: "GET", params: { endDate: b, startDate: a } });'
      );
      return;
    }
    if (req.url.startsWith('/api/v1/orders/')) {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 404, msg: 'Deprecated' }));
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

  const subSrv = await startLocalServer((req, res) => {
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
    const session = { origin: primarySrv.baseUrl, cookies: [{ name: 'sid', value: 'ok', domain: '127.0.0.1', path: '/' }] };
    const ir = mergeCapabilities(
      [
        { method: 'POST', url: '/api/v1/orders/:id/approve', symbolName: 'approveOrder', bodyParams: { note: { type: 'string' } }, evidence: ['bundle', 'runtime'] },
        { method: 'GET', url: '/api/v1/ledger', symbolName: 'listLedger', queryParams: { fromDate: { type: 'string' }, toDate: { type: 'string' } }, evidence: ['bundle'] },
        { method: 'GET', url: '/api/v1/widgets', origin: subSrv.baseUrl, symbolName: 'listWidgets', evidence: ['bundle'] }
      ],
      { baseUrl: primarySrv.baseUrl, session }
    );

    // 1. Approved WRITE hitting 404 MUST NOT silently self-heal & execute /api/v2!
    const writeCap = ir.capabilities.find((c) => c.symbolName === 'approveOrder');
    const writeRes = await executeCapability({
      ir,
      capabilityId: writeCap.id,
      args: { id: 'ORD-1', note: 'ok' },
      session,
      approvalMode: 'os-dialog',
      nativeApprovalHandler: async () => ({ approved: true, decidedBy: 'human-os-dialog' }),
      verifyAfterWrite: false,
      autoHeal: true
    });
    assert.equal(v2WriteHits, 0, 'Must NEVER fire unapproved WRITE to healed v2 endpoint');
    assert.equal(writeRes.ok, false);

    // 2. Ambiguous multi-param swapped rename MUST NOT swap fromDate -> endDate!
    const ledgerCap = ir.capabilities.find((c) => c.symbolName === 'listLedger');
    const ledgerHeal = await healCapabilityFromBundleDiff({
      ir,
      capability: ledgerCap,
      args: { fromDate: '2026-01-01', toDate: '2026-12-31' }
    });
    assert.notEqual(ledgerHeal.remappedArgs?.endDate, '2026-01-01', 'Must never blindly pair multi-param renames by index');

    // 3. Multi-host READ self-heal fetches capability.origin & updates resolvedPathTemplate
    const widgetCap = ir.capabilities.find((c) => c.symbolName === 'listWidgets');
    const widgetHeal = await healCapabilityFromBundleDiff({ ir, capability: widgetCap, args: {} });
    assert.equal(widgetHeal.healed, true);
    assert.equal(widgetCap.pathTemplate, '/api/v2/widgets');
    assert.equal(widgetCap.resolvedPathTemplate, '/api/v2/widgets');
  } finally {
    await primarySrv.close();
    await subSrv.close();
  }
});

test('P0-3: Approval ticket consumption is atomic under concurrency and cryptographically binds target origin', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-sec-p03-'));
  try {
    const cap = {
      id: 'orders.refund',
      method: 'POST',
      pathTemplate: '/api/v1/orders/:id/refund',
      origin: 'https://staging.corp.test',
      safety: 'DANGEROUS_WRITE'
    };
    const t1 = await createApprovalTicket({ storeDir: tmpDir, capability: cap, args: { id: 'ORD-9' } });
    await decideApprovalTicket({ storeDir: tmpDir, ticketId: t1.ticketId, decision: 'APPROVED', decidedBy: 'human' });

    // Cross-origin replay MUST fail
    const crossOrigin = await verifyAndConsumeApproval({
      storeDir: tmpDir,
      ticketId: t1.ticketId,
      capability: { ...cap, origin: 'https://prod.corp.test' },
      args: { id: 'ORD-9' }
    });
    assert.equal(crossOrigin.ok, false);
    assert.equal(crossOrigin.code, 'APPROVAL_ARGS_MISMATCH');

    // Concurrent replay (8 parallel calls) MUST allow exactly 1 winner
    const results = await Promise.all(
      Array.from({ length: 8 }, () =>
        verifyAndConsumeApproval({ storeDir: tmpDir, ticketId: t1.ticketId, capability: cap, args: { id: 'ORD-9' } })
      )
    );
    const winners = results.filter((r) => r.ok);
    assert.equal(winners.length, 1, `Expected exactly 1 atomic winner, got ${winners.length}`);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('P0-4: Pure-HTTP execution isolates cookies by target domain and path (zero cross-host leak)', async () => {
  let receivedCookie = '';
  const srv = await startLocalServer((req, res) => {
    receivedCookie = String(req.headers.cookie || '');
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  try {
    const ir = mergeCapabilities(
      [{ method: 'GET', url: '/api/v1/ping', origin: srv.baseUrl, evidence: ['runtime'] }],
      { baseUrl: 'https://portal-a.corp.test' }
    );
    const res = await executeCapability({
      ir,
      capabilityId: ir.capabilities[0].id,
      args: {},
      session: {
        origin: 'https://portal-a.corp.test',
        cookies: [
          { name: 'portal_secret', value: 'TOP_SECRET_A', domain: 'portal-a.corp.test', path: '/' },
          { name: 'admin_only', value: 'ADMIN_PATH', domain: '127.0.0.1', path: '/admin' },
          { name: 'local_ok', value: 'OK_127', domain: '127.0.0.1', path: '/api' }
        ]
      },
      autoHeal: false
    });
    assert.equal(res.ok, true);
    assert.equal(receivedCookie.includes('TOP_SECRET_A'), false, 'Other-host cookie must NOT leak');
    assert.equal(receivedCookie.includes('ADMIN_PATH'), false, 'Non-matching path cookie must NOT leak');
    assert.equal(receivedCookie.includes('OK_127'), true, 'Matching domain+path cookie must be sent');
  } finally {
    await srv.close();
  }
});

test('P0-5: Mutating GET with leading read-verb path segment stays fail-closed (no isReadPrefixed bypass)', () => {
  const s1 = classifySafetyDetailed({ method: 'GET', pathTemplate: '/api/v1/view/users/delete/:id' });
  assert.equal(s1.safety, 'DANGEROUS_WRITE');
  assert.equal(s1.safetyConflict, true);

  const s2 = classifySafetyDetailed({ method: 'GET', pathTemplate: '/api/v1/check/revoke/:id' });
  assert.equal(s2.safety, 'DANGEROUS_WRITE');
  assert.equal(s2.safetyConflict, true);

  const s3 = classifySafetyDetailed({ method: 'GET', pathTemplate: '/api/v1/search/reset/:id' });
  assert.equal(s3.safety, 'DANGEROUS_WRITE');
  assert.equal(s3.safetyConflict, true);

  // Legitimate single-segment read-prefixed compound names stay READ
  const ok1 = classifySafetyDetailed({ method: 'GET', pathTemplate: '/api/v1/logs/listSendHistory' });
  assert.equal(ok1.safety, 'READ');
  assert.equal(ok1.safetyConflict, false);

  const ok2 = classifySafetyDetailed({ method: 'GET', pathTemplate: '/api/v1/audit/getUpdateLogs' });
  assert.equal(ok2.safety, 'READ');
  assert.equal(ok2.safetyConflict, false);
});

test('P0-6: Fail-closed CDP --attach rejects when targetUrlMatch does not match any open tab', async () => {
  const fakeCdp = await startLocalServer((req, res) => {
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
    await assert.rejects(
      () => attachCdpBrowser({ port: fakeCdp.port, targetUrlMatch: 'https://erp.corp.test' }),
      (err) => {
        assert.match(err.message, /CDP_TARGET_TAB_NOT_FOUND|no open Chrome tab matching/i);
        assert.match(err.message, /mail\.google\.com/i);
        return true;
      }
    );
  } finally {
    await fakeCdp.close();
  }
});
