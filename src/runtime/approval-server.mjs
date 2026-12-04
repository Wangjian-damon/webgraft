import http from 'node:http';
import crypto from 'node:crypto';
import { URL } from 'node:url';
import { decideApprovalTicket, listApprovalTickets } from './approval.mjs';

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderApprovalHtml(tickets, uiCsrfToken) {
  const cards =
    tickets.length === 0
      ? `<div class="empty">No pending write approvals right now. Safe reads execute automatically.</div>`
      : tickets
          .map((t) => {
            const isDanger = t.safety === 'DANGEROUS_WRITE';
            const badgeClass = isDanger ? 'badge-danger' : 'badge-warn';
            const statusClass =
              t.status === 'PENDING' ? 'st-pending' : t.status === 'APPROVED' ? 'st-approved' : 'st-denied';
            const actions =
              t.status === 'PENDING'
                ? `<div class="actions">
                     <form method="POST" action="/decide">
                       <input type="hidden" name="csrf" value="${uiCsrfToken}" />
                       <input type="hidden" name="ticketId" value="${escapeHtml(t.ticketId)}" />
                       <input type="hidden" name="decision" value="APPROVED" />
                       <button class="btn-approve" type="submit">Approve Once</button>
                     </form>
                     <form method="POST" action="/decide">
                       <input type="hidden" name="csrf" value="${uiCsrfToken}" />
                       <input type="hidden" name="ticketId" value="${escapeHtml(t.ticketId)}" />
                       <input type="hidden" name="decision" value="DENIED" />
                       <button class="btn-deny" type="submit">Deny</button>
                     </form>
                   </div>`
                : `<div class="decided">Status: <strong>${escapeHtml(t.status)}</strong>${t.decidedBy ? ` by ${escapeHtml(t.decidedBy)}` : ''}</div>`;

            return `<article class="card">
              <div class="row">
                <div>
                  <span class="badge ${badgeClass}">${escapeHtml(t.safety)}</span>
                  <span class="badge ${statusClass}">${escapeHtml(t.status)}</span>
                  <code>${escapeHtml(t.ticketId)}</code>
                </div>
                <span class="meta">Expires ${escapeHtml(t.expiresAt)}</span>
              </div>
              <h2>${escapeHtml(t.capabilityId)}</h2>
              ${t.description ? `<p class="desc">${escapeHtml(t.description)}</p>` : ''}
              ${t.reason ? `<p class="reason">Agent reason: ${escapeHtml(t.reason)}</p>` : ''}
              <div class="endpoint"><strong>${escapeHtml(t.method)}</strong> <code>${escapeHtml(t.preview?.url || t.pathTemplate)}</code></div>
              <pre>${escapeHtml(JSON.stringify(t.args, null, 2))}</pre>
              ${actions}
            </article>`;
          })
          .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>WebGraft · Human Approval Console</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; padding: 32px 20px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #090d16; color: #e5e7eb; }
    .wrap { max-width: 780px; margin: 0 auto; }
    h1 { margin: 0 0 6px; font-size: 22px; }
    .sub { color: #94a3b8; margin: 0 0 24px; font-size: 14px; }
    .card { background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 18px 20px; margin-bottom: 16px; }
    .row { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
    h2 { margin: 10px 0 6px; font-size: 18px; color: #f8fafc; }
    .desc, .reason, .meta { color: #94a3b8; font-size: 13px; margin: 4px 0; }
    .endpoint { background: #0b1220; border: 1px solid #1e293b; padding: 8px 12px; border-radius: 8px; margin: 10px 0; font-size: 13px; }
    pre { background: #030712; border: 1px solid #1f2937; padding: 12px; border-radius: 8px; overflow: auto; font-size: 12px; color: #cbd5e1; }
    .badge { display: inline-block; font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 999px; margin-right: 6px; }
    .badge-danger { background: rgba(239,68,68,.18); color: #f87171; border: 1px solid rgba(239,68,68,.4); }
    .badge-warn { background: rgba(245,158,11,.18); color: #fbbf24; border: 1px solid rgba(245,158,11,.4); }
    .st-pending { background: rgba(59,130,246,.18); color: #60a5fa; }
    .st-approved { background: rgba(34,197,94,.18); color: #4ade80; }
    .st-denied { background: rgba(148,163,184,.18); color: #94a3b8; }
    .actions { display: flex; gap: 10px; margin-top: 12px; }
    button { border: 0; padding: 9px 16px; border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 13px; }
    .btn-approve { background: #16a34a; color: #fff; }
    .btn-deny { background: #334155; color: #e2e8f0; }
    .empty { background: #111827; border: 1px dashed #334155; padding: 32px; border-radius: 12px; text-align: center; color: #94a3b8; }
    .decided { margin-top: 10px; font-size: 13px; color: #cbd5e1; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>WebGraft · Human Authorization Console</h1>
    <p class="sub">Localhost-only (127.0.0.1). Approvals are single-use and cryptographically bound to exact parameters.</p>
    ${cards}
  </div>
</body>
</html>`;
}

/**
 * Localhost-only (127.0.0.1) one-click Human Approval Console.
 * Protected with a per-server CSRF token so external web pages cannot forge approvals.
 */
export async function startApprovalConsoleServer({ storeDir, port = 0 }) {
  const uiCsrfToken = crypto.randomBytes(16).toString('hex');

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host}`);

    if (req.method === 'GET' && url.pathname === '/api/tickets') {
      const tickets = await listApprovalTickets(storeDir);
      const body = JSON.stringify({ tickets, csrfToken: uiCsrfToken });
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
      res.end(body);
      return;
    }

    if (req.method === 'GET' && (url.pathname === '/' || url.pathname.startsWith('/approve/'))) {
      const tickets = await listApprovalTickets(storeDir);
      const html = renderApprovalHtml(tickets, uiCsrfToken);
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(html);
      return;
    }

    if (req.method === 'POST' && url.pathname === '/decide') {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const raw = Buffer.concat(chunks).toString('utf8');
      let params;
      if ((req.headers['content-type'] || '').includes('application/json')) {
        params = JSON.parse(raw || '{}');
      } else {
        const sp = new URLSearchParams(raw);
        params = {
          csrf: sp.get('csrf'),
          ticketId: sp.get('ticketId'),
          decision: sp.get('decision')
        };
      }

      if (params.csrf !== uiCsrfToken) {
        res.writeHead(403, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: 'INVALID_UI_CSRF' }));
        return;
      }

      const result = await decideApprovalTicket({
        storeDir,
        ticketId: params.ticketId,
        decision: params.decision,
        decidedBy: 'human-web-ui'
      });

      if ((req.headers.accept || '').includes('application/json')) {
        res.writeHead(result.ok ? 200 : 400, { 'content-type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(result));
      } else {
        res.writeHead(303, { location: '/' });
        res.end();
      }
      return;
    }

    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('Not found');
  });

  await new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(undefined)));
  const addr = server.address();
  const boundPort = typeof addr === 'object' && addr ? addr.port : port;
  return {
    url: `http://127.0.0.1:${boundPort}`,
    port: boundPort,
    uiCsrfToken,
    close: () => new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve(undefined))))
  };
}
