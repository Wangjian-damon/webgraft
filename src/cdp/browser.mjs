import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { spawn } from 'node:child_process';
import { extractPrincipalFromPayload, mergePrincipals } from '../runtime/capability-graph.mjs';
import { extractFromCode } from '../extract/ast-extractor.mjs';
import { isVendorFilename } from '../extract/bundle-loader.mjs';

export async function discoverBrowserExecutable() {
  const candidates = [
    process.env.WEBGRAFT_CHROME_PATH,
    process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
    '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
    '/Applications/Arc.app/Contents/MacOS/Arc',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser'
  ].filter(Boolean);

  for (const exe of candidates) {
    try {
      await fs.access(exe);
      return exe;
    } catch {
      // continue
    }
  }

  const cacheDirs = [
    path.join(os.homedir(), 'Library', 'Caches', 'ms-playwright'),
    path.join(os.homedir(), '.cache', 'ms-playwright')
  ];
  for (const dir of cacheDirs) {
    try {
      const entries = await fs.readdir(dir);
      const chromiumDirs = entries.filter((e) => e.startsWith('chromium-')).sort().reverse();
      for (const cd of chromiumDirs) {
        const possible = [
          path.join(dir, cd, 'chrome-mac', 'Chromium.app', 'Contents', 'MacOS', 'Chromium'),
          path.join(dir, cd, 'chrome-linux', 'chrome')
        ];
        for (const p of possible) {
          try {
            await fs.access(p);
            return p;
          } catch {
            // next
          }
        }
      }
    } catch {
      // ignore
    }
  }
  return null;
}

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const TARGET_AUTO_ATTACH_FILTER = [
  { type: 'page', exclude: false },
  { type: 'iframe', exclude: false },
  { exclude: true }
];

function encodeClientWsFrame(opcode, payloadBuf = Buffer.alloc(0)) {
  const len = payloadBuf.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 0x80 | len;
  } else if (len <= 0xffff) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  const mask = crypto.randomBytes(4);
  const masked = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i++) {
    masked[i] = payloadBuf[i] ^ mask[i & 3];
  }
  return Buffer.concat([header, mask, masked]);
}

function peekWsFrameLength(chunks, totalLen) {
  if (totalLen < 2) return null;
  const headLen = Math.min(14, totalLen);
  const hdr = Buffer.allocUnsafe(headLen);
  let copied = 0;
  for (let i = 0; i < chunks.length && copied < headLen; i++) {
    const c = chunks[i];
    const take = Math.min(c.length, headLen - copied);
    c.copy(hdr, copied, 0, take);
    copied += take;
  }
  const masked = (hdr[1] & 0x80) !== 0;
  let len = hdr[1] & 0x7f;
  let offset = 2;
  if (len === 126) {
    if (totalLen < 4) return null;
    len = hdr.readUInt16BE(2);
    offset = 4;
  } else if (len === 127) {
    if (totalLen < 10) return null;
    const bigLen = hdr.readBigUInt64BE(2);
    if (bigLen > BigInt(Number.MAX_SAFE_INTEGER)) {
      return { overflow: true, headerLen: 10, payloadLen: Number.MAX_SAFE_INTEGER, frameLen: Number.MAX_SAFE_INTEGER };
    }
    len = Number(bigLen);
    offset = 10;
  }
  const headerLen = offset + (masked ? 4 : 0);
  return { overflow: false, headerLen, payloadLen: len, frameLen: headerLen + len };
}

/**
 * Lightweight zero-dependency RFC 6455 WebSocket client for local Chrome CDP.
 * Deliberately omits `permessage-deflate` so Node 24/25/26 Undici's 4MB decompression
 * cap (CVE-2026-1526) can never drop large CDP frames with code 1006.
 */
export function connectRawWebSocket(wsUrl, { timeoutMs = 8000, maxMessageBytes = 64 * 1024 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(wsUrl);
    } catch (err) {
      reject(new Error(`Invalid CDP WebSocket URL "${wsUrl}": ${err.message}`));
      return;
    }

    const isTls = parsed.protocol === 'wss:';
    const transport = isTls ? https : http;
    const key = crypto.randomBytes(16).toString('base64');
    const expectedAccept = crypto.createHash('sha1').update(`${key}${WS_GUID}`).digest('base64');

    let settled = false;
    const failConnect = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const req = transport.request({
      hostname: parsed.hostname,
      port: parsed.port || (isTls ? 443 : 80),
      path: `${parsed.pathname || '/'}${parsed.search || ''}`,
      method: 'GET',
      headers: {
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Key': key,
        'Sec-WebSocket-Version': '13'
      }
    });

    const timer = setTimeout(() => {
      try {
        req.destroy();
      } catch {
        // ignore
      }
      failConnect(new Error(`Timed out connecting to CDP WebSocket (${timeoutMs}ms): ${wsUrl}`));
    }, timeoutMs);

    req.on('error', (err) => {
      failConnect(new Error(`CDP WS connect error: ${err.message || err}`));
    });

    req.on('response', (res) => {
      res.resume();
      failConnect(new Error(`CDP WS upgrade rejected with HTTP ${res.statusCode}`));
    });

    req.on('upgrade', (res, socket, head) => {
      if (settled) {
        socket.destroy();
        return;
      }
      const accept = String(res.headers['sec-websocket-accept'] || '').trim();
      if (accept !== expectedAccept) {
        socket.destroy();
        failConnect(new Error('CDP WS handshake failed: invalid Sec-WebSocket-Accept'));
        return;
      }

      settled = true;
      clearTimeout(timer);
      socket.setNoDelay(true);

      const listeners = { message: [], close: [], error: [] };
      let readyState = 1; // OPEN
      let didEmitClose = false;
      let closeSent = false;
      let chunks = [];
      let totalLen = 0;
      let fragOpcode = 0;
      let fragBuffers = [];
      let fragBytes = 0;

      const emit = (type, event) => {
        const list = listeners[type];
        if (!list || list.length === 0) return;
        for (const fn of [...list]) {
          try {
            fn(event);
          } catch {
            // keep socket loop resilient
          }
        }
      };

      const emitCloseOnce = (code, reason = '') => {
        if (didEmitClose) return;
        didEmitClose = true;
        readyState = 3; // CLOSED
        emit('close', { code, reason });
      };

      const sendControl = (opcode, payload = Buffer.alloc(0)) => {
        if (socket.destroyed || !socket.writable) return;
        try {
          socket.write(encodeClientWsFrame(opcode, payload));
        } catch {
          // ignore write errors during teardown
        }
      };

      const abortProtocol = (code, reason) => {
        if (!closeSent) {
          closeSent = true;
          const reasonBuf = Buffer.from(reason, 'utf8');
          const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
          payload.writeUInt16BE(code, 0);
          reasonBuf.copy(payload, 2);
          sendControl(0x8, payload);
        }
        readyState = 2;
        socket.destroy();
        emitCloseOnce(code, reason);
      };

      const processBuffer = () => {
        const peek = peekWsFrameLength(chunks, totalLen);
        if (!peek) return;
        if (peek.overflow || peek.payloadLen > maxMessageBytes) {
          abortProtocol(1009, `CDP WebSocket frame exceeded ${maxMessageBytes} bytes`);
          return;
        }
        if (totalLen < peek.frameLen) return;

        const buf = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, totalLen);
        let offset = 0;

        while (buf.length - offset >= 2) {
          const b0 = buf[offset];
          const b1 = buf[offset + 1];
          const fin = (b0 & 0x80) !== 0;
          const rsv = b0 & 0x70;
          const opcode = b0 & 0x0f;
          const masked = (b1 & 0x80) !== 0;
          let len = b1 & 0x7f;
          let pos = offset + 2;

          if (rsv !== 0) {
            abortProtocol(1002, 'Unexpected compressed/RSV frame on uncompressed CDP socket');
            return;
          }

          if (len === 126) {
            if (buf.length - pos < 2) break;
            len = buf.readUInt16BE(pos);
            pos += 2;
          } else if (len === 127) {
            if (buf.length - pos < 8) break;
            const bigLen = buf.readBigUInt64BE(pos);
            if (bigLen > BigInt(maxMessageBytes)) {
              abortProtocol(1009, `CDP WebSocket frame exceeded ${maxMessageBytes} bytes`);
              return;
            }
            len = Number(bigLen);
            pos += 8;
          }

          const maskLen = masked ? 4 : 0;
          if (buf.length - pos < maskLen + len) break;

          let payload;
          if (masked) {
            const maskKey = buf.subarray(pos, pos + 4);
            pos += 4;
            payload = Buffer.allocUnsafe(len);
            for (let i = 0; i < len; i++) {
              payload[i] = buf[pos + i] ^ maskKey[i & 3];
            }
          } else {
            payload = buf.subarray(pos, pos + len);
          }
          offset = pos + len;

          if (opcode === 0x9) {
            // Ping -> Pong
            sendControl(0xa, payload);
            continue;
          }
          if (opcode === 0xa) {
            // Pong
            continue;
          }
          if (opcode === 0x8) {
            // Close frame
            const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1005;
            const reason = payload.length > 2 ? payload.subarray(2).toString('utf8') : '';
            if (!closeSent) {
              closeSent = true;
              const ack = Buffer.allocUnsafe(2);
              ack.writeUInt16BE(code >= 1000 && code < 5000 ? code : 1000, 0);
              sendControl(0x8, ack);
            }
            readyState = 2;
            socket.end();
            emitCloseOnce(code, reason);
            chunks = [];
            totalLen = 0;
            return;
          }

          if (opcode === 0x1 || opcode === 0x2) {
            if (fin) {
              emit('message', { data: opcode === 0x1 ? payload.toString('utf8') : Buffer.from(payload) });
            } else {
              fragOpcode = opcode;
              fragBuffers = [Buffer.from(payload)];
              fragBytes = payload.length;
              if (fragBytes > maxMessageBytes) {
                abortProtocol(1009, `CDP fragmented message exceeded ${maxMessageBytes} bytes`);
                return;
              }
            }
            continue;
          }

          if (opcode === 0x0 && fragOpcode) {
            fragBytes += payload.length;
            if (fragBytes > maxMessageBytes) {
              abortProtocol(1009, `CDP fragmented message exceeded ${maxMessageBytes} bytes`);
              return;
            }
            fragBuffers.push(Buffer.from(payload));
            if (fin) {
              const full = Buffer.concat(fragBuffers, fragBytes);
              const op = fragOpcode;
              fragOpcode = 0;
              fragBuffers = [];
              fragBytes = 0;
              emit('message', { data: op === 0x1 ? full.toString('utf8') : full });
            }
          }
        }

        if (offset === 0) {
          chunks = [buf];
          totalLen = buf.length;
        } else if (offset < buf.length) {
          const rest = buf.subarray(offset);
          chunks = [rest];
          totalLen = rest.length;
        } else {
          chunks = [];
          totalLen = 0;
        }
      };

      socket.on('data', (chunk) => {
        if (readyState >= 3 || !chunk?.length) return;
        chunks.push(chunk);
        totalLen += chunk.length;
        processBuffer();
      });

      socket.on('error', (err) => {
        emit('error', { message: err?.message || String(err), error: err });
        emitCloseOnce(1006, err?.message || '');
      });

      socket.on('close', () => {
        emitCloseOnce(1006, '');
      });

      const wsClient = {
        get readyState() {
          return readyState;
        },
        addEventListener(type, fn, opts) {
          if (!listeners[type]) return;
          if (opts?.once) {
            const wrapped = (ev) => {
              const idx = listeners[type].indexOf(wrapped);
              if (idx !== -1) listeners[type].splice(idx, 1);
              fn(ev);
            };
            listeners[type].push(wrapped);
          } else {
            listeners[type].push(fn);
          }
        },
        send(data) {
          if (readyState !== 1 || socket.destroyed || !socket.writable) {
            throw new Error(`CDP WebSocket is not open (readyState=${readyState})`);
          }
          const payload = typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.from(data);
          socket.write(encodeClientWsFrame(0x1, payload));
        },
        close(code = 1000, reason = '') {
          if (readyState >= 2) return;
          readyState = 2;
          if (!closeSent) {
            closeSent = true;
            const reasonBuf = Buffer.from(String(reason || ''), 'utf8');
            const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
            payload.writeUInt16BE(code, 0);
            reasonBuf.copy(payload, 2);
            sendControl(0x8, payload);
          }
          try {
            socket.end();
          } catch {
            // ignore
          }
          emitCloseOnce(code, reason);
        }
      };

      if (head && head.length > 0) {
        chunks.push(head);
        totalLen += head.length;
        queueMicrotask(() => processBuffer());
      }

      resolve(wsClient);
    });

    req.end();
  });
}

export class CdpConnection {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
    this.closeListeners = [];
    this.closed = false;
    this.intentionalClose = false;
    this.closeInfo = null;
    this.lastError = '';

    ws.addEventListener('message', (event) => {
      let msg;
      try {
        msg = JSON.parse(String(event.data));
      } catch {
        return;
      }
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
        else resolve(msg.result);
      } else if (msg.method) {
        const list = this.listeners.get(msg.method);
        if (list) {
          for (const fn of list) fn(msg.params, msg.sessionId);
        }
      }
    });

    ws.addEventListener('error', (err) => {
      this.lastError = String(err?.message || err?.error?.message || 'WebSocket error');
    });

    ws.addEventListener('close', (ev) => {
      const code = Number(ev?.code ?? 1006);
      const reason = String(ev?.reason || this.lastError || '');
      this._handleClosed(code, reason);
    });
  }

  _handleClosed(code = 1006, reason = '') {
    if (this.closed) return;
    this.closed = true;
    this.closeInfo = {
      code,
      reason,
      intentional: this.intentionalClose
    };
    const err = new Error(
      `CDP WebSocket closed (code=${code}${reason ? `, reason=${reason}` : ''})`
    );
    for (const { reject } of this.pending.values()) {
      reject(err);
    }
    this.pending.clear();
    for (const fn of [...this.closeListeners]) {
      try {
        fn(this.closeInfo);
      } catch {
        // ignore listener failure
      }
    }
  }

  send(method, params = {}, sessionId = undefined) {
    if (this.closed || this.ws.readyState !== 1) {
      const code = this.closeInfo?.code ?? 1006;
      const reason = this.closeInfo?.reason || this.lastError || '';
      return Promise.reject(
        new Error(`CDP WebSocket closed before sending ${method} (code=${code}${reason ? `, reason=${reason}` : ''})`)
      );
    }
    const id = this.nextId++;
    const payload = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      try {
        this.ws.send(JSON.stringify(payload));
      } catch (err) {
        this.pending.delete(id);
        this._handleClosed(1006, err?.message || String(err));
        reject(err);
      }
    });
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }

  onClose(fn) {
    this.closeListeners.push(fn);
    if (this.closed) {
      try {
        fn(this.closeInfo);
      } catch {
        // ignore
      }
    }
  }

  close() {
    this.intentionalClose = true;
    this._handleClosed(1000, 'client-close');
    try {
      this.ws.close(1000, 'client-close');
    } catch {
      // ignore
    }
  }
}

async function connectWebSocket(wsUrl) {
  const ws = await connectRawWebSocket(wsUrl);
  return new CdpConnection(ws);
}

async function sendAutoAttach(cdp, sessionId = undefined) {
  try {
    await cdp.send(
      'Target.setAutoAttach',
      {
        autoAttach: true,
        waitForDebuggerOnStart: true,
        flatten: true,
        filter: TARGET_AUTO_ATTACH_FILTER
      },
      sessionId
    );
  } catch {
    await cdp
      .send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, sessionId)
      .catch(() => {});
  }
}

async function initChildTargetSession(cdp, childSid, waitingForDebugger = false, targetType = 'iframe') {
  try {
    if (targetType === 'page' || targetType === 'iframe') {
      await cdp.send('Network.enable', {}, childSid).catch(() => {});
      await sendAutoAttach(cdp, childSid);
    }
  } finally {
    if (waitingForDebugger) {
      await cdp.send('Runtime.runIfWaitingForDebugger', {}, childSid).catch(() => {});
    }
  }
}

function wireTargetLifecycle(cdp, attachedSessions, attachedTargetIds) {
  cdp.on('Target.attachedToTarget', (params) => {
    const childSid = params?.sessionId;
    if (!childSid) return;
    const targetId = String(params?.targetInfo?.targetId || '');
    const targetType = String(params?.targetInfo?.type || 'iframe');
    const waiting = Boolean(params?.waitingForDebugger);

    // Avoid duplicate sessions on the same target (e.g. explicit attachToTarget + browser-level setAutoAttach)
    if (targetId && attachedTargetIds.has(targetId) && attachedTargetIds.get(targetId) !== childSid) {
      (async () => {
        if (waiting) {
          await cdp.send('Runtime.runIfWaitingForDebugger', {}, childSid).catch(() => {});
        }
        await cdp.send('Target.detachFromTarget', { sessionId: childSid }).catch(() => {});
      })();
      return;
    }

    if (targetType !== 'page' && targetType !== 'iframe') {
      (async () => {
        if (waiting) {
          await cdp.send('Runtime.runIfWaitingForDebugger', {}, childSid).catch(() => {});
        }
        await cdp.send('Target.detachFromTarget', { sessionId: childSid }).catch(() => {});
      })();
      return;
    }

    attachedSessions.add(childSid);
    if (targetId) attachedTargetIds.set(targetId, childSid);
    initChildTargetSession(cdp, childSid, waiting, targetType).catch(() => {});
  });

  cdp.on('Target.detachedFromTarget', (params) => {
    const sid = params?.sessionId;
    if (!sid) return;
    attachedSessions.delete(sid);
    for (const [tid, mappedSid] of attachedTargetIds.entries()) {
      if (mappedSid === sid) attachedTargetIds.delete(tid);
    }
  });
}

/**
 * Attach to an already-running Chrome instance launched with --remote-debugging-port=<port>.
 * Prefers browser-level WebSocket so ALL open portal tabs, newly opened tabs, and nested
 * micro-frontend iframes are captured with zero Network.enable race window.
 * Supports `forcePageLevel: true` as automatic fallback if browser-level WS disconnects.
 * Never closes or kills the user's browser on close().
 */
export async function attachCdpBrowser({ port = 9222, targetUrlMatch = '', forcePageLevel = false } = {}) {
  const [listRes, verRes] = await Promise.all([
    fetch(`http://127.0.0.1:${port}/json/list`, { signal: AbortSignal.timeout(4000) }),
    forcePageLevel
      ? Promise.resolve(null)
      : fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.timeout(3000) }).catch(() => null)
  ]);
  if (!listRes.ok) {
    throw new Error(`Could not query Chrome debugging endpoint on port ${port} (${listRes.status})`);
  }
  const targets = await listRes.json();
  const isDebuggableHttpTarget = (t) => {
    const u = String(t?.url || '');
    if (/^(devtools|chrome|chrome-extension|edge):\/\//i.test(u)) return false;
    return t.type === 'page' || t.type === 'iframe';
  };
  const pages = targets.filter((t) => t.type === 'page' && t.webSocketDebuggerUrl && isDebuggableHttpTarget(t));
  const chosen =
    (targetUrlMatch ? pages.find((t) => String(t.url || '').includes(targetUrlMatch)) : null) || pages[0];
  if (!chosen) {
    throw new Error(`No debuggable Chrome page tab found on port ${port}`);
  }

  let browserWsUrl = '';
  if (!forcePageLevel && verRes?.ok) {
    try {
      const ver = await verRes.json();
      browserWsUrl = String(ver?.webSocketDebuggerUrl || '');
    } catch {
      // fall back to page-level WS
    }
  }

  if (browserWsUrl) {
    const cdp = await connectWebSocket(browserWsUrl);
    const attachedSessions = new Set();
    const attachedTargetIds = new Map();
    wireTargetLifecycle(cdp, attachedSessions, attachedTargetIds);

    // Attach primary page target first
    const { sessionId: primarySid } = await cdp.send('Target.attachToTarget', {
      targetId: chosen.id,
      flatten: true
    });
    attachedSessions.add(primarySid);
    attachedTargetIds.set(chosen.id, primarySid);
    await cdp.send('Page.enable', {}, primarySid).catch(() => {});
    await cdp.send('Network.enable', {}, primarySid).catch(() => {});
    await cdp.send('Runtime.enable', {}, primarySid).catch(() => {});
    await sendAutoAttach(cdp, primarySid);

    // Also attach all other open page/iframe targets (captures sibling portal tabs & existing iframes!)
    const siblingTargets = targets.filter((t) => t.id !== chosen.id && isDebuggableHttpTarget(t));
    await Promise.allSettled(
      siblingTargets.slice(0, 20).map(async (t) => {
        if (attachedTargetIds.has(t.id)) return;
        const attached = await cdp.send('Target.attachToTarget', { targetId: t.id, flatten: true });
        if (attached?.sessionId) {
          attachedSessions.add(attached.sessionId);
          attachedTargetIds.set(t.id, attached.sessionId);
          await initChildTargetSession(cdp, attached.sessionId, false, t.type || 'iframe');
        }
      })
    );

    // Watch future tabs/iframes at browser level with filtered zero-race waitForDebuggerOnStart
    await sendAutoAttach(cdp);

    return {
      cdp,
      sessionId: primarySid,
      attachedSessions,
      attached: true,
      browserLevel: true,
      pageUrl: chosen.url,
      async navigate(url) {
        await cdp.send('Page.navigate', { url }, primarySid);
        await new Promise((r) => setTimeout(r, 800));
      },
      async evaluate(expression) {
        const evalRes = await cdp.send(
          'Runtime.evaluate',
          { expression, awaitPromise: true, returnByValue: true },
          primarySid
        );
        if (evalRes.exceptionDetails) throw new Error(`Browser eval error: ${evalRes.exceptionDetails.text}`);
        return evalRes.result?.value;
      },
      async getCookies(urls) {
        const { cookies } = await cdp.send('Network.getCookies', urls ? { urls } : {}, primarySid);
        return cookies || [];
      },
      async close() {
        cdp.close();
      }
    };
  }

  // Fallback: page-level WS (still enables zero-race child iframe auto-attach)
  const cdp = await connectWebSocket(chosen.webSocketDebuggerUrl);
  const attachedSessions = new Set();
  const attachedTargetIds = new Map([[chosen.id, 'root']]);
  wireTargetLifecycle(cdp, attachedSessions, attachedTargetIds);
  await cdp.send('Page.enable');
  await cdp.send('Network.enable');
  await cdp.send('Runtime.enable');
  await sendAutoAttach(cdp);

  return {
    cdp,
    sessionId: undefined,
    attachedSessions,
    attached: true,
    browserLevel: false,
    pageUrl: chosen.url,
    async navigate(url) {
      await cdp.send('Page.navigate', { url });
      await new Promise((r) => setTimeout(r, 800));
    },
    async evaluate(expression) {
      const evalRes = await cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
      if (evalRes.exceptionDetails) throw new Error(`Browser eval error: ${evalRes.exceptionDetails.text}`);
      return evalRes.result?.value;
    },
    async getCookies(urls) {
      const { cookies } = await cdp.send('Network.getCookies', urls ? { urls } : {});
      return cookies || [];
    },
    async close() {
      cdp.close();
    }
  };
}

export async function launchCdpBrowser(options = {}) {
  const executablePath = options.executablePath || (await discoverBrowserExecutable());
  if (!executablePath) {
    throw new Error('No local Chromium/Chrome/Edge browser found. Set WEBGRAFT_CHROME_PATH.');
  }

  const userDataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-chrome-'));
  const needsLinuxCiNoSandbox =
    process.platform === 'linux' && (process.env.CI === 'true' || process.env.WEBGRAFT_NO_SANDBOX === '1' || process.getuid?.() === 0);
  const args = [
    ...(options.headed ? [] : ['--headless=new']),
    ...(needsLinuxCiNoSandbox ? ['--no-sandbox', '--disable-setuid-sandbox'] : []),
    '--disable-gpu',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    '--disable-background-networking',
    '--remote-debugging-port=0',
    `--user-data-dir=${userDataDir}`,
    'about:blank'
  ];

  const proc = spawn(executablePath, args, { stdio: ['ignore', 'pipe', 'pipe'] });

  const wsUrl = await new Promise((resolve, reject) => {
    let stderrBuf = '';
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for Chrome DevTools WS URL. stderr=${stderrBuf.slice(0, 300)}`));
    }, 10000);

    proc.stderr.on('data', (chunk) => {
      stderrBuf += chunk.toString('utf8');
      const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) {
        clearTimeout(timer);
        resolve(m[1]);
      }
    });
    proc.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Chrome exited early (${code}). stderr=${stderrBuf.slice(0, 300)}`));
    });
  });

  const cdp = await connectWebSocket(wsUrl);
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  const attachedSessions = new Set([sessionId]);
  const attachedTargetIds = new Map([[targetId, sessionId]]);
  wireTargetLifecycle(cdp, attachedSessions, attachedTargetIds);

  await cdp.send('Page.enable', {}, sessionId);
  await cdp.send('Network.enable', {}, sessionId);
  await cdp.send('Runtime.enable', {}, sessionId);
  await sendAutoAttach(cdp, sessionId);
  await sendAutoAttach(cdp);

  return {
    cdp,
    sessionId,
    attachedSessions,
    targetId,
    proc,
    executablePath,
    attached: false,
    browserLevel: true,
    async navigate(url) {
      const loaded = new Promise((resolve) => {
        const handler = (_, sid) => {
          if (sid === sessionId) resolve();
        };
        cdp.on('Page.loadEventFired', handler);
      });
      await cdp.send('Page.navigate', { url }, sessionId);
      await Promise.race([loaded, new Promise((r) => setTimeout(r, 8000))]);
    },
    async evaluate(expression) {
      const res = await cdp.send(
        'Runtime.evaluate',
        { expression, awaitPromise: true, returnByValue: true },
        sessionId
      );
      if (res.exceptionDetails) {
        throw new Error(`Browser eval error: ${res.exceptionDetails.text}`);
      }
      return res.result?.value;
    },
    async setCookies(cookies, origin) {
      for (const c of cookies || []) {
        await cdp.send(
          'Network.setCookie',
          {
            name: c.name,
            value: c.value,
            url: origin,
            path: c.path || '/'
          },
          sessionId
        );
      }
    },
    async getCookies(urls) {
      const { cookies } = await cdp.send('Network.getCookies', urls ? { urls } : {}, sessionId);
      return cookies || [];
    },
    async close() {
      cdp.close();
      try {
        proc.kill('SIGTERM');
      } catch {
        // ignore
      }
      await new Promise((r) => setTimeout(r, 100));
      await fs.rm(userDataDir, { recursive: true, force: true }).catch(() => {});
    }
  };
}

const BLOCKED_TELEMETRY_HOSTS =
  /(^|\.)(google-analytics\.com|googletagmanager\.com|doubleclick\.net|sentry\.io|datadoghq\.com|segment\.io|mixpanel\.com|amplitude\.com|hotjar\.com|clarity\.ms|cdn\.jsdelivr\.net|unpkg\.com|fonts\.googleapis\.com|fonts\.gstatic\.com)$/i;

const MULTI_PART_TLD_RE = /\.(?:co|com|org|net|gov|edu)\.[a-z]{2}$/i;

function getRegistrableDomain(hostname = '') {
  const host = String(hostname || '').toLowerCase().trim();
  if (!host || host === 'localhost' || /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':')) return '';
  const parts = host.split('.').filter(Boolean);
  if (parts.length < 2) return '';
  if (MULTI_PART_TLD_RE.test(host) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

const AUTH_TRANSITION_PATH_RE =
  /(^|\/|#\/)(login|signin|sign-in|sso|oauth|oauth2|authorize|auth\/callback|callback|cas\/login|mfa|2fa|otp|verify-code|captcha)(\/|$|\?|#)/i;

/**
 * Determine whether a browser URL is still on an external IdP, SSO redirect chain,
 * OAuth callback, MFA challenge, or login route — preventing premature auto-auth close.
 */
export function isAuthTransitionUrl(currentUrl, targetOrigin) {
  const raw = String(currentUrl || '').trim();
  if (!raw || raw === 'about:blank') return true;
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return true;
  }
  if (targetOrigin && parsed.origin !== targetOrigin) return true;
  const pathAndHash = `${parsed.pathname}${parsed.hash || ''}`;
  return AUTH_TRANSITION_PATH_RE.test(pathAndHash);
}

/**
 * Decide whether a network request origin belongs to the target portal or its sibling API gateways
 * (e.g. admin.corp.example -> api.corp.example or declared apiBaseUrls), excluding telemetry noise.
 */
export function isAllowedApiOrigin(candidateOrigin, pageOrigin, { allowedApiOrigins = [], allowCrossOrigin = false } = {}) {
  if (!candidateOrigin) return false;
  if (candidateOrigin === pageOrigin) return true;

  let candHost = '';
  let pageHost = '';
  try {
    candHost = new URL(candidateOrigin).hostname;
    pageHost = new URL(pageOrigin).hostname;
  } catch {
    return false;
  }

  if (BLOCKED_TELEMETRY_HOSTS.test(candHost)) return false;
  if (allowCrossOrigin) return true;
  if ((allowedApiOrigins || []).includes(candidateOrigin)) return true;

  const candRoot = getRegistrableDomain(candHost);
  const pageRoot = getRegistrableDomain(pageHost);
  if (candRoot && pageRoot && candRoot === pageRoot) return true;

  return false;
}

const COMMON_STORAGE_TOKEN_KEY_RE =
  /(^|[_.-])(token|access[-_]?token|auth[-_]?token|jwt|id[-_]?token|satoken|admin[-_]?token|authorization|bearer)($|[_.-])/i;
const JWT_LIKE_RE = /^eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}$/;

function unwrapPossibleTokenValue(raw) {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length < 8) return '';
  if (JWT_LIKE_RE.test(trimmed)) return trimmed;
  if (/^Bearer\s+\S{8,}$/i.test(trimmed)) return trimmed.replace(/^Bearer\s+/i, '').trim();

  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('"') && trimmed.endsWith('"'))) {
    try {
      const parsed = JSON.parse(trimmed);
      if (typeof parsed === 'string') return unwrapPossibleTokenValue(parsed);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const k of ['accessToken', 'access_token', 'token', 'jwt', 'authToken', 'auth_token', 'id_token', 'value']) {
          if (typeof parsed[k] === 'string' && parsed[k].trim().length >= 8) {
            return parsed[k].trim().replace(/^Bearer\s+/i, '');
          }
        }
        if (parsed.user && typeof parsed.user === 'object') {
          for (const k of ['accessToken', 'access_token', 'token']) {
            if (typeof parsed.user[k] === 'string' && parsed.user[k].trim().length >= 8) {
              return parsed.user[k].trim().replace(/^Bearer\s+/i, '');
            }
          }
        }
      }
    } catch {
      // not valid JSON
    }
  }
  return trimmed;
}

/**
 * Extract auth tokens safely from browser localStorage / sessionStorage entries.
 * Recognizes standard token keys, staticAuthHints.detectedTokenKeys, JWTs, and Pinia/Vuex JSON stores.
 */
export function extractStorageTokens(entries = [], customTokenKeys = []) {
  const customLower = new Set((customTokenKeys || []).map((k) => String(k || '').toLowerCase()).filter(Boolean));
  let bearerToken = '';
  const extraTokens = {};
  const tokenKeys = [];

  for (const item of entries || []) {
    const key = String(item?.key || '').trim();
    const rawVal = typeof item?.value === 'string' ? item.value : '';
    if (!key || !rawVal) continue;

    const lowerKey = key.toLowerCase();
    const matchesKey = customLower.has(lowerKey) || COMMON_STORAGE_TOKEN_KEY_RE.test(key);
    const val = unwrapPossibleTokenValue(rawVal);
    if (!val || val.length < 8) continue;

    if (!matchesKey && !JWT_LIKE_RE.test(val)) continue;
    // Ignore obvious non-token JSON dumps that weren't unwrapped
    if (val.startsWith('{') || val.startsWith('[') || /\s/.test(val)) continue;

    tokenKeys.push(`${item.storage || 'localStorage'}:${key}`);
    extraTokens[key] = val;
    if (!bearerToken && (JWT_LIKE_RE.test(val) || /access[-_]?token|bearer|jwt|authorization|token/i.test(key))) {
      bearerToken = val;
    }
  }

  return {
    bearerToken,
    extraTokens,
    tokenKeys: [...new Set(tokenKeys)]
  };
}

async function readBrowserStorageEntries(browser) {
  try {
    const entries = await browser.evaluate(`(() => {
      const out = [];
      for (const [name, store] of [['localStorage', window.localStorage], ['sessionStorage', window.sessionStorage]]) {
        try {
          if (!store) continue;
          for (let i = 0; i < Math.min(store.length, 80); i++) {
            const k = store.key(i);
            if (!k) continue;
            const v = store.getItem(k);
            if (typeof v === 'string' && v.length <= 8192) {
              out.push({ storage: name, key: k, value: v });
            }
          }
        } catch {}
      }
      return out;
    })()`);
    return Array.isArray(entries) ? entries : [];
  } catch {
    return [];
  }
}

/**
 * Reusable pooled CDP browser page context for Tier-2 page-fetch execution.
 * Avoids cold-launching Chrome per call while auto-reclaiming idle browsers after TTL.
 */
export function createPageFetchPool({ idleTtlMs = 45000 } = {}) {
  const pool = new Map(); // origin -> { browser, timer, cookieSig, busyPromise }

  async function releaseOrigin(origin) {
    const entry = pool.get(origin);
    if (!entry) return;
    pool.delete(origin);
    if (entry.timer) clearTimeout(entry.timer);
    await entry.browser.close().catch(() => {});
  }

  function touchTimer(origin, entry) {
    if (entry.timer) clearTimeout(entry.timer);
    entry.timer = setTimeout(() => {
      releaseOrigin(origin).catch(() => {});
    }, idleTtlMs);
    if (typeof entry.timer.unref === 'function') entry.timer.unref();
  }

  async function acquire(origin, session) {
    const cookieSig = (session?.cookies || []).map((c) => `${c.name}=${c.value}`).sort().join(';');
    let entry = pool.get(origin);
    if (entry && entry.cookieSig === cookieSig) {
      touchTimer(origin, entry);
      return { browser: entry.browser, reused: true };
    }
    if (entry) {
      await releaseOrigin(origin);
    }
    const browser = await launchCdpBrowser();
    if (session?.cookies?.length) {
      await browser.setCookies(session.cookies, origin);
    }
    await browser.navigate(origin);
    entry = { browser, cookieSig, timer: null };
    pool.set(origin, entry);
    touchTimer(origin, entry);
    return { browser, reused: false };
  }

  async function closeAll() {
    const origins = [...pool.keys()];
    for (const o of origins) {
      await releaseOrigin(o);
    }
  }

  return {
    acquire,
    closeAll,
    size: () => pool.size
  };
}

/**
 * Tier 2 execution fallback: executes an authenticated fetch() (or page-exposed client hook)
 * INSIDE a real browser page context (handles SameSite/HttpOnly/CORS/proxy/frontend-signing quirks
 * with ZERO DOM clicks). Supports pooled browser reuse when `pool` is passed.
 */
export async function executePageFetchViaCdp({
  origin,
  session,
  method,
  url,
  headers = {},
  body = undefined,
  pool = null,
  pageClientHook = ''
}) {
  const managed = pool ? await pool.acquire(origin, session) : { browser: await launchCdpBrowser(), reused: false };
  const browser = managed.browser;
  try {
    if (!pool) {
      if (session?.cookies?.length) {
        await browser.setCookies(session.cookies, origin);
      }
      await browser.navigate(origin);
    }
    const safeHeaders = { ...headers };
    delete safeHeaders.cookie; // browser sends its own HttpOnly cookies via credentials: 'include'
    const payload = JSON.stringify({ url, method, headers: safeHeaders, body, pageClientHook: pageClientHook || '' });
    const result = await browser.evaluate(`(async () => {
      const cfg = ${payload};
      const hookName = cfg.pageClientHook || '__WEBGRAFT_REQUEST__';
      const pageHook =
        (typeof window[hookName] === 'function' && window[hookName]) ||
        (window.__axios && typeof window.__axios.request === 'function'
          ? (req) => window.__axios.request({ url: req.url, method: req.method, headers: req.headers, data: req.body ? JSON.parse(req.body) : undefined })
          : null);
      if (pageHook) {
        try {
          const hooked = await pageHook({ url: cfg.url, method: cfg.method, headers: cfg.headers, body: cfg.body });
          if (hooked && typeof hooked === 'object' && 'status' in hooked) {
            return {
              status: Number(hooked.status || 200),
              contentType: String(hooked.contentType || 'application/json'),
              text: typeof hooked.data === 'string' ? hooked.data : JSON.stringify(hooked.data ?? hooked),
              usedPageHook: true
            };
          }
          return {
            status: 200,
            contentType: 'application/json',
            text: typeof hooked === 'string' ? hooked : JSON.stringify(hooked),
            usedPageHook: true
          };
        } catch (err) {
          if (err?.response?.status) {
            return {
              status: Number(err.response.status),
              contentType: 'application/json',
              text: typeof err.response.data === 'string' ? err.response.data : JSON.stringify(err.response.data || {}),
              usedPageHook: true
            };
          }
        }
      }
      const res = await fetch(cfg.url, {
        method: cfg.method,
        credentials: 'include',
        headers: cfg.headers,
        body: cfg.body
      });
      const text = await res.text();
      return {
        status: res.status,
        contentType: res.headers.get('content-type') || '',
        text,
        usedPageHook: false
      };
    })()`);
    let data = result.text;
    try {
      data = JSON.parse(result.text);
    } catch {
      // keep raw text
    }
    return {
      status: result.status,
      contentType: result.contentType || '',
      data,
      poolReused: managed.reused,
      usedPageHook: Boolean(result.usedPageHook)
    };
  } finally {
    if (!pool) {
      await browser.close();
    }
  }
}

function waitForEnter(promptText) {
  return new Promise((resolve) => {
    process.stderr.write(promptText);
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
    rl.once('line', () => {
      rl.close();
      resolve();
    });
  });
}

const AUTH_COOKIE_HINT = /(sid|session|sess|token|auth|jwt|sso|login|access)/i;
const EXTRA_AUTH_HEADER_RE = /^(x-token|x-access-token|access-token|x-auth-token|token|satoken|x-tenant-id)$/i;

/**
 * Poll the open Chrome window until authentication stabilizes on the target portal origin:
 * - Never closes prematurely while the browser is on an external IdP, SSO hop, OAuth callback, or MFA route!
 * - Detects new auth cookies, runtime auth headers, AND localStorage/sessionStorage tokens.
 */
async function waitForAutoAuth({
  browser,
  origin,
  requests,
  initialCookieSig,
  initialStorageSig = '',
  customTokenKeys = [],
  timeoutMs = 90000,
  pollMs = 300,
  settleMs = 450
}) {
  const deadline = Date.now() + timeoutMs;
  let sawAuthTransition = false;

  while (Date.now() < deadline) {
    if (browser.cdp?.closed) {
      const ci = browser.cdp.closeInfo;
      throw new Error(
        `CDP WebSocket closed during authentication wait (code=${ci?.code ?? 1006}${ci?.reason ? `, reason=${ci.reason}` : ''})`
      );
    }
    const currentUrl = await browser.evaluate('window.location.href').catch(() => '');
    const inAuthTransition = isAuthTransitionUrl(currentUrl, origin);
    if (inAuthTransition) {
      sawAuthTransition = true;
      await new Promise((r) => setTimeout(r, pollMs));
      continue;
    }

    const cookies = await browser.getCookies([origin]).catch(() => []);
    const currentSig = cookies.map((c) => `${c.name}=${c.value}`).sort().join(';');
    const hasNewAuthCookie =
      currentSig !== initialCookieSig &&
      cookies.some((c) => AUTH_COOKIE_HINT.test(c.name) || (c.value && c.value.length >= 12));

    let hasRuntimeAuthHeader = false;
    for (const item of requests.values()) {
      if (item.status && (item.status === 401 || item.status === 403)) continue;
      for (const [hk, hv] of Object.entries(item.headers || {})) {
        if ((/^(authorization|x-csrf-token|x-xsrf-token)$/i.test(hk) || EXTRA_AUTH_HEADER_RE.test(hk)) && hv) {
          hasRuntimeAuthHeader = true;
          break;
        }
      }
      if (hasRuntimeAuthHeader) break;
    }

    const storageEntries = await readBrowserStorageEntries(browser);
    const storageTokens = extractStorageTokens(storageEntries, customTokenKeys);
    const currentStorageSig = Object.entries(storageTokens.extraTokens)
      .map(([k, v]) => `${k}=${v}`)
      .sort()
      .join(';');
    const hasNewStorageToken = Boolean(currentStorageSig && currentStorageSig !== initialStorageSig);

    if (hasNewAuthCookie || hasRuntimeAuthHeader || hasNewStorageToken || (sawAuthTransition && cookies.length > 0)) {
      await new Promise((r) => setTimeout(r, settleMs));
      // Re-verify the page didn't immediately redirect back to IdP/login during settle
      const settledUrl = await browser.evaluate('window.location.href').catch(() => '');
      if (isAuthTransitionUrl(settledUrl, origin)) {
        sawAuthTransition = true;
        continue;
      }
      return true;
    }
    await new Promise((r) => setTimeout(r, pollMs));
  }
  return false;
}

function parseRuntimePostBody(postData, rawContentType = '') {
  const ct = String(rawContentType || '').toLowerCase();
  const bodyParams = {};
  let operationName = '';
  let graphqlType = '';
  let graphqlQuery = '';
  let detectedContentType = '';

  if (!postData) {
    if (ct.includes('multipart/form-data')) detectedContentType = 'multipart/form-data';
    else if (ct.includes('application/x-www-form-urlencoded')) detectedContentType = 'application/x-www-form-urlencoded';
    return { bodyParams, operationName, graphqlType, graphqlQuery, contentType: detectedContentType };
  }

  if (ct.includes('multipart/form-data') || /Content-Disposition:\s*form-data/i.test(postData)) {
    detectedContentType = 'multipart/form-data';
    for (const m of postData.matchAll(/Content-Disposition:\s*form-data;\s*name="([^"]+)"(?:;\s*filename="([^"]+)")?/gi)) {
      const fieldName = m[1];
      const isFile = Boolean(m[2]);
      bodyParams[fieldName] = { type: isFile ? 'file' : 'string', required: false };
    }
    return { bodyParams, operationName, graphqlType, graphqlQuery, contentType: detectedContentType };
  }

  if (ct.includes('application/x-www-form-urlencoded') || (!postData.trim().startsWith('{') && /^[^=&\s]+=[^&]*(?:&[^=&\s]+=[^&]*)*$/.test(postData.trim()))) {
    detectedContentType = 'application/x-www-form-urlencoded';
    try {
      const sp = new URLSearchParams(postData);
      for (const [k, v] of sp.entries()) {
        bodyParams[k] = { type: 'string', required: false, example: v };
      }
    } catch {
      // ignore malformed
    }
    return { bodyParams, operationName, graphqlType, graphqlQuery, contentType: detectedContentType };
  }

  try {
    const bodyObj = JSON.parse(postData);
    detectedContentType = 'application/json';
    if (bodyObj && typeof bodyObj === 'object' && !Array.isArray(bodyObj)) {
      if (bodyObj.operationName || bodyObj.query) {
        operationName = String(bodyObj.operationName || '');
        graphqlQuery = String(bodyObj.query || '');
        graphqlType = /^\s*mutation\b/i.test(graphqlQuery) ? 'mutation' : 'query';
        if (bodyObj.variables && typeof bodyObj.variables === 'object') {
          for (const [vk, vv] of Object.entries(bodyObj.variables)) {
            bodyParams[vk] = { type: typeof vv, required: false, example: vv };
          }
        }
      } else {
        for (const [bk, bv] of Object.entries(bodyObj)) {
          bodyParams[bk] = { type: typeof bv, required: false, example: bv };
        }
      }
    }
  } catch {
    // non-JSON
  }

  return { bodyParams, operationName, graphqlType, graphqlQuery, contentType: detectedContentType };
}

const LOWCODE_STATIC_EXT_RE =
  /\.(css|scss|less|js|mjs|cjs|png|jpe?g|svg|gif|webp|woff2?|ttf|eot|ico|html?|map|mp4|mp3|pdf|wasm|md|txt|xml)$/i;

function extractPlainObjectFields(obj) {
  const out = {};
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return out;
  for (const [k, v] of Object.entries(obj)) {
    if (!k || k.length > 64) continue;
    const isExpr = typeof v === 'object' && v !== null && v.type === 'JSExpression';
    out[k] = {
      type: isExpr ? 'string' : v === null ? 'string' : Array.isArray(v) ? 'array' : typeof v,
      required: false,
      example: !isExpr && (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') ? v : undefined
    };
  }
  return out;
}

function normalizeLowcodeUri(raw) {
  const s = String(raw || '').trim();
  if (!s || s.length < 2 || s.length > 260) return null;

  const dynLeading = s.match(/^(?:\/?(?:\{\{[^}]+\}\}|\$\{[^}]+\}))(\/[a-zA-Z0-9_.:/{}$-]+(?:\?.*)?)$/);
  if (dynLeading) {
    const tail = dynLeading[1].replace(/(?:\{\{\s*([^}]+)\s*\}\}|\$\{\s*([^}]+)\s*\})/g, (_, a, b) => {
      const token = String(a || b || 'param').split(/[.[\]\s]+/).filter(Boolean).pop() || 'param';
      return `:${token.replace(/[^a-zA-Z0-9_]/g, '') || 'param'}`;
    });
    if (LOWCODE_STATIC_EXT_RE.test(tail.split('?')[0])) return null;
    return { dynamicPrefix: true, prefixTemplate: '/:param0', rawPath: tail, pathTemplate: `/:param0${tail}` };
  }

  const normalized = s.replace(/(?:\{\{\s*([^}]+)\s*\}\}|\$\{\s*([^}]+)\s*\})/g, (_, a, b) => {
    const token = String(a || b || 'param').split(/[.[\]\s]+/).filter(Boolean).pop() || 'param';
    return `:${token.replace(/[^a-zA-Z0-9_]/g, '') || 'param'}`;
  });
  const noQs = normalized.split('?')[0];
  if (LOWCODE_STATIC_EXT_RE.test(noQs)) return null;
  if (/^https?:\/\//i.test(normalized)) {
    const pathOnly = noQs.replace(/^https?:\/\/[^/]+/i, '');
    if (!pathOnly || pathOnly === '/') return null;
    return { dynamicPrefix: false, url: normalized };
  }
  if (!normalized.startsWith('/') || normalized === '/' || normalized.startsWith('//')) return null;
  if (!/^\/[a-zA-Z0-9_.:/-]+(\?.*)?$/.test(normalized) || !/[a-zA-Z]/.test(noQs)) return null;
  return { dynamicPrefix: false, url: normalized };
}

/**
 * Extract declarative API endpoints from Alibaba Lowcode Engine / enterprise lowcode page-schema
 * JSON payloads (`dataSource.list[].options.uri` / `url`, including JSON-stringified `schema`/`content`).
 */
export function extractLowcodeDataSourceCandidates(payload, sourcePathname = '') {
  const candidates = [];
  const unresolved = [];
  if (!payload || typeof payload !== 'object') return { candidates, unresolved };

  const schemaRoots = [];
  const tryPushRoot = (obj) => {
    if (!obj) return;
    if (typeof obj === 'string') {
      if (obj.length > 20 && obj.length <= 2 * 1024 * 1024 && obj.includes('dataSource') && obj.trim().startsWith('{')) {
        try {
          const parsed = JSON.parse(obj);
          if (parsed && typeof parsed === 'object') schemaRoots.push(parsed);
        } catch {
          // ignore non-JSON string
        }
      }
      return;
    }
    if (typeof obj === 'object' && !Array.isArray(obj)) {
      schemaRoots.push(obj);
    }
  };

  tryPushRoot(payload);
  tryPushRoot(payload.data);
  tryPushRoot(payload.schema);
  tryPushRoot(payload.content);
  tryPushRoot(payload.pageSchema);
  if (payload.data && typeof payload.data === 'object') {
    tryPushRoot(payload.data.schema);
    tryPushRoot(payload.data.content);
    tryPushRoot(payload.data.pageSchema);
    tryPushRoot(payload.data.config);
  }

  const seenLists = new Set();
  const seenKeys = new Set();
  const sourceFile = `lowcode-schema:${String(sourcePathname || '').replace(/^\/+/, '') || 'page-schema'}`;

  for (const root of schemaRoots) {
    const list = root?.dataSource?.list;
    if (!Array.isArray(list) || list.length === 0 || seenLists.has(list)) continue;
    seenLists.add(list);

    for (const item of list.slice(0, 200)) {
      if (!item || typeof item !== 'object') continue;
      const opts = item.options && typeof item.options === 'object' ? item.options : item;
      const rawUri =
        typeof opts.uri === 'string'
          ? opts.uri
          : typeof opts.url === 'string'
            ? opts.url
            : typeof opts.path === 'string'
              ? opts.path
              : '';
      if (!rawUri) continue;

      const hasLowcodeSignal =
        /^(fetch|jsonp|http|request|ajax|axios)$/i.test(String(item.type || '')) ||
        typeof opts.method === 'string' ||
        opts.params !== undefined ||
        opts.data !== undefined ||
        opts.isInit !== undefined ||
        item.isInit !== undefined;
      if (!hasLowcodeSignal) continue;

      const norm = normalizeLowcodeUri(rawUri);
      if (!norm) continue;

      const rawMethod = String(opts.method || (opts.data || opts.body ? 'POST' : 'GET')).trim().toUpperCase();
      const method = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/.test(rawMethod) ? rawMethod : 'GET';
      const isBodyMethod = method === 'POST' || method === 'PUT' || method === 'PATCH';
      const rawParamsObj = extractPlainObjectFields(opts.params);
      const rawBodyObj = extractPlainObjectFields(opts.data || opts.body);
      const queryParams = isBodyMethod && Object.keys(rawBodyObj).length === 0 ? {} : rawParamsObj;
      const bodyParams = isBodyMethod
        ? Object.keys(rawBodyObj).length > 0
          ? rawBodyObj
          : rawParamsObj
        : {};
      const symbolName = typeof item.id === 'string' ? item.id.slice(0, 64) : '';
      const dedupeKey = `${method}|${norm.dynamicPrefix ? norm.pathTemplate : norm.url}|${symbolName}`;
      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);

      if (norm.dynamicPrefix) {
        unresolved.push({
          method,
          methodExplicit: Boolean(opts.method),
          rawPath: norm.rawPath,
          pathTemplate: norm.pathTemplate,
          prefixTemplate: norm.prefixTemplate,
          unresolvedPrefix: true,
          reason: `Dynamic prefix in lowcode dataSource "${symbolName || 'unnamed'}" could not be statically resolved`,
          symbolName,
          queryParams,
          bodyParams,
          evidence: ['bundle'],
          extractionKind: 'object-literal',
          schemaSources: Object.keys(queryParams).length > 0 || Object.keys(bodyParams).length > 0 ? ['bundle-callsite'] : [],
          sourceFile
        });
      } else {
        candidates.push({
          method,
          methodExplicit: Boolean(opts.method),
          url: norm.url,
          symbolName,
          queryParams,
          bodyParams,
          evidence: ['bundle'],
          extractionKind: 'object-literal',
          schemaSources: Object.keys(queryParams).length > 0 || Object.keys(bodyParams).length > 0 ? ['bundle-callsite'] : [],
          sourceFile
        });
      }
    }
  }

  return { candidates, unresolved };
}

function getHeaderCaseInsensitive(headers, name) {
  if (!headers || typeof headers !== 'object') return '';
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target && v !== undefined && v !== null) return String(v);
  }
  return '';
}

function buildCookieHeaderForUrl(cookies, urlStr) {
  if (!Array.isArray(cookies) || cookies.length === 0) return '';
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    return '';
  }
  const host = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname || '/';
  const matched = [];
  for (const c of cookies) {
    if (!c?.name) continue;
    const dom = String(c.domain || '').toLowerCase().replace(/^\./, '');
    const domainOk = !dom || host === dom || host.endsWith(`.${dom}`);
    const pathOk = !c.path || pathname.startsWith(c.path);
    if (domainOk && pathOk) {
      matched.push(`${c.name}=${c.value}`);
    }
  }
  return matched.join('; ');
}

/**
 * Capture live XHR/Fetch network traffic + authenticated session cookies/CSRF/storage tokens via CDP.
 * Supports:
 * - Headless scripted capture (default)
 * - Interactive headed login (--headed: handles multi-hop SSO/OAuth/MFA without premature close)
 * - Attach to existing logged-in Chrome (--attachPort 9222) with automatic page-level fallback on disconnect
 * - Cross-origin sibling API gateways (admin.corp.com -> api.corp.com + declared apiBaseUrls)
 * - Micro-frontend Fetch-loaded JS bundles (e.g. qiankun `umi.js`) & Lowcode `page-schema` dataSource harvesting
 */
export async function captureSessionViaCdp(targetUrl, options = {}) {
  const origin = new URL(targetUrl).origin;
  const allowedApiOrigins = [
    ...new Set(
      (options.apiBaseUrls || [])
        .map((u) => {
          try {
            return /^https?:\/\//i.test(String(u)) ? new URL(String(u)).origin : '';
          } catch {
            return '';
          }
        })
        .filter(Boolean)
    )
  ];
  const customTokenKeys = Array.isArray(options.tokenKeys) ? options.tokenKeys : [];
  const staticAuthHeaders = Array.isArray(options.staticAuthHeaders) ? options.staticAuthHeaders : [];

  let browser = options.attachPort
    ? await attachCdpBrowser({
        port: Number(options.attachPort),
        targetUrlMatch: origin,
        forcePageLevel: Boolean(options.forcePageLevel)
      })
    : await launchCdpBrowser({ headed: Boolean(options.headed), executablePath: options.executablePath });

  const SIGNING_HEADER_RE = /^(x-sign|x-signature|signature|sign|x-nonce|x-timestamp|x-encrypt|x-sm4|x-hmac)$/i;
  const API_LIKE_PATH_RE = /\/(api|gateway|graphql|gql|trpc|rpc|rest|v\d+|[a-z0-9_-]+-proxy)(\/|$)/i;
  const SCRIPT_URL_EXT_RE = /\.(?:m?js|cjs)(?:\?|$)/i;
  const STATIC_NON_SCRIPT_EXT_RE =
    /\.(?:css|scss|less|png|jpg|jpeg|gif|svg|ico|webp|woff2?|ttf|eot|map|mp4|mp3|wasm)(?:\?|$)/i;
  const NON_API_MIME_RE = /^(?:text\/html|text\/css|image\/|font\/|audio\/|video\/)/i;
  const JS_MIME_RE = /(?:javascript|ecmascript)/i;
  const MAX_CDP_BODY_BYTES = options.maxCdpBodyBytes ?? 2 * 1024 * 1024;
  const MAX_RUNTIME_SCRIPT_BYTES = options.maxRuntimeScriptBytes ?? 8 * 1024 * 1024;

  const harvestRuntimeScripts = options.harvestRuntimeScripts !== false;
  const maxRuntimeScripts = options.maxRuntimeScripts ?? 40;
  const onTrafficEvent = typeof options.onTrafficEvent === 'function' ? options.onTrafficEvent : null;

  const requests = new Map();
  const runtimeScripts = new Map();
  const seenScriptUrls = new Set();
  const pendingBodyFetches = [];
  const scriptStats = {
    discovered: 0,
    parsed: 0,
    withEndpoints: 0,
    zeroEndpoints: 0,
    skippedSize: 0,
    skippedVendor: 0,
    fetchFailed: 0
  };

  let closingIntentionally = false;
  let didFallbackReconnect = false;
  let reconnectPromise = null;
  let fatalDisconnectError = null;
  let abortWaiters = [];

  const notifyDisconnectAbort = () => {
    for (const wake of abortWaiters) wake();
    abortWaiters = [];
  };

  const sleepOrAbort = (ms) =>
    new Promise((resolve) => {
      if (fatalDisconnectError || ms <= 0) {
        resolve();
        return;
      }
      const wake = () => {
        clearTimeout(t);
        resolve();
      };
      const t = setTimeout(() => {
        const idx = abortWaiters.indexOf(wake);
        if (idx !== -1) abortWaiters.splice(idx, 1);
        resolve();
      }, ms);
      abortWaiters.push(wake);
    });

  const registerRuntimeScript = (key, urlStr, requestId, sid) => {
    if (!harvestRuntimeScripts) return false;
    if (seenScriptUrls.has(urlStr)) return true;
    try {
      const u = new URL(urlStr);
      if (BLOCKED_TELEMETRY_HOSTS.test(u.hostname)) return true;
      if (isVendorFilename(u.pathname)) {
        scriptStats.skippedVendor += 1;
        return true;
      }
      if (runtimeScripts.size >= maxRuntimeScripts) return true;
      seenScriptUrls.add(urlStr);
      scriptStats.discovered += 1;
      runtimeScripts.set(key, {
        requestId,
        sid,
        url: urlStr,
        pathname: u.pathname,
        needsDirectFetch: false,
        skippedSize: false
      });
      return true;
    } catch {
      return false;
    }
  };

  const wireBrowserCapture = (activeBrowser) => {
    const isTrackedSession = (sid) => {
      if (!activeBrowser.sessionId) return true; // attached tab + its auto-attached iframes
      if (!sid || sid === activeBrowser.sessionId) return true;
      return Boolean(activeBrowser.attachedSessions?.has(sid));
    };

    activeBrowser.cdp.onClose((info) => {
      if (closingIntentionally || info?.intentional) return;
      // Ignore close from an old browser instance after fallback replacement
      if (activeBrowser !== browser) return;

      const msg = `CDP WebSocket closed unexpectedly (code=${info?.code ?? 1006}${info?.reason ? `, reason=${info.reason}` : ''}, browserLevel=${Boolean(activeBrowser.browserLevel)})`;
      process.stderr.write(`[webgraft] WARNING: ${msg}\n`);

      if (options.attachPort && activeBrowser.browserLevel && !didFallbackReconnect) {
        didFallbackReconnect = true;
        reconnectPromise = attachCdpBrowser({
          port: Number(options.attachPort),
          targetUrlMatch: origin,
          forcePageLevel: true
        })
          .then((fallbackBrowser) => {
            if (closingIntentionally) {
              fallbackBrowser.close().catch(() => {});
              return;
            }
            browser = fallbackBrowser;
            wireBrowserCapture(fallbackBrowser);
            process.stderr.write('[webgraft] Reconnected via page-level CDP WebSocket fallback; continuing capture...\n');
          })
          .catch((err) => {
            fatalDisconnectError = new Error(`${msg}; page-level fallback reconnect failed: ${err.message}`);
            notifyDisconnectAbort();
          })
          .finally(() => {
            reconnectPromise = null;
          });
        return;
      }

      fatalDisconnectError = new Error(msg);
      notifyDisconnectAbort();
    });

    activeBrowser.cdp.on('Network.requestWillBeSent', (params, sid) => {
      if (!isTrackedSession(sid)) return;
      const req = params.request || {};
      const urlStr = String(req.url || '');
      if (!/^https?:\/\//i.test(urlStr)) return;
      const key = `${sid || 'root'}:${params.requestId}`;
      const effectiveSid = sid || activeBrowser.sessionId;

      const isExplicitApiType = params.type === 'Fetch' || params.type === 'XHR';
      // Route both <script> tags AND micro-frontend Fetch/XHR JS bundles (e.g. qiankun umi.js, dynamic lowcode-assets.js) to AST harvesting!
      if (params.type === 'Script' || (isExplicitApiType && SCRIPT_URL_EXT_RE.test(urlStr))) {
        registerRuntimeScript(key, urlStr, params.requestId, effectiveSid);
        return;
      }

      // Never treat Fetch-loaded CSS/fonts/images/maps (e.g. qiankun import-html-entry umi.css) as API traffic
      if (isExplicitApiType && STATIC_NON_SCRIPT_EXT_RE.test(urlStr)) {
        return;
      }

      const isPossibleUntypedApi =
        (!params.type || params.type === 'Other') &&
        !STATIC_NON_SCRIPT_EXT_RE.test(urlStr) &&
        !/\.pdf(?:\?|$)/i.test(urlStr) &&
        !SCRIPT_URL_EXT_RE.test(urlStr) &&
        API_LIKE_PATH_RE.test(urlStr);
      if (!isExplicitApiType && !isPossibleUntypedApi) return;

      requests.set(key, {
        requestId: params.requestId,
        sid: effectiveSid,
        url: urlStr,
        method: (req.method || 'GET').toUpperCase(),
        headers: req.headers || {},
        postData: req.postData || '',
        untypedCandidate: !isExplicitApiType,
        skipBody: false,
        isNonApiResponse: false,
        contentLength: 0
      });
    });

    activeBrowser.cdp.on('Network.responseReceived', (params, sid) => {
      if (!isTrackedSession(sid)) return;
      const key = `${sid || 'root'}:${params.requestId}`;
      const respHeaders = params.response?.headers || {};
      const respCt = (getHeaderCaseInsensitive(respHeaders, 'content-type') || params.response?.mimeType || '')
        .split(';')[0]
        .trim()
        .toLowerCase();
      const respLen = Number(getHeaderCaseInsensitive(respHeaders, 'content-length') || 0) || 0;

      const rec = requests.get(key);
      if (rec) {
        rec.status = params.response?.status;
        rec.responseHeaders = respHeaders;
        rec.contentLength = respLen;
        rec.mimeType = respCt;

        // Dynamically fetched JS bundle without a .js URL suffix -> promote into runtimeScripts!
        if (JS_MIME_RE.test(respCt)) {
          requests.delete(key);
          if (!rec.status || rec.status < 400) {
            registerRuntimeScript(key, rec.url, rec.requestId, rec.sid);
            const promoted = runtimeScripts.get(key);
            if (promoted) {
              promoted.status = rec.status;
              promoted.mimeType = respCt;
              promoted.contentLength = respLen;
            }
          }
          return;
        }

        // Exclude HTML sub-app shells (e.g. qiankun GET /space-proxy/) and static non-API assets from API traffic
        if (NON_API_MIME_RE.test(respCt)) {
          rec.skipBody = true;
          rec.isNonApiResponse = true;
          return;
        }

        if (onTrafficEvent) {
          try {
            const u = new URL(rec.url);
            if (isAllowedApiOrigin(u.origin, origin, { allowedApiOrigins, allowCrossOrigin: Boolean(options.allowCrossOrigin) })) {
              onTrafficEvent({ kind: 'api', method: rec.method, url: rec.url, pathname: u.pathname, status: rec.status });
            }
          } catch {
            // ignore
          }
        }
        return;
      }

      const scriptRec = runtimeScripts.get(key);
      if (scriptRec) {
        scriptRec.status = params.response?.status;
        scriptRec.mimeType = respCt;
        scriptRec.contentLength = respLen;
      }
    });

    activeBrowser.cdp.on('Network.loadingFinished', (params, sid) => {
      if (!isTrackedSession(sid)) return;
      const key = `${sid || 'root'}:${params.requestId}`;
      const encodedLen = Number(params.encodedDataLength || 0) || 0;

      const rec = requests.get(key);
      if (rec) {
        if (rec.skipBody || rec.isNonApiResponse) return;
        const estBytes = Math.max(rec.contentLength || 0, encodedLen);
        if (estBytes > MAX_CDP_BODY_BYTES) return;
        const p = activeBrowser.cdp
          .send('Network.getResponseBody', { requestId: params.requestId }, rec.sid)
          .then((bodyRes) => {
            rec.responseBody = bodyRes.base64Encoded
              ? Buffer.from(bodyRes.body, 'base64').toString('utf8')
              : bodyRes.body;
          })
          .catch(() => {});
        pendingBodyFetches.push(p);
        return;
      }

      const scriptRec = runtimeScripts.get(key);
      if (scriptRec && (!scriptRec.status || scriptRec.status < 400)) {
        const estBytes = Math.max(scriptRec.contentLength || 0, encodedLen);
        if (estBytes > MAX_RUNTIME_SCRIPT_BYTES) {
          scriptRec.skippedSize = true;
          scriptStats.skippedSize += 1;
          return;
        }
        // Large micro-frontend bundles (2MB..8MB, e.g. umi.js) are fetched directly via Node fetch() post-capture
        // to avoid stressing the CDP WebSocket with huge base64/JSON frames.
        if (estBytes > MAX_CDP_BODY_BYTES) {
          scriptRec.needsDirectFetch = true;
          return;
        }
        const p = activeBrowser.cdp
          .send('Network.getResponseBody', { requestId: params.requestId }, scriptRec.sid)
          .then((bodyRes) => {
            const src = bodyRes.base64Encoded
              ? Buffer.from(bodyRes.body, 'base64').toString('utf8')
              : bodyRes.body;
            if (typeof src === 'string' && src.length > 0) {
              const byteLen = Buffer.byteLength(src, 'utf8');
              if (byteLen <= MAX_RUNTIME_SCRIPT_BYTES) {
                scriptRec.body = src;
              } else {
                scriptRec.skippedSize = true;
                scriptStats.skippedSize += 1;
              }
            }
          })
          .catch(() => {
            scriptRec.needsDirectFetch = true;
          });
        pendingBodyFetches.push(p);
      }
    });
  };

  wireBrowserCapture(browser);

  try {
    if (!options.attachPort) {
      await browser.navigate(targetUrl);
    }

    const initialCookies = await browser.getCookies([origin]).catch(() => []);
    const initialCookieSig = initialCookies.map((c) => `${c.name}=${c.value}`).sort().join(';');
    const initialStorageEntries = await readBrowserStorageEntries(browser);
    const initialStorageTokens = extractStorageTokens(initialStorageEntries, customTokenKeys);
    const initialStorageSig = Object.entries(initialStorageTokens.extraTokens)
      .map(([k, v]) => `${k}=${v}`)
      .sort()
      .join(';');

    if (typeof options.interact === 'function') {
      if (options.autoDetectAuth) {
        await Promise.all([
          options.interact(browser),
          waitForAutoAuth({
            browser,
            origin,
            requests,
            initialCookieSig,
            initialStorageSig,
            customTokenKeys,
            timeoutMs: options.waitMs ?? 15000,
            settleMs: options.settleMs ?? 400
          })
        ]);
      } else {
        await options.interact(browser);
      }
    } else if (options.interactiveWait && !options.waitMs) {
      if (process.stdin.isTTY) {
        await waitForEnter('\n[webgraft] Browse business pages in Chrome (all tabs & iframes are monitored), then press ENTER to merge into IR...\n');
      } else {
        await sleepOrAbort(15000);
      }
    } else if (options.autoDetectAuth) {
      await waitForAutoAuth({
        browser,
        origin,
        requests,
        initialCookieSig,
        initialStorageSig,
        customTokenKeys,
        timeoutMs: options.waitMs ?? 90000,
        settleMs: options.settleMs ?? 450
      });
    } else if (options.headed) {
      if (process.stdin.isTTY) {
        await waitForEnter('\n[webgraft] Log in and click a few views in the Chrome window, then press ENTER to capture...\n');
      } else {
        await sleepOrAbort(options.waitMs ?? 15000);
      }
    } else if (options.attachPort && options.waitMs) {
      await sleepOrAbort(Number(options.waitMs));
    }

    if (reconnectPromise) {
      await reconnectPromise;
    }
    if (fatalDisconnectError) {
      throw fatalDisconnectError;
    }

    await sleepOrAbort(options.settleMs ?? 300);
    if (reconnectPromise) {
      await reconnectPromise;
    }
    if (fatalDisconnectError) {
      throw fatalDisconnectError;
    }
    await Promise.allSettled(pendingBodyFetches);
    if (fatalDisconnectError) {
      throw fatalDisconnectError;
    }

    const traffic = [...requests.values()].filter((item) => {
      if (item.isNonApiResponse) return false;
      if (!item.untypedCandidate) return true;
      const respCt = getHeaderCaseInsensitive(item.responseHeaders, 'content-type') || item.mimeType || '';
      return /json/i.test(String(respCt));
    });

    const observedApiOrigins = new Set([origin, ...allowedApiOrigins]);
    for (const item of traffic) {
      try {
        const u = new URL(item.url);
        if (isAllowedApiOrigin(u.origin, origin, { allowedApiOrigins, allowCrossOrigin: Boolean(options.allowCrossOrigin) })) {
          observedApiOrigins.add(u.origin);
        }
      } catch {
        // ignore
      }
    }

    const cookies = await browser.getCookies([...observedApiOrigins]).catch(() => browser.getCookies([origin]).catch(() => []));
    const finalStorageEntries = await readBrowserStorageEntries(browser);
    const storageTokens = extractStorageTokens(finalStorageEntries, customTokenKeys);
    if (fatalDisconnectError) {
      throw fatalDisconnectError;
    }

    let csrfHeaderName = '';
    let csrfToken = '';
    let bearerToken = '';
    const extraHeaders = {};
    let principal = null;
    const runtimeCandidates = [];
    const runtimeScriptCandidates = [];
    const runtimeScriptUnresolved = [];
    const runtimeScriptPrefixHints = [];
    const runtimeScriptBaseUrls = new Set();

    for (const item of traffic) {
      let parsedUrl;
      try {
        parsedUrl = new URL(item.url);
      } catch {
        continue;
      }
      if (!isAllowedApiOrigin(parsedUrl.origin, origin, { allowedApiOrigins, allowCrossOrigin: Boolean(options.allowCrossOrigin) })) {
        continue;
      }

      let rawContentType = '';
      const signingHeaders = [];
      for (const [hk, hv] of Object.entries(item.headers || {})) {
        const lower = hk.toLowerCase();
        if (lower === 'content-type' && hv) rawContentType = String(hv);
        if (SIGNING_HEADER_RE.test(lower) && hv) signingHeaders.push(lower);
        if ((lower === 'x-csrf-token' || lower === 'x-xsrf-token') && hv) {
          csrfHeaderName = lower;
          csrfToken = String(hv);
        } else if (lower === 'authorization' && hv) {
          const val = String(hv).trim();
          if (/^Bearer\s+/i.test(val)) {
            bearerToken = val.replace(/^Bearer\s+/i, '').trim();
          } else {
            extraHeaders.authorization = val;
          }
        } else if (EXTRA_AUTH_HEADER_RE.test(lower) && hv) {
          extraHeaders[lower] = String(hv);
        }
      }

      const rawRespContentType = (getHeaderCaseInsensitive(item.responseHeaders, 'content-type') || item.mimeType || '')
        .split(';')[0]
        .trim()
        .toLowerCase();

      let parsedResp = null;
      if (item.responseBody) {
        try {
          parsedResp = JSON.parse(item.responseBody);
          if (parsedResp?.csrfToken && !csrfToken) {
            csrfHeaderName = csrfHeaderName || 'x-csrf-token';
            csrfToken = String(parsedResp.csrfToken);
          }
          const foundPrincipal = extractPrincipalFromPayload(parsedUrl.pathname, parsedResp);
          if (foundPrincipal) {
            principal = mergePrincipals(principal, foundPrincipal);
          }
          // Harvest declarative APIs from lowcode page-schema dataSource.list responses
          const lowcodeExtracted = extractLowcodeDataSourceCandidates(parsedResp, parsedUrl.pathname);
          if (lowcodeExtracted.candidates.length > 0 || lowcodeExtracted.unresolved.length > 0) {
            runtimeScriptCandidates.push(...lowcodeExtracted.candidates);
            runtimeScriptUnresolved.push(...lowcodeExtracted.unresolved);
            if (onTrafficEvent) {
              onTrafficEvent({
                kind: 'lowcode-schema',
                pathname: parsedUrl.pathname,
                extracted: lowcodeExtracted.candidates.length,
                unresolved: lowcodeExtracted.unresolved.length
              });
            }
          }
        } catch {
          // non-json
        }
      }

      const queryParams = {};
      for (const [k, v] of parsedUrl.searchParams.entries()) {
        queryParams[k] = { type: 'string', required: false, example: v };
      }

      const parsedBody = parseRuntimePostBody(item.postData, rawContentType);
      const effectiveContentType =
        parsedBody.contentType ||
        (rawContentType ? rawContentType.split(';')[0].trim().toLowerCase() : '');

      const hasCsrfHeader = Object.keys(item.headers || {}).some((h) =>
        /^(x-csrf-token|x-xsrf-token)$/i.test(h)
      );

      runtimeCandidates.push({
        method: item.method,
        url: parsedUrl.pathname,
        origin: parsedUrl.origin !== origin ? parsedUrl.origin : undefined,
        contentType: effectiveContentType || undefined,
        responseContentType: rawRespContentType || undefined,
        signingHeaders: signingHeaders.length > 0 ? [...new Set(signingHeaders)] : undefined,
        requiresBrowserContext: signingHeaders.length > 0 ? true : undefined,
        operationName: parsedBody.operationName,
        graphqlType: parsedBody.graphqlType,
        graphqlQuery: parsedBody.graphqlQuery,
        queryParams,
        bodyParams: parsedBody.bodyParams,
        requiresCsrf: hasCsrfHeader,
        evidence: ['runtime'],
        sampleResponse:
          parsedResp && typeof parsedResp === 'object'
            ? { status: item.status, keys: Object.keys(parsedResp).slice(0, 8) }
            : undefined
      });
    }

    // Fallback to browser localStorage/sessionStorage tokens when XHR headers didn't expose them yet
    if (!bearerToken && storageTokens.bearerToken) {
      const customHeaderHint = staticAuthHeaders.find((h) => EXTRA_AUTH_HEADER_RE.test(String(h || '')));
      if (customHeaderHint && !extraHeaders[customHeaderHint.toLowerCase()]) {
        extraHeaders[customHeaderHint.toLowerCase()] = storageTokens.bearerToken;
      } else {
        bearerToken = storageTokens.bearerToken;
      }
    }

    // Harvest dynamically loaded non-vendor JS scripts (catches lazy lowcode-assets & micro-frontend sub-app bundles!)
    // Also inspect Resource Timing + document.scripts for scripts loaded from memory cache or before attach().
    if (harvestRuntimeScripts && runtimeScripts.size < maxRuntimeScripts) {
      const cachedScriptUrls = await browser
        .evaluate(`(() => {
          const urls = new Set();
          try {
            for (const e of performance.getEntriesByType('resource') || []) {
              if (e?.name && (e.initiatorType === 'script' || /\\.m?js(\\?|$)/i.test(e.name))) urls.add(e.name);
            }
          } catch {}
          try {
            for (const s of document.scripts || []) {
              if (s?.src) urls.add(s.src);
            }
          } catch {}
          return [...urls].slice(0, 80);
        })()`)
        .catch(() => []);

      for (const rawUrl of Array.isArray(cachedScriptUrls) ? cachedScriptUrls : []) {
        if (runtimeScripts.size >= maxRuntimeScripts) break;
        const urlStr = String(rawUrl || '');
        if (!/^https?:\/\//i.test(urlStr)) continue;
        let alreadyKnown = false;
        for (const existing of runtimeScripts.values()) {
          if (existing.url === urlStr) {
            alreadyKnown = true;
            break;
          }
        }
        if (alreadyKnown) continue;
        try {
          const u = new URL(urlStr);
          if (BLOCKED_TELEMETRY_HOSTS.test(u.hostname)) continue;
          if (isVendorFilename(u.pathname)) {
            scriptStats.skippedVendor += 1;
            continue;
          }
          seenScriptUrls.add(urlStr);
          scriptStats.discovered += 1;
          runtimeScripts.set(`cached:${urlStr}`, {
            url: urlStr,
            pathname: u.pathname,
            needsDirectFetch: true,
            skippedSize: false
          });
        } catch {
          // ignore
        }
      }
    }

    // Direct Node fetch() for large micro-frontend bundles (2MB..8MB, e.g. qiankun umi.js) and cached/evicted scripts.
    // Never sends portal cookies/tokens to third-party origins; falls back to per-URL page fetch only for <=2MB scripts.
    if (harvestRuntimeScripts && runtimeScripts.size > 0) {
      const scriptsToFetch = [...runtimeScripts.values()].filter(
        (s) => !s.body && !s.skippedSize && s.needsDirectFetch && (!s.status || s.status < 400)
      );

      const fetchSingleScript = async (sRec) => {
        let parsedScript;
        try {
          parsedScript = new URL(sRec.url);
        } catch {
          return;
        }
        const headers = {
          'user-agent': 'webgraft/0.5 (+authorized-analyzer)',
          referer: `${origin}/`
        };
        if (isAllowedApiOrigin(parsedScript.origin, origin, { allowedApiOrigins, allowCrossOrigin: false })) {
          const cookieHeader = buildCookieHeaderForUrl(cookies, sRec.url);
          if (cookieHeader) headers.cookie = cookieHeader;
          if (bearerToken) headers.authorization = `Bearer ${bearerToken}`;
          for (const [hk, hv] of Object.entries(extraHeaders)) {
            if (hv) headers[hk] = hv;
          }
        }
        try {
          const res = await fetch(sRec.url, { headers, signal: AbortSignal.timeout(8000) });
          if (res.ok) {
            const cl = Number(res.headers.get('content-length') || 0) || 0;
            if (cl > MAX_RUNTIME_SCRIPT_BYTES) {
              sRec.skippedSize = true;
              scriptStats.skippedSize += 1;
              return;
            }
            const text = await res.text();
            const byteLen = Buffer.byteLength(text, 'utf8');
            if (byteLen > MAX_RUNTIME_SCRIPT_BYTES) {
              sRec.skippedSize = true;
              scriptStats.skippedSize += 1;
              return;
            }
            if (byteLen > 0) {
              sRec.body = text;
              return;
            }
          }
        } catch {
          // Fall back to in-page fetch for intranet custom TLS / proxy scenarios (capped at MAX_CDP_BODY_BYTES)
        }

        if (!browser.cdp?.closed) {
          try {
            const text = await browser.evaluate(`(async () => {
              try {
                const res = await fetch(${JSON.stringify(sRec.url)}, { credentials: 'include' });
                if (!res.ok) return '';
                const t = await res.text();
                return t && t.length <= ${MAX_CDP_BODY_BYTES} ? t : '';
              } catch { return ''; }
            })()`);
            if (typeof text === 'string' && text.length > 0) {
              sRec.body = text;
              return;
            }
          } catch {
            // ignore
          }
        }
        scriptStats.fetchFailed += 1;
      };

      const fetchConcurrency = 6;
      for (let i = 0; i < scriptsToFetch.length; i += fetchConcurrency) {
        await Promise.all(scriptsToFetch.slice(i, i + fetchConcurrency).map(fetchSingleScript));
      }
    }

    let runtimeScriptCount = 0;
    if (harvestRuntimeScripts && runtimeScripts.size > 0) {
      const processedScriptUrls = new Set();
      for (const sRec of runtimeScripts.values()) {
        if (!sRec.body || processedScriptUrls.has(sRec.url)) continue;
        processedScriptUrls.add(sRec.url);
        const shortName = `runtime-script:${sRec.pathname.replace(/^\/+/, '') || 'chunk.js'}`;
        try {
          const ext = extractFromCode(sRec.body, shortName, { evidenceTag: 'bundle' });
          runtimeScriptCount += 1;
          scriptStats.parsed += 1;
          runtimeScriptCandidates.push(...ext.capabilities);
          runtimeScriptUnresolved.push(...(ext.unresolved || []));
          for (const ph of ext.prefixHints || []) runtimeScriptPrefixHints.push({ ...ph, sourceFile: shortName });
          for (const b of ext.baseUrls || []) runtimeScriptBaseUrls.add(b);
          const foundCount = ext.capabilities.length + (ext.unresolved || []).length;
          if (foundCount > 0) {
            scriptStats.withEndpoints += 1;
          } else {
            scriptStats.zeroEndpoints += 1;
          }
          if (onTrafficEvent && foundCount > 0) {
            onTrafficEvent({
              kind: 'script',
              pathname: sRec.pathname,
              extracted: ext.capabilities.length,
              unresolved: (ext.unresolved || []).length
            });
          }
        } catch {
          scriptStats.fetchFailed += 1;
        }
      }
    }

    const extraApiOrigins = [...observedApiOrigins].filter((o) => o !== origin);
    const session = {
      origin,
      apiOrigins: extraApiOrigins.length > 0 ? extraApiOrigins : undefined,
      cookies: cookies.map((c) => ({ name: c.name, value: c.value, domain: c.domain, path: c.path })),
      csrfHeaderName: csrfHeaderName || 'x-csrf-token',
      csrfToken,
      bearerToken,
      storageTokenKeys: storageTokens.tokenKeys.length > 0 ? storageTokens.tokenKeys : undefined,
      extraHeaders: Object.keys(extraHeaders).length > 0 ? extraHeaders : undefined,
      principal: principal || undefined,
      updatedAt: new Date().toISOString()
    };

    return {
      session,
      runtimeCandidates,
      runtimeScriptCandidates,
      runtimeScriptUnresolved,
      runtimeScriptPrefixHints,
      runtimeScriptBaseUrls: [...runtimeScriptBaseUrls],
      runtimeScriptCount,
      runtimeScriptStats: scriptStats,
      trafficCount: traffic.length,
      browserLevel: Boolean(browser.browserLevel),
      reconnected: didFallbackReconnect || undefined
    };
  } finally {
    closingIntentionally = true;
    await browser.close();
  }
}
