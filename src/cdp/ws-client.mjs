import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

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
        const entry = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (entry.timer) clearTimeout(entry.timer);
        if (msg.error) entry.reject(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
        else entry.resolve(msg.result);
      } else if (msg.method) {
        const list = this.listeners.get(msg.method);
        if (list) {
          for (const fn of [...list]) fn(msg.params, msg.sessionId);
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
    for (const entry of this.pending.values()) {
      if (entry.timer) clearTimeout(entry.timer);
      entry.reject(err);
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

  rejectPendingForSession(sessionId, reason = 'target-detached') {
    if (!sessionId) return 0;
    let count = 0;
    for (const [id, entry] of [...this.pending.entries()]) {
      if (entry.sessionId === sessionId) {
        this.pending.delete(id);
        if (entry.timer) clearTimeout(entry.timer);
        entry.reject(new Error(`CDP session ${sessionId} closed before ${entry.method} replied (${reason})`));
        count += 1;
      }
    }
    return count;
  }

  send(method, params = {}, sessionId = undefined, { timeoutMs = 8000 } = {}) {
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
      let timer = null;
      if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
        timer = setTimeout(() => {
          if (!this.pending.has(id)) return;
          this.pending.delete(id);
          reject(new Error(`CDP command timed out after ${timeoutMs}ms: ${method}`));
        }, timeoutMs);
        if (typeof timer.unref === 'function') timer.unref();
      }
      this.pending.set(id, { resolve, reject, sessionId: sessionId || null, method, timer });
      try {
        this.ws.send(JSON.stringify(payload));
      } catch (err) {
        this.pending.delete(id);
        if (timer) clearTimeout(timer);
        this._handleClosed(1006, err?.message || String(err));
        reject(err);
      }
    });
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }

  off(method, fn) {
    const list = this.listeners.get(method);
    if (!list) return;
    const idx = list.indexOf(fn);
    if (idx !== -1) list.splice(idx, 1);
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


export async function connectWebSocket(wsUrl) {
  const ws = await connectRawWebSocket(wsUrl);
  return new CdpConnection(ws);
}
