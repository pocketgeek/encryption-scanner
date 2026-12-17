'use strict';
// What a WebSocket server says first, over ws:// or wss://. Only listens, unless it is given one
// message to send after the upgrade. For servers that greet their clients (hubs.js); VNC over WebSocket has its own code.
const crypto = require('crypto');
const net = require('net');
const tls = require('tls');
const { connect, IO } = require('./tls/conn');
const { hostHeader } = require('./plaintext');

const MAX = 512 * 1024;

function secure(target) {
  return new Promise((resolve, reject) => {
    const servername = target.sni || (target.hostIsName && !net.isIP(target.host) ? target.host : undefined);
    const s = tls.connect({ host: target.ip || target.host, port: target.port, servername, rejectUnauthorized: false, ciphers: 'ALL:@SECLEVEL=0', minVersion: 'TLSv1', ALPNProtocols: ['http/1.1'] });
    s.setTimeout(target.connectTimeout || 5000, () => s.destroy(new Error('timeout')));
    s.once('secureConnect', () => { s.setTimeout(0); s.removeListener('error', reject); resolve(s); });
    s.once('error', reject);
  });
}

/** The text messages at the start of `b`, and the close code if the server closed: { text, close }. */
function readFrames(b) {
  let text = ''; let o = 0; let wasText = false;
  while (o + 2 <= b.length) {
    const op = b[o] & 15; let len = b[o + 1] & 0x7f; let at = o + 2;
    if (b[o + 1] & 0x80) break; // servers do not mask
    if (len === 126) { if (at + 2 > b.length) break; len = b.readUInt16BE(at); at += 2; } else if (len === 127) { if (at + 8 > b.length) break; len = Number(b.readBigUInt64BE(at)); at += 8; }
    if (op === 8) return { text, close: len >= 2 && at + 2 <= b.length ? b.readUInt16BE(at) : 1005 };
    if (op === 1 || op === 2) wasText = op === 1;
    if ((op === 0 || op === 1) && wasText) text += b.toString('utf8', at, Math.min(at + len, b.length));
    o = at + len;
  }
  return { text, close: null };
}

/** A short text message (up to 125 bytes), masked as clients must. */
function textFrame(s) {
  const t = Buffer.from(s); const mask = crypto.randomBytes(4);
  return Buffer.concat([Buffer.from([0x81, 0x80 | t.length]), mask, t.map((x, i) => x ^ mask[i & 3])]);
}

/**
 * Connects to ws(s)://target/path and collects what comes until enough(text), the close or the
 * timeout. `say`: a text to send first, for servers that wait for one. Resolves to { text, close }, { status } when the server refused the upgrade, or null.
 */
async function greeting(target, path, isTLS, enough, say = null) {
  let io;
  try {
    const sock = isTLS ? await secure(target) : await connect(target.ip || target.host, target.port, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats);
    io = new IO(sock, target.readTimeout || 6000);
    const key = crypto.randomBytes(16).toString('base64');
    io.write(`GET ${path} HTTP/1.1\r\nHost: ${hostHeader(target)}\r\nUser-Agent: encryption-scanner\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`);
    const split = (b) => { const i = b.indexOf('\r\n\r\n'); return i < 0 ? null : { head: b.toString('latin1', 0, i), rest: b.subarray(i + 4) }; };
    const upgraded = (head) => /^HTTP\/1\.1 101\b/.test(head) && (head.match(/\r\nsec-websocket-accept:\s*(\S+)/i) || [])[1] === crypto.createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
    let said = !say;
    const r = await io.read((b) => {
      const s = split(b); if (!s) return b.length > 16384;
      if (!upgraded(s.head) || b.length > MAX) return true;
      if (!said) { said = true; io.write(textFrame(say)); }
      const f = readFrames(s.rest); return f.close != null || (!!f.text && enough(f.text));
    }, Math.min(target.readTimeout || 6000, 5000));
    const s = split(r.data); if (!s) return null;
    return upgraded(s.head) ? readFrames(s.rest) : { status: Number((s.head.match(/^HTTP\/\d\.\d (\d{3})/) || [])[1]) || null };
  } catch { return null; } finally { if (io) io.close(); }
}

module.exports = { greeting, readFrames };
