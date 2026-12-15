'use strict';
// VNC / RFB (RFC 6143 + community extensions) security checks, hand-built:
//  * ProtocolVersion banner (3.3 / 3.7 / 3.8 and vendor variants)
//  * Security types list (3.7+) or the server-chosen type (3.3)
//  * Tight (16) tunnel/auth capability lists, VeNCrypt (19) subtype list
//  * wrap(): drive the RFB handshake up to the start of TLS so the TLS engine can run.
//  * VNC over WebSocket, the transport of browser consoles (QEMU's built-in server, websockify)
// Never authenticates and never sends credentials: each sub-probe disconnects as soon
// as the server has listed what it offers.
const crypto = require('crypto');
const { EventEmitter } = require('events');
const { connect } = require('../tls/conn');

// IANA "RFB Security Types" + well-known vendor values.
const SEC_TYPES = {
  0: 'Invalid', 1: 'None', 2: 'VNC Authentication', 3: 'RealVNC (3)', 4: 'RealVNC (4)',
  5: 'RA2', 6: 'RA2ne', 7: 'RealVNC (7)', 8: 'RealVNC (8)', 9: 'RealVNC (9)', 10: 'RealVNC (10)',
  11: 'RealVNC (11)', 12: 'RealVNC (12)', 13: 'RA2_256 (RealVNC)', 14: 'RealVNC (14)', 15: 'RealVNC (15)',
  16: 'Tight', 17: 'Ultra', 18: 'TLS (anonymous)', 19: 'VeNCrypt', 20: 'SASL (GTK-VNC)',
  21: 'MD5 hash authentication', 22: 'xvp (Colin Dean)', 23: 'Secure Tunnel', 24: 'Integrated SSH',
  30: 'Apple Remote Desktop (DH + AES)', 31: 'Apple (31)', 32: 'Apple (32)', 33: 'Apple Kerberos (33)',
  34: 'Apple (34)', 35: 'Apple Mac authentication (35)', 36: 'Apple (36)',
  113: 'UltraVNC MS-Logon II', 114: 'UltraVNC SecureVNC plugin', 115: 'UltraVNC SecureVNC plugin (new)',
  129: 'Tight Unix login', 130: 'Tight external',
  0xfffffffa: 'UltraVNC MS-Logon (legacy)', 0xfffffff9: 'UltraVNC MS-Logon II (legacy)',
};
for (let i = 128; i <= 255; i++) if (!SEC_TYPES[i]) SEC_TYPES[i] = `RealVNC (${i})`;

const VENCRYPT = {
  0: 'Invalid', 1: 'None', 2: 'VNC Authentication', 256: 'Plain', 257: 'TLSNone', 258: 'TLSVnc', 259: 'TLSPlain',
  260: 'X509None', 261: 'X509Vnc', 262: 'X509Plain', 263: 'TLSSASL', 264: 'X509SASL',
};

const TIGHT_AUTH = { 1: 'None (NOAUTH__)', 2: 'VNC Authentication (VNCAUTH_)', 19: 'VeNCrypt', 20: 'SASL',
  129: 'Unix login (ULGNAUTH)', 130: 'External (XTRNAUTH)' };

// Anonymous (unauthenticated) TLS needs anonymous key exchange suites. GnuTLS-based
// servers (libvncserver, QEMU, gtk-vnc, Vino) use ANON-DH / ANON-ECDH; TLS 1.3 has none.
const ANON_SUITES = {
  0x0034: 'TLS_DH_anon_WITH_AES_128_CBC_SHA', 0x003a: 'TLS_DH_anon_WITH_AES_256_CBC_SHA',
  0x006c: 'TLS_DH_anon_WITH_AES_128_CBC_SHA256', 0x006d: 'TLS_DH_anon_WITH_AES_256_CBC_SHA256',
  0x00a6: 'TLS_DH_anon_WITH_AES_128_GCM_SHA256', 0x00a7: 'TLS_DH_anon_WITH_AES_256_GCM_SHA384',
  0x001b: 'TLS_DH_anon_WITH_3DES_EDE_CBC_SHA', 0x0018: 'TLS_DH_anon_WITH_RC4_128_MD5',
  0xc018: 'TLS_ECDH_anon_WITH_AES_128_CBC_SHA', 0xc019: 'TLS_ECDH_anon_WITH_AES_256_CBC_SHA',
  0xc017: 'TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA', 0xc016: 'TLS_ECDH_anon_WITH_RC4_128_SHA',
  0x0046: 'TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA', 0x0089: 'TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA',
};

const typeName = (t) => SEC_TYPES[t] || `Unknown (${t})`;
const vencName = (t) => VENCRYPT[t] || `Unknown (${t})`;

// Classification: 'plain' = credentials/session readable on the wire, 'enc' = encrypted
// transport (or encrypted credentials + key agreement), 'unknown' otherwise.
function classifyType(t) {
  if ([1, 2, 6, 21, 0xfffffffa, 0xfffffff9, 113, 129, 130].includes(t)) return 'plain';
  if ([5, 13, 18, 30, 23, 24, 114, 115].includes(t)) return 'enc';
  return 'unknown';
}
function classifyVencrypt(t) {
  if (t === 1 || t === 2 || t === 256) return 'plain';
  if (t >= 257 && t <= 264) return 'enc';
  return 'unknown';
}

// ---------------- byte-stream reader over a raw socket ----------------
// (Like tls/conn.js IO, but detachable so the socket can be handed to the TLS engine.)
class Stream {
  constructor(sock, timeout) {
    this.sock = sock; this.timeout = timeout; this.buf = Buffer.alloc(0);
    this.closed = false; this.waiter = null; this.error = null;
    this.onData = (d) => { this.buf = Buffer.concat([this.buf, d]); this._check(); };
    this.onClose = () => { this.closed = true; this._check(); };
    this.onError = (e) => { this.error = e; this.closed = true; this._check(); };
    sock.on('data', this.onData); sock.on('close', this.onClose); sock.on('error', this.onError);
  }
  _check() {
    const w = this.waiter; if (!w) return;
    if (this.buf.length >= w.n) {
      this.waiter = null; clearTimeout(w.timer);
      const out = this.buf.subarray(0, w.n); this.buf = this.buf.subarray(w.n);
      w.resolve(out);
    } else if (this.closed) {
      this.waiter = null; clearTimeout(w.timer);
      w.reject(new Error(this.error ? `connection error: ${this.error.code || this.error.message}` : 'connection closed by server'));
    }
  }
  /** Read exactly n bytes; rejects on close/timeout. */
  take(n, timeout = this.timeout) {
    return new Promise((resolve, reject) => {
      this.waiter = { n, resolve, reject, timer: setTimeout(() => { this.waiter = null; reject(new Error('read timeout')); }, timeout) };
      this._check();
    });
  }
  async u8() { return (await this.take(1))[0]; }
  async u32() { return (await this.take(4)).readUInt32BE(0); }
  async str32(max = 4096) { const n = await this.u32(); return (await this.take(Math.min(n, max))).toString('latin1'); }
  write(b) { this.sock.write(b); }
  detach() {
    this.sock.removeListener('data', this.onData); this.sock.removeListener('close', this.onClose);
    this.sock.removeListener('error', this.onError);
    // Keep a no-op error handler until the next owner attaches its own.
    this.sock.once('error', () => {});
    return this.buf;
  }
  close() { try { this.sock.destroy(); } catch { /* ignore */ } }
}

const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };

// ---------------- VNC over WebSocket ----------------
/** Ports where QEMU serves a virtual machine's console to the browser (Unraid: 5700 + display number). */
const isWebSocketPort = (port) => port >= 5700 && port <= 5799;

/**
 * Upgrades a connection to WebSocket (RFC 6455) and resolves to a socket-like object that
 * carries the RFB byte stream in binary frames. Rejects when the server does not upgrade.
 */
function webSocket(sock, target = {}) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const accept = crypto.createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
    const ws = new EventEmitter();
    let buf = Buffer.alloc(0); let upgraded = false;
    const fail = (e) => { clearTimeout(timer); sock.destroy(); reject(e); };
    const timer = setTimeout(() => fail(new Error('WebSocket upgrade timed out')), Math.min(target.readTimeout || 8000, 8000));
    const send = (opcode, payload) => { // frames from a client are masked
      const mask = crypto.randomBytes(4); const n = payload.length;
      const body = Buffer.from(payload);
      for (let i = 0; i < n; i++) body[i] ^= mask[i % 4];
      sock.write(Buffer.concat([n < 126 ? Buffer.from([0x80 | opcode, 0x80 | n]) : Buffer.from([0x80 | opcode, 0xfe, n >> 8, n & 0xff]), mask, body]));
    };
    ws.write = (b) => { for (let o = 0; o < b.length; o += 0xffff) send(2, b.subarray(o, o + 0xffff)); };
    ws.destroy = () => sock.destroy();
    const frames = () => {
      for (;;) {
        if (buf.length < 2) return;
        let n = buf[1] & 0x7f; let o = 2;
        if (n === 126) { if (buf.length < 4) return; n = buf.readUInt16BE(2); o = 4; }
        else if (n === 127) { if (buf.length < 10) return; n = Number(buf.readBigUInt64BE(2)); o = 10; }
        if (n > 1 << 24) { sock.destroy(); return; }
        if (buf.length < o + n) return;
        const opcode = buf[0] & 0x0f; const payload = buf.subarray(o, o + n);
        buf = buf.subarray(o + n);
        if (opcode === 8) { sock.destroy(); return; } // close
        if (opcode === 9) send(10, payload); // ping: answer with a pong
        else if (opcode <= 2 && n) ws.emit('data', payload);
      }
    };
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      if (upgraded) return frames();
      const end = buf.indexOf('\r\n\r\n');
      if (end < 0) { if (buf.length > 16384) fail(new Error('no WebSocket upgrade')); return; }
      const head = buf.subarray(0, end).toString('latin1'); buf = buf.subarray(end + 4);
      if (!/^HTTP\/1\.1 101\b/.test(head) || (head.match(/\r\nsec-websocket-accept:\s*(\S+)/i) || [])[1] !== accept) return fail(new Error(`no WebSocket upgrade: ${head.split('\r\n')[0].slice(0, 80)}`));
      upgraded = true; clearTimeout(timer); resolve(ws);
      setImmediate(frames); // frames that came with the response: after the caller has attached its listeners
    });
    sock.on('close', () => (upgraded ? ws.emit('close') : fail(new Error('connection closed before the WebSocket upgrade'))));
    sock.on('error', (e) => (upgraded ? ws.emit('error', e) : fail(e)));
    const host = String(target.host || target.ip || 'localhost');
    sock.write(`GET / HTTP/1.1\r\nHost: ${host.includes(':') ? `[${host}]` : host}:${target.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n`
      + `Sec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n`);
  });
}

/** A connection to the server's RFB stream: the socket itself, or the WebSocket around it. */
async function openSock(target) {
  const sock = await connect(target.ip || target.host, target.port, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats);
  return target.websocket ? webSocket(sock, target) : sock;
}

/** Parses "RFB xxx.yyy\n". Returns { major, minor, raw } or null. */
function parseVersion(buf) {
  const m = /^RFB (\d{3})\.(\d{3})\n$/.exec(buf.toString('latin1'));
  if (!m) return null;
  return { major: +m[1], minor: +m[2], raw: `${m[1]}.${m[2]}` };
}

function vendorHint(v) {
  if (v.major === 3 && v.minor === 889) return 'Apple Remote Desktop / macOS Screen Sharing';
  if (v.major === 3 && (v.minor === 4 || v.minor === 6)) return 'UltraVNC (non-standard minor version)';
  if (v.major === 3 && v.minor === 5) return 'Non-standard 3.5 (treated as 3.3)';
  if (v.major === 3 && v.minor === 14) return 'UltraVNC/RealVNC variant (non-standard minor version)';
  if (v.major === 4) return 'RealVNC 4.x (Enterprise/Personal)';
  if (v.major === 5) return 'RealVNC 5.x+ / VNC Connect';
  if (v.major === 3 && [3, 7, 8].includes(v.minor)) return null;
  return 'Non-standard version string';
}

/** Version we answer with: per RFC 6143 any unknown minor is treated as 3.3 except
 *  vendor versions that are known to speak 3.8 semantics. */
function replyVersion(v) {
  if (v.major > 3 || (v.major === 3 && v.minor >= 8)) return { str: '003.008', minor: 8 };
  if (v.major === 3 && v.minor === 7) return { str: '003.007', minor: 7 };
  return { str: '003.003', minor: 3 };
}

/** Connect, read banner, send our version, read the security types. Returns a session. */
async function hello(target) {
  const sock = await openSock(target);
  const s = new Stream(sock, Math.min(target.readTimeout || 8000, 15000));
  try {
    const raw = await s.take(12);
    const version = parseVersion(raw);
    if (!version) { const e = new Error(`not an RFB banner: ${JSON.stringify(raw.toString('latin1'))}`); e.notVNC = true; throw e; }
    const rv = replyVersion(version);
    s.write(Buffer.from(`RFB ${rv.str}\n`, 'latin1'));
    const res = { s, version, negotiated: rv.str, types: [], reason: null };
    if (rv.minor === 3) {
      const t = await s.u32();
      if (t === 0) res.reason = await s.str32();
      else res.types = [t];
    } else {
      const n = await s.u8();
      if (n === 0) res.reason = await s.str32();
      else res.types = [...await s.take(n)];
    }
    return res;
  } catch (e) { s.close(); throw e; }
}

/** Selects security type 16 and reads Tight's tunnel + auth capability lists. */
async function tightCaps(target) {
  const h = await hello(target);
  const { s } = h;
  try {
    if (h.negotiated === '003.003') throw new Error('Tight requires RFB 3.7+');
    s.write(Buffer.from([16]));
    const cap = async () => { const b = await s.take(16); return { code: b.readUInt32BE(0), vendor: b.subarray(4, 8).toString('latin1'), name: b.subarray(8, 16).toString('latin1') }; };
    const nTun = await s.u32();
    if (nTun > 64) throw new Error('implausible Tight tunnel count');
    const tunnels = []; for (let i = 0; i < nTun; i++) tunnels.push(await cap());
    if (nTun > 0) s.write(u32(0)); // NOTUNNEL
    const nAuth = await s.u32();
    if (nAuth > 64) throw new Error('implausible Tight auth count');
    const auth = []; for (let i = 0; i < nAuth; i++) { const c = await cap(); c.label = TIGHT_AUTH[c.code] || `Unknown (${c.code})`; auth.push(c); }
    // nAuth == 0 means "no authentication" in the Tight protocol.
    return { tunnels, auth, noAuth: nAuth === 0 };
  } finally { s.close(); }
}

/** VeNCrypt version negotiation (0.2, falling back to 0.1) and subtype list. Leaves `s` open. */
async function vencryptNegotiate(s) {
  s.write(Buffer.from([19]));
  const maj = await s.u8(); const min = await s.u8();
  const server = `${maj}.${min}`;
  let use;
  if (maj === 0 && min >= 2) use = [0, 2];
  else if (maj === 0 && min === 1) use = [0, 1];
  else throw new Error(`unsupported VeNCrypt version ${server}`);
  s.write(Buffer.from(use));
  const ack = await s.u8();
  if (ack !== 0) throw new Error(`VeNCrypt version ${use.join('.')} rejected (status ${ack})`);
  const n = await s.u8();
  if (n === 0) throw new Error('VeNCrypt: empty subtype list');
  const subtypes = [];
  if (use[1] === 2) { for (let i = 0; i < n; i++) subtypes.push(await s.u32()); }
  else {
    // VeNCrypt 0.1 used one-byte codes; map to the 0.2 numbering.
    const map = { 0: 256, 1: 257, 2: 258, 3: 259, 4: 260, 5: 261, 6: 262 };
    for (const b of await s.take(n)) subtypes.push(map[b] ?? b);
  }
  return { serverVersion: server, version: use.join('.'), subtypes, oneByte: use[1] === 1 };
}

async function vencryptInfo(target) {
  const h = await hello(target);
  try { return await vencryptNegotiate(h.s); } finally { h.s.close(); }
}

/** Choose the TLS path to run the TLS engine over. Prefers certificate-based TLS. */
function pickTLS(types, vencryptSubtypes) {
  if (types.includes(19) && vencryptSubtypes) {
    const x509 = [261, 262, 260, 264].find((t) => vencryptSubtypes.includes(t));
    if (x509) return { type: 19, subtype: x509, anonymous: false, via: `VeNCrypt ${vencName(x509)}` };
    const anon = [258, 259, 257, 263].find((t) => vencryptSubtypes.includes(t));
    if (anon) return { type: 19, subtype: anon, anonymous: true, via: `VeNCrypt ${vencName(anon)}` };
  }
  if (types.includes(18)) return { type: 18, anonymous: true, via: 'Security type 18 (TLS)' };
  return null;
}

/**
 * Performs the RFB handshake on a freshly connected raw socket up to the point where
 * the TLS handshake starts, then returns the same socket (listeners removed) so the
 * TLS engine can send its ClientHello. Throws if the server offers no TLS path.
 */
async function wrap(sock, target = {}) {
  const s = new Stream(sock, Math.min(target.readTimeout || 8000, 15000));
  try {
    const version = parseVersion(await s.take(12));
    if (!version) throw new Error('not an RFB server');
    const rv = replyVersion(version);
    if (rv.minor === 3) throw new Error(`RFB ${version.raw}: no TLS security types in protocol 3.3`);
    s.write(Buffer.from(`RFB ${rv.str}\n`, 'latin1'));
    const n = await s.u8();
    if (n === 0) throw new Error(`server refused: ${await s.str32()}`);
    const types = [...await s.take(n)];
    let choice;
    if (types.includes(19)) {
      const v = await vencryptNegotiate(s);
      choice = pickTLS(types, v.subtypes);
      if (!choice) throw new Error(`VeNCrypt offers no TLS subtype (${v.subtypes.map(vencName).join(', ')})`);
      if (v.oneByte) {
        const back = { 256: 0, 257: 1, 258: 2, 259: 3, 260: 4, 261: 5, 262: 6 };
        s.write(Buffer.from([back[choice.subtype]]));
      } else s.write(u32(choice.subtype));
      const ok = await s.u8();
      if (ok !== 1) throw new Error(`VeNCrypt subtype ${vencName(choice.subtype)} rejected`);
    } else if (types.includes(18)) {
      choice = pickTLS(types, null);
      s.write(Buffer.from([18]));
    } else throw new Error(`no TLS security type offered (${types.map(typeName).join(', ')})`);
    const left = s.detach();
    if (left.length) sock.unshift(left);
    sock.vncTLS = choice;
    return sock;
  } catch (e) { s.close(); throw e; }
}

const sevFinding = (findings) => (severity, category, title, detail) => findings.push({ severity, category, title, detail });

/** True if the port sends an RFB ProtocolVersion banner. */
async function detect(target) {
  let s;
  try {
    const sock = await openSock(target);
    s = new Stream(sock, Math.min(target.readTimeout || 8000, 15000));
    return !!parseVersion(await s.take(12));
  } catch { return false; } finally { if (s) s.close(); }
}

async function analyze(target, opts = {}) {
  const findings = []; const add = sevFinding(findings);
  const details = { banner: null, version: null, negotiatedVersion: null, vendorHint: null, securityTypes: [],
    failureReason: null, tight: null, vencrypt: null, tlsPath: null, notes: [] };
  const out = { service: 'vnc', encrypted: false, protocolList: [], details, findings, tls: false };
  let h;
  try { h = await hello(target); }
  catch (e) { out.error = e.message; return out; }
  h.s.close();
  details.banner = `RFB ${h.version.raw}`; details.version = h.version.raw; details.negotiatedVersion = h.negotiated;
  details.vendorHint = vendorHint(h.version);
  out.protocolList.push(`RFB ${h.negotiated.replace(/^00/, '').replace('.00', '.')}`);
  if (target.websocket) {
    out.protocolList.push('WebSocket');
    details.notes.push('Reached over WebSocket (ws://), the transport of browser consoles such as noVNC: the RFB stream is carried in an unencrypted HTTP upgrade.');
  }
  if (h.reason) {
    details.failureReason = h.reason;
    add('info', 'vnc', 'Server refused the connection before authentication', h.reason);
    out.encrypted = null; out.inconclusive = `Refused before the security types were listed: ${h.reason}`; // nothing seen, so nothing to grade
    if (/too many|blacklist|failures/i.test(h.reason)) details.notes.push('Server is rate-limiting after authentication failures; retry later for the full list.');
    return out;
  }
  details.securityTypes = h.types.map((t) => ({ id: t, name: typeName(t), class: classifyType(t) }));
  if (h.negotiated === '003.003') {
    add('low', 'protocol', 'RFB 3.3 only: the server dictates the security type',
      'Protocol 3.3 has no security-type negotiation or security result reason; upgrade to an RFB 3.8 server.');
  }

  // Sub-probes on fresh connections (each type choice commits the connection).
  if (h.types.includes(16)) {
    try { details.tight = await tightCaps(target); }
    catch (e) { details.tight = { error: e.message }; }
  }
  if (h.types.includes(19)) {
    try {
      const v = await vencryptInfo(target);
      details.vencrypt = { ...v, subtypes: v.subtypes.map((t) => ({ id: t, name: vencName(t), class: classifyVencrypt(t) })) };
      delete details.vencrypt.oneByte;
    } catch (e) { details.vencrypt = { error: e.message }; }
  }

  // ---- classification / findings ----
  let plain = false; let enc = false;
  const has = (t) => h.types.includes(t);
  const vsub = details.vencrypt && details.vencrypt.subtypes ? details.vencrypt.subtypes.map((x) => x.id) : [];
  const tightAuth = details.tight && details.tight.auth ? details.tight.auth.map((x) => x.code) : [];

  if (has(1) || vsub.includes(1) || tightAuth.includes(1) || (details.tight && details.tight.noAuth)) {
    plain = true;
    add('critical', 'authentication', 'VNC without authentication (security type None)',
      'Anyone who can reach the port gets the desktop without a password, and the session is unencrypted.');
  }
  if (has(2) || vsub.includes(2) || tightAuth.includes(2)) {
    plain = true;
    add('high', 'authentication', 'VNC Authentication (DES challenge-response) offered',
      'Passwords are truncated to 8 characters; the 16-byte challenge and DES response can be captured and cracked offline, and the session itself is not encrypted.');
  }
  if (vsub.includes(256)) {
    plain = true;
    add('critical', 'authentication', 'VeNCrypt Plain offered: username and password sent in cleartext',
      'Subtype Plain (256) transmits credentials without TLS; disable it and require an X509 subtype.');
  }
  if (tightAuth.includes(129) || tightAuth.includes(130)) {
    plain = true;
    add('high', 'authentication', 'Tight Unix-login / external authentication without encryption',
      'Credentials are sent inside an unencrypted Tight session.');
  }
  if (has(0xfffffffa) || has(0xfffffff9) || has(113)) {
    plain = true;
    add('high', 'authentication', 'UltraVNC MS-Logon offered',
      'MS-Logon I obfuscates Windows credentials with a fixed DES key; MS-Logon II uses a small Diffie-Hellman exchange. Neither encrypts the session.');
  }
  if (has(6)) {
    plain = true;
    add('medium', 'encryption', 'RealVNC RA2ne offered: authenticated but unencrypted session', 'Prefer RA2 / RA2_256 with session encryption required.');
  }
  if (has(21)) { plain = true; add('high', 'authentication', 'MD5 hash authentication offered', 'Weak legacy scheme without session encryption.'); }
  if (has(17)) add('medium', 'authentication', 'UltraVNC "Ultra" security type offered', 'Proprietary scheme; security depends on the configured plugin.');
  if (has(5) || has(13)) { enc = true; add('info', 'encryption', 'RealVNC RA2 encrypted session offered', has(13) ? 'RA2_256 available.' : 'RA2 (RSA + AES-128).'); }
  if (has(30)) {
    enc = true;
    add('info', 'encryption', 'Apple Remote Desktop authentication (DH + AES-128) offered',
      'Credentials are encrypted; the screen data stream is only encrypted when "encrypt all network data" is enabled on the client.');
  }
  if (has(18)) {
    enc = true;
    add('medium', 'encryption', 'Anonymous TLS (security type 18) offered',
      'TLS without certificates (ANON-DH) gives no server authentication: an active attacker can man-in-the-middle the session. The inner security types cannot be listed without completing TLS.');
  }
  const anonV = vsub.filter((t) => [257, 258, 259, 263].includes(t));
  const x509V = vsub.filter((t) => [260, 261, 262, 264].includes(t));
  if (anonV.length) {
    enc = true;
    add('medium', 'encryption', `VeNCrypt anonymous TLS subtypes offered: ${anonV.map(vencName).join(', ')}`,
      'Anonymous TLS has no server authentication and is open to man-in-the-middle attacks; prefer X509 subtypes.');
  }
  if (vsub.includes(257) || vsub.includes(260)) {
    add('critical', 'authentication', `VeNCrypt ${vsub.includes(257) ? 'TLSNone' : 'X509None'}: no VNC authentication`,
      'The session is encrypted but anyone can connect without a password.');
  }
  if (x509V.length) { enc = true; add('info', 'encryption', `VeNCrypt X.509 TLS subtypes offered: ${x509V.map(vencName).join(', ')}`, 'Certificate-authenticated TLS.'); }
  if (has(20) || vsub.includes(263) || vsub.includes(264)) details.notes.push('SASL: confidentiality depends on the negotiated SASL mechanism/SSF (e.g. GSSAPI with integrity+privacy).');
  if (has(19) && details.vencrypt && details.vencrypt.error) details.notes.push(`VeNCrypt sub-probe failed: ${details.vencrypt.error}`);
  if (has(23) || has(24)) enc = true;

  out.encrypted = enc && !plain;
  if (!enc) {
    add('high', 'encryption', 'No encrypted VNC security type offered',
      'Screen contents and keystrokes travel in cleartext. Tunnel VNC over SSH/VPN or enable VeNCrypt X509 / RA2.');
  } else if (plain) {
    add('medium', 'encryption', 'Encrypted and unencrypted security types are both offered',
      'Clients may negotiate an unencrypted type; disable the cleartext types.');
  }

  const path = pickTLS(h.types, vsub.length ? vsub : null);
  if (path && h.negotiated !== '003.003' && !target.websocket) { // the TLS engine does not speak WebSocket
    out.tls = true;
    details.tlsPath = { ...path, subtypeName: path.subtype ? vencName(path.subtype) : undefined };
    if (path.anonymous) {
      details.tlsPath.anonCipherSuites = Object.entries(ANON_SUITES).map(([id, name]) => ({ id: +id, name }));
      details.tlsPath.note = 'Anonymous TLS: the server only accepts anonymous (DH_anon / ECDH_anon) cipher suites at TLS <= 1.2 (TLS 1.3 has no anonymous mode); a ClientHello without them is rejected.';
    }
  }
  if (opts.includeBanner === false) delete details.banner;
  return out;
}

module.exports = { detect, analyze, wrap, parseVersion, vendorHint, replyVersion, pickTLS, isWebSocketPort, webSocket,
  SEC_TYPES, VENCRYPT, ANON_SUITES, typeName, vencName };
