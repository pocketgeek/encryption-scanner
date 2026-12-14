'use strict';
// Microsoft SQL Server (MS-TDS) encryption checks, hand-built:
//  * TDS PRELOGIN (packet type 0x12): server version and ENCRYPTION negotiation.
//    Probed with client ENCRYPT_OFF and ENCRYPT_NOT_SUP to learn whether the server
//    forces encryption, only encrypts the login, or cannot encrypt at all.
//  * TDS 8.0 ("strict", SQL Server 2022+): TLS starts directly on the socket, before
//    any PRELOGIN. Detected with a raw TLS ClientHello (ALPN "tds/8.0").
//  * wrap(): a socket-like adapter that carries TLS handshake records inside TDS 0x12
//    packets (TDS 7.x), so the generic TLS engine can enumerate ciphers over MSSQL.
//
// ENCRYPTION negotiation (MS-TDS 2.2.6.5), client value x server setting -> response:
//   client OFF     : server OFF -> OFF (login packet only), ON -> REQ, NOT_SUP -> NOT_SUP
//   client ON      : server OFF -> ON, ON -> ON, NOT_SUP -> NOT_SUP (client must abort)
//   client NOT_SUP : server OFF -> NOT_SUP (fully plaintext), ON -> REQ (server aborts),
//                    NOT_SUP -> NOT_SUP
// Bit 0x80 (ENCRYPT_CLIENT_CERT) may be OR-ed in by servers requiring client certs.
const { EventEmitter } = require('events');
const { connect, IO } = require('../tls/conn');
const { buildClientHello } = require('../tls/hello');
const { splitRecords, splitHandshake, parseServerHello, looksLikeTLS } = require('../tls/parser');
const { LEGACY_SUITE_IDS } = require('../tls/ciphers');

const TDS = { PRELOGIN: 0x12, REPLY: 0x04 };
const OPT = { VERSION: 0x00, ENCRYPTION: 0x01, INSTOPT: 0x02, THREADID: 0x03, MARS: 0x04, TERMINATOR: 0xff };
const ENC = { OFF: 0, ON: 1, NOT_SUP: 2, REQ: 3 };
const ENC_NAMES = { 0: 'ENCRYPT_OFF', 1: 'ENCRYPT_ON', 2: 'ENCRYPT_NOT_SUP', 3: 'ENCRYPT_REQ' };
const HDR = 8;
const MAX_PACKET = 4096; // default negotiated TDS packet size

// Major (and for 10.x, minor) version -> product name and end of extended support
const PRODUCTS = [
  [7, 0, 'SQL Server 7.0', '2011-01-11'], [8, 0, 'SQL Server 2000', '2013-04-09'],
  [9, 0, 'SQL Server 2005', '2016-04-12'], [10, 0, 'SQL Server 2008', '2019-07-09'],
  [10, 50, 'SQL Server 2008 R2', '2019-07-09'], [11, 0, 'SQL Server 2012', '2022-07-12'],
  [12, 0, 'SQL Server 2014', '2024-07-09'], [13, 0, 'SQL Server 2016', '2026-07-14'],
  [14, 0, 'SQL Server 2017', '2027-10-12'], [15, 0, 'SQL Server 2019', '2030-01-08'],
  [16, 0, 'SQL Server 2022', '2033-01-11'], [17, 0, 'SQL Server 2025', null],
];

function productFor(major, minor) {
  let best = null;
  for (const p of PRODUCTS) if (p[0] === major && p[1] <= minor) best = p;
  if (!best) return { product: major > 17 ? `SQL Server (unknown, ${major}.x)` : `SQL Server (${major}.x)`, endOfSupport: null };
  return { product: best[2], endOfSupport: best[3] };
}

// ---------------- TDS framing ----------------
function tdsPacket(type, payload, last = true, packetId = 1) {
  const h = Buffer.alloc(HDR);
  h[0] = type; h[1] = last ? 0x01 : 0x00; h.writeUInt16BE(payload.length + HDR, 2);
  h.writeUInt16BE(0, 4); h[6] = packetId & 0xff; h[7] = 0;
  return Buffer.concat([h, payload]);
}

/** Split a payload into as many TDS packets as needed (EOM set on the last). */
function tdsPackets(type, payload, max = MAX_PACKET) {
  const out = [];
  const room = max - HDR;
  let id = 1;
  for (let off = 0; off < payload.length || off === 0; off += room) {
    const chunk = payload.subarray(off, off + room);
    out.push(tdsPacket(type, chunk, off + room >= payload.length, id++));
    if (payload.length === 0) break;
  }
  return Buffer.concat(out);
}

/** Parse complete TDS packets from a buffer. Returns { packets:[{type,status,payload}], rest }. */
function splitTDS(buf) {
  const packets = [];
  let off = 0;
  while (buf.length - off >= HDR) {
    const len = buf.readUInt16BE(off + 2);
    if (len < HDR) throw new Error('bad TDS length');
    if (buf.length - off < len) break;
    packets.push({ type: buf[off], status: buf[off + 1], payload: buf.subarray(off + HDR, off + len) });
    off += len;
  }
  return { packets, rest: buf.subarray(off) };
}

/** Is a full message (up to a packet with EOM) present? */
function tdsMessageComplete(buf) {
  if (buf.length && buf[0] !== TDS.REPLY && buf[0] !== TDS.PRELOGIN) return true; // not TDS: stop reading
  const { packets } = splitTDS(buf);
  return packets.some((p) => p.status & 0x01);
}

// ---------------- PRELOGIN ----------------
function buildPrelogin(encryption, opts = {}) {
  const ver = Buffer.from([0x10, 0x00, 0x07, 0xd0, 0x00, 0x00]); // client 16.0.2000.0
  const options = [
    [OPT.VERSION, ver],
    [OPT.ENCRYPTION, Buffer.from([encryption])],
    [OPT.INSTOPT, Buffer.concat([Buffer.from(opts.instance || '', 'latin1'), Buffer.from([0])])],
    [OPT.THREADID, Buffer.from([0, 0, 0x13, 0x37])],
    [OPT.MARS, Buffer.from([0])],
  ];
  const tableLen = options.length * 5 + 1;
  const table = []; const data = [];
  let off = tableLen;
  for (const [tok, val] of options) {
    const e = Buffer.alloc(5); e[0] = tok; e.writeUInt16BE(off, 1); e.writeUInt16BE(val.length, 3);
    table.push(e); data.push(val); off += val.length;
  }
  return tdsPacket(TDS.PRELOGIN, Buffer.concat([...table, Buffer.from([OPT.TERMINATOR]), ...data]));
}

/** Parse a PRELOGIN option table (payload without TDS header). */
function parsePreloginPayload(p) {
  const res = { options: {} };
  let i = 0;
  while (i < p.length && p[i] !== OPT.TERMINATOR) {
    if (i + 5 > p.length) throw new Error('truncated PRELOGIN option table');
    const tok = p[i]; const off = p.readUInt16BE(i + 1); const len = p.readUInt16BE(i + 3);
    if (off + len > p.length) throw new Error('PRELOGIN option out of bounds');
    res.options[tok] = p.subarray(off, off + len);
    i += 5;
  }
  const v = res.options[OPT.VERSION];
  if (v && v.length >= 6) {
    res.version = { major: v[0], minor: v[1], build: v.readUInt16BE(2), subBuild: v.readUInt16LE(4) };
    res.version.string = `${v[0]}.${v[1]}.${res.version.build}.${res.version.subBuild}`;
    Object.assign(res.version, productFor(v[0], v[1]));
  }
  const e = res.options[OPT.ENCRYPTION];
  if (e && e.length >= 1) {
    res.encryption = e[0] & 0x7f;
    res.encryptionName = ENC_NAMES[res.encryption] || `0x${e[0].toString(16)}`;
    res.clientCertRequired = !!(e[0] & 0x80);
  }
  const inst = res.options[OPT.INSTOPT];
  if (inst && inst.length) res.instopt = inst[0];
  const mars = res.options[OPT.MARS];
  if (mars && mars.length) res.mars = mars[0];
  return res;
}

/** Parse a server PRELOGIN reply stream (one or more TDS packets of type 0x04). */
function parsePreloginResponse(buf) {
  const { packets } = splitTDS(buf);
  if (!packets.length) throw new Error('no TDS packet');
  if (packets[0].type !== TDS.REPLY) throw new Error(`unexpected TDS type 0x${packets[0].type.toString(16)}`);
  return parsePreloginPayload(Buffer.concat(packets.map((p) => p.payload)));
}

/** One PRELOGIN exchange on a fresh connection. */
async function prelogin(target, encryption) {
  let sock;
  try { sock = await connect(target.ip || target.host, target.port || 1433, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats); }
  catch (e) { return { connectError: true, error: e.message }; }
  const io = new IO(sock, target.readTimeout || 8000);
  try {
    io.write(buildPrelogin(encryption, { instance: target.instance }));
    const r = await io.read(tdsMessageComplete);
    if (!r.data.length) return { noResponse: true, reason: r.reason };
    if (looksLikeTLS(r.data)) return { tlsReply: true, reason: r.reason };
    try { return { ...parsePreloginResponse(r.data), reason: r.reason }; }
    catch (e) { return { parseError: e.message, reason: r.reason, bytes: r.data.length }; }
  } finally { io.close(); }
}

// ---------------- TLS helpers ----------------
const HELLO_SUITES = () => LEGACY_SUITE_IDS.filter((id) => id !== 0x00ff && id !== 0x5600);

function helloRecord(target, alpn) {
  return buildClientHello({ version: 0x0303, ciphers: HELLO_SUITES(), sni: target.sni || (isName(target.host) ? target.host : undefined), alpn }).record;
}
const isName = (h) => typeof h === 'string' && /[a-z]/i.test(h) && !h.includes(':');

/** Does a TLS ServerHello (or alert) appear in buf? Returns {serverHello, alert} or null. */
function readServerHello(buf) {
  const { records } = splitRecords(buf);
  let hs = Buffer.alloc(0);
  for (const rec of records) {
    if (rec.type === 21 && rec.payload.length >= 2) return { alert: rec.payload[1] };
    if (rec.type === 22) hs = Buffer.concat([hs, rec.payload]);
  }
  for (const m of splitHandshake(hs).msgs) if (m.type === 2) return { serverHello: parseServerHello(m.body) };
  return null;
}

/** TDS 8.0: raw TLS ClientHello first thing on the socket. */
async function probeStrict(target) {
  let sock;
  try { sock = await connect(target.ip || target.host, target.port || 1433, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats); }
  catch (e) { return { connectError: true, error: e.message }; }
  const io = new IO(sock, target.readTimeout || 8000);
  try {
    io.write(helloRecord(target, ['tds/8.0']));
    const r = await io.read((b) => { try { return !!readServerHello(b); } catch { return true; } });
    let sh = null;
    try { sh = readServerHello(r.data); } catch { /* not TLS */ }
    if (sh && sh.serverHello) return { tls: true, version: sh.serverHello.version, cipher: sh.serverHello.cipher, alpn: sh.serverHello.alpn || null };
    if (sh && sh.alert != null) return { tls: true, alert: sh.alert };
    return { tls: false, reason: r.reason };
  } finally { io.close(); }
}

/** TDS 7.x: PRELOGIN (ENCRYPT_ON) then a TLS ClientHello carried in TDS packets. */
async function probeWrappedTLS(target) {
  let sock;
  try { sock = await connect(target.ip || target.host, target.port || 1433, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats); }
  catch (e) { return { connectError: true, error: e.message }; }
  let w;
  try { w = await wrap(sock, target); } catch (e) { try { sock.destroy(); } catch { /* ignore */ } return { tls: false, error: e.message }; }
  const io = new IO(w, target.readTimeout || 8000);
  try {
    io.write(helloRecord(target));
    const r = await io.read((b) => { try { return !!readServerHello(b); } catch { return true; } });
    let sh = null;
    try { sh = readServerHello(r.data); } catch { /* ignore */ }
    if (sh && sh.serverHello) return { tls: true, version: sh.serverHello.version, cipher: sh.serverHello.cipher };
    if (sh && sh.alert != null) return { tls: true, alert: sh.alert };
    return { tls: false, reason: r.reason };
  } finally { io.close(); }
}

// ---------------- wrap(): TLS-in-TDS socket adapter ----------------
class TDSTLSSocket extends EventEmitter {
  constructor(sock, leftover) {
    super();
    this.sock = sock; this.buf = Buffer.alloc(0); this.raw = false; this.destroyed = false;
    this.remoteAddress = sock.remoteAddress; this.remotePort = sock.remotePort;
    this._onData = (d) => this._feed(d);
    sock.on('data', this._onData);
    sock.on('close', (hadErr) => { this.destroyed = true; this.emit('close', hadErr); });
    sock.on('error', (e) => this.emit('error', e));
    sock.on('end', () => this.emit('end'));
    if (leftover && leftover.length) setImmediate(() => this._feed(leftover));
  }
  _feed(d) {
    if (this.raw) return this.emit('data', d);
    this.buf = Buffer.concat([this.buf, d]);
    const out = [];
    while (this.buf.length) {
      // After the handshake TLS records flow raw (TLS content types 20..23, never 0x12/0x04)
      if (this.buf[0] >= 20 && this.buf[0] <= 23) { this.raw = true; out.push(this.buf); this.buf = Buffer.alloc(0); break; }
      if (this.buf.length < HDR) break;
      const len = this.buf.readUInt16BE(2);
      if (len < HDR) { this.emit('error', new Error('bad TDS packet length')); this.destroy(); return; }
      if (this.buf.length < len) break;
      out.push(this.buf.subarray(HDR, len));
      this.buf = this.buf.subarray(len);
    }
    const payload = Buffer.concat(out);
    if (payload.length) this.emit('data', payload);
  }
  write(data, enc, cb) {
    if (this.destroyed) return false;
    const b = typeof data === 'string' ? Buffer.from(data, typeof enc === 'string' ? enc : 'latin1') : data;
    return this.sock.write(tdsPackets(TDS.PRELOGIN, b), typeof enc === 'function' ? enc : cb);
  }
  end(data) { if (data) this.write(data); try { this.sock.end(); } catch { /* ignore */ } return this; }
  destroy(e) { this.destroyed = true; try { this.sock.destroy(e); } catch { /* ignore */ } return this; }
  setNoDelay(v) { try { this.sock.setNoDelay(v); } catch { /* ignore */ } return this; }
  setTimeout(...a) { try { this.sock.setTimeout(...a); } catch { /* ignore */ } return this; }
  setKeepAlive(...a) { try { this.sock.setKeepAlive(...a); } catch { /* ignore */ } return this; }
  ref() { return this; }
  unref() { return this; }
}

/**
 * Prepare a connected raw socket for a TLS handshake.
 *  - target.tdsStrict === true (from analyze()'s details.strict): TDS 8.0, returns sock unchanged.
 *  - otherwise sends PRELOGIN requesting ENCRYPT_ON and returns a TDSTLSSocket.
 * Throws if the server answers ENCRYPT_NOT_SUP or the PRELOGIN fails
 * (err.code = 'TDS_NOT_SUP' | 'TDS_STRICT' | 'TDS_PRELOGIN').
 */
async function wrap(sock, target = {}) {
  if (target.tdsStrict) return sock;
  const timeout = target.readTimeout || 8000;
  const result = await new Promise((resolve) => {
    let buf = Buffer.alloc(0);
    const done = (v) => { clearTimeout(timer); sock.removeListener('data', onData); sock.removeListener('close', onClose); sock.removeListener('error', onErr); resolve(v); };
    const onData = (d) => {
      buf = Buffer.concat([buf, d]);
      if (looksLikeTLS(buf)) return done({ err: 'TDS_STRICT', msg: 'server replied with TLS to PRELOGIN (TDS 8.0 strict?)' });
      let complete = false;
      try { complete = tdsMessageComplete(buf); } catch { complete = true; }
      if (complete) done({ buf });
    };
    const onClose = () => done({ err: 'TDS_PRELOGIN', msg: 'connection closed during PRELOGIN' });
    const onErr = (e) => done({ err: 'TDS_PRELOGIN', msg: e.message });
    const timer = setTimeout(() => done({ err: 'TDS_PRELOGIN', msg: 'PRELOGIN timeout' }), timeout);
    sock.on('data', onData); sock.once('close', onClose); sock.once('error', onErr);
    sock.write(buildPrelogin(ENC.ON, { instance: target.instance }));
  });
  const fail = (code, msg) => { const e = new Error(msg); e.code = code; throw e; };
  if (result.err) fail(result.err, result.msg);
  let pl;
  let rest = Buffer.alloc(0);
  try {
    // Locate the end of the PRELOGIN reply message; anything after it belongs to TLS
    let off = 0;
    while (off + HDR <= result.buf.length) {
      const len = result.buf.readUInt16BE(off + 2);
      const eom = result.buf[off + 1] & 0x01;
      off += len;
      if (eom) break;
    }
    pl = parsePreloginResponse(result.buf.subarray(0, off));
    rest = result.buf.subarray(off);
  } catch (e) { fail('TDS_PRELOGIN', `bad PRELOGIN reply: ${e.message}`); }
  if (pl.encryption === ENC.NOT_SUP) fail('TDS_NOT_SUP', 'server does not support encryption (ENCRYPT_NOT_SUP)');
  if (pl.encryption !== ENC.ON && pl.encryption !== ENC.REQ) fail('TDS_PRELOGIN', `unexpected encryption reply ${pl.encryptionName}`);
  return new TDSTLSSocket(sock, rest);
}

// ---------------- module contract ----------------
async function detect(target) {
  try {
    const r = await prelogin(target, ENC.OFF);
    if (r.encryption != null || r.version) return true;
    if (r.connectError) return false;
    // A TLS-first server is only MSSQL if it selects ALPN "tds/8.0" or sits on 1433
    const s = await probeStrict(target);
    return !!s.tls && (s.alpn === 'tds/8.0' || (target.port || 1433) === 1433);
  } catch { return false; }
}

async function analyze(target) {
  const res = { service: 'mssql', encrypted: false, protocolList: [], details: {}, findings: [], tls: false };
  const d = res.details;
  const add = (severity, category, title, detail) => res.findings.push({ severity, category, title, detail });
  try {
    const off = await prelogin(target, ENC.OFF);
    if (off.connectError) { res.error = off.error; return res; }

    if (off.encryption == null) {
      // No usable PRELOGIN reply: maybe TDS 8.0 strict (TLS first)
      d.prelogin = { ok: false, reason: off.tlsReply ? 'TLS reply' : off.parseError || off.reason };
      const s = await probeStrict(target);
      d.tds8 = s;
      if (s.tls) {
        d.strict = true; d.tdsVersion = '8.0';
        res.encrypted = true; res.tls = true; res.protocolList = ['TDS 8.0'];
        add('info', 'encryption', 'TDS 8.0 strict encryption',
          'The server requires TLS before any TDS traffic (SQL Server 2022+ strict mode); nothing is sent in plaintext. Run the TLS engine with target.tdsStrict = true.');
        return res;
      }
      res.error = `no PRELOGIN response (${d.prelogin.reason})`;
      return res;
    }

    d.prelogin = { ok: true };
    if (off.version) d.version = off.version;
    d.instopt = off.instopt ?? null;
    d.mars = off.mars ?? null;
    d.clientCertRequired = off.clientCertRequired;
    d.responseToClientOff = off.encryptionName;
    res.protocolList = ['TDS 7.x'];

    const notsup = await prelogin(target, ENC.NOT_SUP);
    d.responseToClientNotSup = notsup.encryptionName || null;

    let mode;
    if (off.encryption === ENC.NOT_SUP) mode = 'not_supported';
    else if (off.encryption === ENC.REQ || notsup.encryption === ENC.REQ) mode = 'required';
    else if (off.encryption === ENC.OFF || off.encryption === ENC.ON) mode = 'optional';
    else mode = 'unknown';
    d.encryptionMode = mode;
    d.plaintextClientsAccepted = notsup.encryption === ENC.NOT_SUP;

    if (mode !== 'not_supported') {
      const w = await probeWrappedTLS(target);
      d.tlsHandshake = w;
      res.tls = !!w.tls;
      // Informational: does the server also speak TDS 8.0 (TLS first)?
      const s = await probeStrict(target);
      d.tds8 = s;
      d.strict = false;
      if (s.tls) res.protocolList.push('TDS 8.0');
    }

    if (mode === 'not_supported') {
      res.encrypted = false;
      add('high', 'encryption', 'SQL Server does not support encryption',
        'The server answered ENCRYPT_NOT_SUP: no TLS is possible, so login credentials and all query data travel in plaintext. Install a certificate and enable encryption.');
    } else if (mode === 'required') {
      res.encrypted = true;
      add('info', 'encryption', 'Encryption required (Force Encryption)',
        'The server answers ENCRYPT_REQ: every connection is fully TLS encrypted.');
    } else if (mode === 'optional') {
      res.encrypted = true;
      add('medium', 'encryption', 'Encryption not enforced',
        'With a client that does not request encryption (ENCRYPT_OFF) only the login packet is TLS protected; queries and results are plaintext.'
        + (d.plaintextClientsAccepted ? ' A client announcing ENCRYPT_NOT_SUP is accepted with no encryption at all, so even the login (credentials) can be sent in plaintext.' : '')
        + ' Enable Force Encryption (or TDS 8.0 strict).');
    }
    if (d.clientCertRequired) add('info', 'authentication', 'Client certificate required', 'The server sets ENCRYPT_CLIENT_CERT.');
    if (off.version) {
      const v = off.version;
      if (v.endOfSupport && new Date(v.endOfSupport) < new Date()) {
        add('medium', 'version', `${v.product} is out of support`,
          `Version ${v.string}; extended support ended ${v.endOfSupport}. Older builds may lack TLS 1.2 support and security fixes.`);
      } else {
        add('info', 'version', `${v.product} (${v.string})`, v.endOfSupport ? `Extended support until ${v.endOfSupport}.` : 'Version reported in PRELOGIN.');
      }
    }
    if (res.tls === false && mode !== 'not_supported' && d.tlsHandshake && !d.tlsHandshake.tls) {
      add('low', 'encryption', 'TLS handshake over TDS failed',
        `The server announced encryption but no ServerHello was received for a TLS 1.2 ClientHello (${d.tlsHandshake.error || d.tlsHandshake.reason}).`);
    }
  } catch (e) { res.error = e.message; }
  return res;
}

module.exports = {
  detect, analyze, wrap, buildPrelogin, parsePreloginPayload, parsePreloginResponse, splitTDS,
  tdsPacket, tdsPackets, productFor, TDSTLSSocket, ENC, ENC_NAMES,
};
