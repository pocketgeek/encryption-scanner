'use strict';
// OpenVPN control-channel probe, hand-built (no openvpn binary, no node tls).
//
//  * Sends P_CONTROL_HARD_RESET_CLIENT_V2. A P_CONTROL_HARD_RESET_SERVER_V2 reply means the
//    control channel is NOT protected by tls-auth / tls-crypt / tls-crypt-v2 (anyone can
//    reach the server's TLS stack). Silence is consistent with an HMAC/encryption-wrapped
//    control channel (or a filter) and is reported as inconclusive.
//  * When the channel is open, runs TLS inside P_CONTROL_V1 packets using the OpenVPN
//    reliability layer (packet-ids, P_ACK_V1 / piggybacked acks, in-order reassembly,
//    retransmission over UDP). wrap()/wrapUdp()/openTunnel() return a socket-like object
//    carrying raw TLS records so the generic TLS scanner can run over it.
//
// Wire format (no tls-auth):
//   op<<3|key_id (1) | session_id (8) | ack_count (1) | ack pids (4*n) | [remote session_id (8) if n]
//   | packet_id (4, absent for P_ACK_V1) | payload
// TCP: every packet is prefixed with a 2-byte big-endian length.
const net = require('net');
const dgram = require('dgram');
const crypto = require('crypto');
const { EventEmitter } = require('events');
const { connect, interpret } = require('../tls/conn');
const { buildClientHello } = require('../tls/hello');
const { LEGACY_SUITE_IDS, TLS13_SUITE_IDS, suiteInfo } = require('../tls/ciphers');
const { versionName } = require('../tls/constants');
const { parseCertificate } = require('../x509');

const OP = {
  CONTROL_HARD_RESET_CLIENT_V1: 1, CONTROL_HARD_RESET_SERVER_V1: 2, CONTROL_SOFT_RESET_V1: 3,
  CONTROL_V1: 4, ACK_V1: 5, DATA_V1: 6, CONTROL_HARD_RESET_CLIENT_V2: 7,
  CONTROL_HARD_RESET_SERVER_V2: 8, DATA_V2: 9, CONTROL_HARD_RESET_CLIENT_V3: 10, CONTROL_WKC_V1: 11,
};
const OP_NAMES = Object.fromEntries(Object.entries(OP).map(([k, v]) => [v, `P_${k}`]));
const CONTROL_OPS = new Set([1, 2, 3, 4, 5, 7, 8, 10, 11]);
const MAX_ACKS = 4; // per packet (OpenVPN accepts up to 8, sends at most 4)
const WINDOW = 4; // unacknowledged packets in flight (OpenVPN keeps 6 send / 12 receive buffers)
const CHUNK = 1000; // TLS bytes per control packet (OpenVPN default tls-mtu is 1250)

const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };

/** Build a plain (no tls-auth) control packet. */
function buildPacket({ op, keyId = 0, sid, acks = [], remoteSid = null, pid = 0, payload = Buffer.alloc(0) }) {
  const parts = [Buffer.from([((op & 0x1f) << 3) | (keyId & 7)]), sid, Buffer.from([acks.length])];
  for (const a of acks) parts.push(u32(a));
  if (acks.length) parts.push(remoteSid || Buffer.alloc(8));
  if (op !== OP.ACK_V1) parts.push(u32(pid));
  parts.push(payload);
  return Buffer.concat(parts);
}

/** Parse a plain control packet. Returns null when malformed. Data packets return {op,keyId}. */
function parsePacket(buf) {
  if (!buf || buf.length < 1) return null;
  const op = buf[0] >> 3; const keyId = buf[0] & 7;
  if (!CONTROL_OPS.has(op)) return { op, keyId, data: true };
  try {
    let off = 1;
    const need = (n) => { if (buf.length < off + n) throw new Error('truncated'); };
    need(9);
    const sid = buf.subarray(off, off + 8); off += 8;
    const n = buf[off++];
    if (n > 8) return null;
    need(4 * n);
    const acks = [];
    for (let i = 0; i < n; i++) { acks.push(buf.readUInt32BE(off)); off += 4; }
    let remoteSid = null;
    if (n) { need(8); remoteSid = buf.subarray(off, off + 8); off += 8; }
    let pid = null;
    if (op !== OP.ACK_V1) { need(4); pid = buf.readUInt32BE(off); off += 4; }
    return { op, keyId, sid, acks, remoteSid, pid, payload: buf.subarray(off) };
  } catch { return null; }
}

/** Build a hard reset. V3 (tls-crypt-v2) carries a WKc we cannot produce; we send a size-plausible random one. */
function buildReset(sid, version = 2) {
  if (version === 3) {
    // tls-crypt wrapped header (op|sid|pid+time(8)|tag(32)|ciphertext) + WKc (tag 32 + enc key 256 + len 2)
    const hdr = Buffer.concat([Buffer.from([OP.CONTROL_HARD_RESET_CLIENT_V3 << 3]), sid, u32(1), u32(Math.floor(Date.now() / 1000))]);
    const wkcLen = 32 + 256 + 2;
    const wkc = crypto.randomBytes(wkcLen); wkc.writeUInt16BE(wkcLen, wkcLen - 2);
    return Buffer.concat([hdr, crypto.randomBytes(32 + 1 + 4), wkc]);
  }
  return buildPacket({ op: OP.CONTROL_HARD_RESET_CLIENT_V2, sid, pid: 0 });
}

// ---------------- transports: deliver whole OpenVPN packets ----------------
class TcpTransport extends EventEmitter {
  constructor(sock) {
    super();
    this.sock = sock; this.buf = Buffer.alloc(0); this.reliable = true;
    sock.on('data', (d) => {
      this.buf = Buffer.concat([this.buf, d]);
      while (this.buf.length >= 2) {
        const len = this.buf.readUInt16BE(0);
        if (this.buf.length < 2 + len) break;
        const pkt = this.buf.subarray(2, 2 + len); this.buf = this.buf.subarray(2 + len);
        this.emit('packet', pkt);
      }
    });
    sock.on('error', (e) => this.emit('error', e));
    sock.on('close', () => this.emit('close'));
  }
  send(pkt) { if (!this.sock.destroyed) this.sock.write(Buffer.concat([Buffer.from([pkt.length >> 8, pkt.length & 0xff]), pkt])); }
  close() { try { this.sock.destroy(); } catch { /* ignore */ } }
}

class UdpTransport extends EventEmitter {
  constructor(sock) {
    super();
    this.sock = sock; this.reliable = false; this.closed = false;
    sock.on('message', (m) => this.emit('packet', m));
    sock.on('error', (e) => this.emit('error', e));
    sock.on('close', () => { this.closed = true; this.emit('close'); });
  }
  send(pkt) { if (!this.closed) this.sock.send(pkt, (e) => { if (e) this.emit('error', e); }); }
  close() { if (!this.closed) { this.closed = true; try { this.sock.close(); } catch { /* ignore */ } } }
}

function udpSocket(target) {
  const ip = target.ip || target.host;
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket(net.isIPv6(ip) ? 'udp6' : 'udp4');
    const onErr = (e) => { try { sock.close(); } catch { /* ignore */ } reject(e); };
    sock.once('error', onErr);
    sock.connect(target.port || 1194, ip, () => { sock.removeListener('error', onErr); resolve(sock); });
  });
}

// ---------------- reliability layer + socket-like TLS stream ----------------
/**
 * Socket-like object carrying raw TLS bytes over the OpenVPN control channel.
 * Events: 'data' (TLS bytes), 'close', 'error'. Methods: write(buf), end(), destroy().
 */
class ControlChannel extends EventEmitter {
  constructor(transport, opts = {}) {
    super();
    this.t = transport;
    this.sid = crypto.randomBytes(8);
    this.remoteSid = null;
    this.keyId = 0;
    this.nextPid = 1; // pid 0 is the hard reset
    this.inflight = new Map(); // pid -> { payload, sent, tries }
    this.queue = [];
    this.pendingAcks = [];
    this.recvNext = 0; this.recvBuf = new Map();
    this.destroyed = false; this.closeEmitted = false;
    this.rto = opts.rto || 1000; this.maxTries = opts.maxTries || 6;
    this.resetVersion = opts.resetVersion || 2;
    this.serverReset = null;
    this.stats = { sent: 0, received: 0, retransmits: 0 };
    this.remoteAddress = opts.remoteAddress; this.remotePort = opts.remotePort;
    this._ackTimer = null; this._rtx = null;
    transport.on('packet', (p) => this._onPacket(p));
    transport.on('error', (e) => { if (!this.destroyed) { this.error = e; this._emitError(e); this.destroy(); } });
    transport.on('close', () => this.destroy());
  }

  /** Send the hard reset and wait for the server reset. Resolves {ok, reason}. */
  handshake(timeout) {
    return new Promise((resolve) => {
      let tries = 0; let timer;
      const reset = buildReset(this.sid, this.resetVersion);
      const finish = (v) => {
        clearTimeout(timer); this.removeListener('_reset', onReset);
        this.removeListener('close', onClose); this.removeListener('error', onClose);
        resolve(v);
      };
      const onReset = () => finish({ ok: true });
      const onClose = (e) => finish({ ok: false, reason: e && e.code === 'ECONNREFUSED' ? 'closed' : e ? 'error' : 'closed-by-peer', error: e });
      this.on('_reset', onReset); this.once('close', onClose); this.once('error', onClose);
      const per = this.t.reliable ? timeout : Math.max(400, Math.floor(timeout / 3));
      const send = () => {
        tries++;
        this.t.send(reset); this.stats.sent++;
        timer = setTimeout(() => (!this.t.reliable && tries < 3 ? send() : finish({ ok: false, reason: 'timeout' })), per);
      };
      send();
    });
  }

  _onPacket(buf) {
    if (this.destroyed) return;
    const p = parsePacket(buf);
    if (!p || p.data) return;
    this.stats.received++;
    if (p.op === OP.CONTROL_HARD_RESET_SERVER_V2 || p.op === OP.CONTROL_HARD_RESET_SERVER_V1) {
      if (!this.remoteSid) {
        this.remoteSid = Buffer.from(p.sid); this.keyId = p.keyId;
        this.serverReset = { op: OP_NAMES[p.op], sessionId: p.sid.toString('hex'), packetId: p.pid,
          acks: p.acks, ackedOurSession: !!(p.remoteSid && p.remoteSid.equals(this.sid)), payloadLength: p.payload.length };
      }
    }
    if (!this.remoteSid || !p.sid.equals(this.remoteSid)) return;
    if (p.acks.length && p.remoteSid && p.remoteSid.equals(this.sid)) {
      for (const a of p.acks) this.inflight.delete(a);
    }
    if (p.pid !== null) {
      this.pendingAcks.push(p.pid);
      if (p.pid >= this.recvNext && !this.recvBuf.has(p.pid)) this.recvBuf.set(p.pid, p);
      while (this.recvBuf.has(this.recvNext)) {
        const q = this.recvBuf.get(this.recvNext); this.recvBuf.delete(this.recvNext); this.recvNext++;
        if (q.op === OP.CONTROL_HARD_RESET_SERVER_V2 || q.op === OP.CONTROL_HARD_RESET_SERVER_V1) this.emit('_reset');
        else if (q.op === OP.CONTROL_V1 && q.payload.length) this.emit('data', Buffer.from(q.payload));
      }
      this._scheduleAck();
    }
    this._pump();
  }

  _emitError(e) { if (this.listenerCount('error')) this.emit('error', e); }

  _takeAcks() { return this.pendingAcks.splice(0, MAX_ACKS); }

  _sendControl(pid, payload) {
    const acks = this._takeAcks();
    this.t.send(buildPacket({ op: OP.CONTROL_V1, keyId: this.keyId, sid: this.sid, acks, remoteSid: this.remoteSid, pid, payload }));
    this.stats.sent++;
  }

  _scheduleAck() {
    if (this._ackTimer) return;
    this._ackTimer = setImmediate(() => {
      this._ackTimer = null;
      if (this.destroyed) return;
      this._pump();
      while (this.pendingAcks.length) {
        const acks = this._takeAcks();
        this.t.send(buildPacket({ op: OP.ACK_V1, keyId: this.keyId, sid: this.sid, acks, remoteSid: this.remoteSid }));
        this.stats.sent++;
      }
    });
  }

  _pump() {
    if (this.destroyed || !this.remoteSid) return;
    while (this.queue.length && this.inflight.size < WINDOW) {
      const payload = this.queue.shift();
      const pid = this.nextPid++;
      this.inflight.set(pid, { payload, sent: Date.now(), tries: 1 });
      this._sendControl(pid, payload);
    }
    if (!this.t.reliable && this.inflight.size && !this._rtx) {
      this._rtx = setInterval(() => this._retransmit(), Math.max(100, Math.floor(this.rto / 2)));
    }
  }

  _retransmit() {
    if (this.destroyed) return;
    if (!this.inflight.size) { clearInterval(this._rtx); this._rtx = null; return; }
    const now = Date.now();
    for (const [pid, e] of this.inflight) {
      if (now - e.sent < this.rto * Math.min(e.tries, 4)) continue;
      if (e.tries >= this.maxTries) { this.error = new Error('OpenVPN control channel: retransmit limit'); this._emitError(this.error); this.destroy(); return; }
      e.tries++; e.sent = now; this.stats.retransmits++;
      this._sendControl(pid, e.payload);
    }
  }

  // ---- socket-like API ----
  write(data, cb) {
    if (this.destroyed) return false;
    const b = typeof data === 'string' ? Buffer.from(data, 'latin1') : Buffer.from(data);
    for (let off = 0; off < b.length; off += CHUNK) this.queue.push(b.subarray(off, off + CHUNK));
    this._pump();
    if (typeof cb === 'function') setImmediate(cb);
    return true;
  }
  end(data) { if (data) this.write(data); setTimeout(() => this.destroy(), 50); }
  destroy() {
    if (this.destroyed) return;
    this.destroyed = true;
    clearInterval(this._rtx); this._rtx = null;
    if (this._ackTimer) { clearImmediate(this._ackTimer); this._ackTimer = null; }
    // courtesy: acknowledge what we received so the server does not keep retransmitting
    try {
      while (this.remoteSid && this.pendingAcks.length) {
        this.t.send(buildPacket({ op: OP.ACK_V1, keyId: this.keyId, sid: this.sid, acks: this._takeAcks(), remoteSid: this.remoteSid }));
      }
    } catch { /* ignore */ }
    this.t.close();
    if (!this.closeEmitted) { this.closeEmitted = true; setImmediate(() => this.emit('close', !!this.error)); }
  }
  get writable() { return !this.destroyed; }
  setNoDelay() { return this; }
  setTimeout() { return this; }
  setKeepAlive() { return this; }
  ref() { return this; }
  unref() { return this; }
}

/** Wrap a connected TCP net.Socket. Resolves the socket-like channel; throws if the server never answers. */
async function wrap(sock, target = {}, opts = {}) {
  const ch = new ControlChannel(new TcpTransport(sock), { ...opts, remoteAddress: sock.remoteAddress, remotePort: sock.remotePort });
  const r = await ch.handshake(target.readTimeout || 5000);
  if (!r.ok) { ch.destroy(); const e = new Error(`OpenVPN hard reset not answered (${r.reason})`); e.code = 'EOVPNRESET'; e.reason = r.reason; throw e; }
  return ch;
}

/** Same over UDP: creates a connected dgram socket. */
async function wrapUdp(target, opts = {}) {
  const sock = await udpSocket(target);
  const ch = new ControlChannel(new UdpTransport(sock), { ...opts, remoteAddress: target.ip || target.host, remotePort: target.port });
  const r = await ch.handshake(target.readTimeout || 5000);
  if (!r.ok) {
    ch.destroy();
    const e = new Error(`OpenVPN hard reset not answered (${r.reason})`);
    e.code = r.reason === 'closed' ? 'ECONNREFUSED' : 'EOVPNRESET'; e.reason = r.reason; throw e;
  }
  return ch;
}

/** Connect (tcp or udp per target.transport) and wrap. */
async function openTunnel(target, opts = {}) {
  if (target.transport === 'udp') return wrapUdp(target, opts);
  const sock = await connect(target.ip || target.host, target.port || 1194, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats);
  return wrap(sock, target, opts);
}

/** Send a hard reset (v2 or v3) and classify: reply | silence | closed | closed-by-peer | error. */
async function probeReset(target, version = 2) {
  let ch;
  try {
    if (target.transport === 'udp') ch = new ControlChannel(new UdpTransport(await udpSocket(target)), { resetVersion: version });
    else {
      const sock = await connect(target.ip || target.host, target.port || 1194, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats);
      ch = new ControlChannel(new TcpTransport(sock), { resetVersion: version });
    }
  } catch (e) { return { state: e.code === 'ECONNREFUSED' ? 'closed' : 'error', error: e.message }; }
  const r = await ch.handshake(Math.min(target.readTimeout || 5000, 6000));
  ch.destroy();
  if (r.ok) return { state: 'reply', serverReset: ch.serverReset };
  if (r.reason === 'timeout') return { state: 'silence' };
  return { state: r.reason, error: r.error && (r.error.code || r.error.message) };
}

// ---------------- TLS over the tunnel ----------------
function x25519Share() {
  const x = crypto.generateKeyPairSync('x25519');
  return Buffer.from(x.publicKey.export({ format: 'jwk' }).x, 'base64url');
}

/** One ClientHello through a fresh tunnel; returns interpret() output (+ error). */
async function tlsProbe(target, helloOpts) {
  let ch;
  try { ch = await openTunnel(target); } catch (e) { return { error: e.message, tunnelError: true }; }
  try {
    const hello = buildClientHello(helloOpts);
    return await new Promise((resolve) => {
      let buf = Buffer.alloc(0);
      const done = (extra) => { clearTimeout(timer); ch.removeAllListeners('data'); const r = interpret(buf, { stopAtServerHello: false }); resolve({ ...r, ...extra }); };
      const timer = setTimeout(() => done({ reason: 'timeout' }), target.readTimeout || 8000);
      ch.on('data', (d) => { buf = Buffer.concat([buf, d]); if (interpret(buf).done) done({ reason: 'match' }); });
      ch.once('close', () => done({ reason: 'closed' }));
      ch.on('error', () => {});
      ch.write(hello.record);
    });
  } finally { ch.destroy(); }
}

function summarize(r) {
  if (!r || r.error || !r.serverHello) {
    const out = { accepted: false, alert: r && r.alert ? r.alert.name : null, error: r && r.error, reason: r && r.reason };
    // Over UDP OpenVPN frees the session on a TLS failure before its alert is sent: silence = rejected.
    if (r && r.reason === 'timeout' && !r.bytes) out.note = 'no TLS reply (OpenVPN drops the session silently on handshake failure over UDP)';
    return out;
  }
  const sh = r.serverHello; const c = suiteInfo(sh.cipher);
  return { accepted: true, version: versionName(sh.version), versionId: sh.version, cipher: c.name, cipherId: sh.cipher, strength: c.strength };
}

const TLS_ATTEMPTS = [
  { key: 'tls13', label: 'TLS 1.3', hello: () => ({ version: 0x0304, tls13: true, ciphers: TLS13_SUITE_IDS.filter((x) => x < 0x1400), groups: [29, 23, 24], keyShares: [{ group: 29, key: x25519Share() }] }) },
  { key: 'tls12', label: 'TLS 1.2', hello: () => ({ version: 0x0303, ciphers: LEGACY_SUITE_IDS }) },
  { key: 'tls11', label: 'TLS 1.1', hello: () => ({ version: 0x0302, ciphers: LEGACY_SUITE_IDS }) },
  { key: 'tls10', label: 'TLS 1.0', hello: () => ({ version: 0x0301, ciphers: LEGACY_SUITE_IDS }) },
];

// ---------------- module contract ----------------
async function detect(target) {
  try { return (await probeReset(target, 2)).state === 'reply'; } catch { return false; }
}

async function analyze(target, opts = {}) {
  const transport = target.transport === 'udp' ? 'udp' : 'tcp';
  const res = { service: 'openvpn', encrypted: null, protocolList: [], details: { transport }, findings: [] };
  const add = (severity, title, detail) => res.findings.push({ severity, category: 'openvpn', title, detail });
  try {
    const t = { ...target, transport };
    const v2 = await probeReset(t, 2);
    res.details.hardResetV2 = v2.state;
    if (v2.state === 'closed') { res.details.state = 'closed'; res.error = transport === 'udp' ? 'port closed (ICMP unreachable)' : 'connection refused'; return res; }
    if (v2.state === 'error') { res.details.state = 'error'; res.error = v2.error; return res; }
    if (v2.state !== 'reply') {
      // Silence (or TCP close) on an open port: tls-auth / tls-crypt / tls-crypt-v2, a filter, or not OpenVPN.
      const v3 = await probeReset(t, 3);
      res.details.hardResetV3 = v3.state;
      res.details.state = transport === 'udp' ? 'open|filtered' : 'open';
      res.details.controlChannelAuth = 'likely tls-auth/tls-crypt (unconfirmed)';
      add('info', 'OpenVPN control channel did not answer an unauthenticated reset',
        `No reply to P_CONTROL_HARD_RESET_CLIENT_V2${v3.state ? '/V3' : ''} (${v2.state}). This is what an OpenVPN server with tls-auth, tls-crypt or tls-crypt-v2 does `
        + '(packets without a valid HMAC/encryption are dropped), which is the recommended configuration. It is also what a firewall or a non-OpenVPN '
        + 'service would do, so the result is inconclusive; the TLS configuration cannot be assessed without the static key.');
      return res;
    }
    res.encrypted = true;
    res.protocolList = ['OpenVPN'];
    res.details.state = 'open';
    res.details.controlChannelAuth = 'none';
    res.details.serverSessionId = v2.serverReset.sessionId;
    res.details.serverReset = v2.serverReset;
    add('medium', 'OpenVPN control channel without tls-auth/tls-crypt',
      'The server answered an unauthenticated P_CONTROL_HARD_RESET_CLIENT_V2. Without tls-auth, tls-crypt or tls-crypt-v2 anyone can fingerprint the service, '
      + `start TLS handshakes (CPU exhaustion / DoS${transport === 'udp' ? ', UDP reflection' : ''}) and reach the server's TLS stack and certificate parser directly. `
      + 'Enable tls-crypt (or tls-crypt-v2) so packets without the pre-shared key are dropped.');

    // TLS inside the control channel
    const tls = {};
    let anyTLS = false;
    for (const a of TLS_ATTEMPTS) {
      const r = await tlsProbe(t, a.hello());
      tls[a.key] = summarize(r);
      if (tls[a.key].accepted) anyTLS = true;
      if (a.key === 'tls12' && r.certs && r.certs.length) {
        tls.certificate = parseCertificate(r.certs[0]);
        tls.chainLength = r.certs.length;
      }
      if (r.ske && a.key === 'tls12') tls.serverKeyExchange = { type: r.ske.type, bits: r.ske.bits, group: r.ske.group };
      if (r.tunnelError && a.key === 'tls13') { tls.tunnelError = r.error; break; }
    }
    res.details.tls = tls;
    if (anyTLS) {
      res.tls = true;
      const max = ['tls13', 'tls12', 'tls11', 'tls10'].find((k) => tls[k].accepted && tls[k].versionId === { tls13: 0x0304, tls12: 0x0303, tls11: 0x0302, tls10: 0x0301 }[k]);
      res.details.tlsMaxVersion = max ? tls[max].version : null;
      for (const [k, v] of [['tls10', 0x0301], ['tls11', 0x0302]]) {
        if (tls[k].accepted && tls[k].versionId === v) add('medium', `OpenVPN control channel accepts ${tls[k].version}`, 'Set tls-version-min 1.2 (default since OpenVPN 2.6).');
      }
      for (const k of ['tls12', 'tls13']) {
        const s = tls[k];
        if (s.accepted && (s.strength === 'insecure' || s.strength === 'weak')) {
          add(s.strength === 'insecure' ? 'high' : 'medium', `OpenVPN control channel negotiates ${s.strength} cipher ${s.cipher}`, 'Restrict --tls-cipher / --tls-ciphersuites to AEAD ECDHE suites.');
        }
      }
    } else {
      res.details.tlsError = 'no ServerHello received through the control channel';
    }
  } catch (e) { res.error = e.message; }
  return res;
}

module.exports = { detect, analyze, wrap, wrapUdp, openTunnel, probeReset, buildPacket, parsePacket, buildReset, ControlChannel, OP, OP_NAMES };
