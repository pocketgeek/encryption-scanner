'use strict';
// Raw TCP transport plus a single "probe" = connect, (STARTTLS), send a hand-built
// ClientHello, and parse the server's plaintext handshake flight.
const net = require('net');
const { negotiate, STARTTLS } = require('./starttls');
const { CONTENT, HS, ALERTS } = require('./constants');
const { splitRecords, splitHandshake, parseServerHello, parseCertificates,
  parseServerKeyExchange, parseSSLv2ServerHello, looksLikeTLS } = require('./parser');
const { buildClientHello, buildSSLv2Hello } = require('./hello');
const { suiteInfo } = require('./ciphers');

class IO {
  constructor(sock, timeout) {
    this.sock = sock; this.timeout = timeout;
    this.buf = Buffer.alloc(0); this.closed = false; this.waiter = null;
    sock.on('data', (d) => { this.buf = Buffer.concat([this.buf, d]); this._check(); });
    sock.on('close', () => { this.closed = true; this._check(); });
    sock.on('error', (e) => { this.error = e; this.closed = true; this._check(); });
  }
  _check() {
    const w = this.waiter;
    if (!w) return;
    let match = false;
    try { match = w.pred(this.buf); } catch { match = false; }
    if (match) return this._finish('match');
    if (this.closed) return this._finish(this.error ? 'error' : 'closed');
  }
  _finish(reason) {
    const w = this.waiter; this.waiter = null;
    clearTimeout(w.timer);
    const data = this.buf; this.buf = Buffer.alloc(0);
    w.resolve({ data, reason, error: this.error });
  }
  /** Resolves with { data, reason: match|closed|timeout|error }. Never rejects. */
  read(pred, timeout = this.timeout) {
    return new Promise((resolve) => {
      this.waiter = { pred, resolve, timer: setTimeout(() => this._finish('timeout'), timeout) };
      this._check();
    });
  }
  /** For STARTTLS dialogs: throws unless the predicate matched. */
  async readUntil(pred, timeout) {
    const r = await this.read(pred, timeout);
    if (r.reason !== 'match') throw new Error(`preamble ${r.reason}: ${r.data.toString('latin1').trim().slice(0, 100)}`);
    return r.data;
  }
  write(d) { if (!this.closed) this.sock.write(typeof d === 'string' ? Buffer.from(d, 'latin1') : d); }
  close() { try { this.sock.destroy(); } catch { /* ignore */ } }
}

/**
 * Connect with retries. Each retry is a brand-new connection (new source port): some
 * load balancers / firewalls drop whole flows, so retransmitting on the same flow does
 * not help but a fresh one usually does. A refused connection is final.
 * `stats` (optional) counts { ok, failed } attempts for reporting.
 */
async function connect(host, port, timeout, retries = 0, stats = null) {
  let last;
  for (let i = 0; i <= retries; i++) {
    // Adaptive timeout: once we know this endpoint's connect time, a dropped connection
    // is detected after ~8x that (min 400 ms) instead of the full configured timeout.
    // The final attempt always gets the full timeout.
    const t = stats && stats.rtt && i < retries ? Math.min(timeout, Math.max(400, stats.rtt * 8)) : timeout;
    try {
      const t0 = Date.now();
      const s = await connectOnce(host, port, t);
      if (stats) {
        stats.ok++;
        const ms = Date.now() - t0;
        stats.rtt = stats.rtt ? Math.round(stats.rtt * 0.8 + ms * 0.2) : ms;
      }
      return s;
    } catch (e) {
      last = e;
      if (stats) stats.failed++;
      if (e.code === 'ECONNREFUSED') break;
      if (i < retries) await new Promise((r) => setTimeout(r, 150 * (i + 1)));
    }
  }
  throw last;
}

function connectOnce(host, port, timeout) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host, port });
    sock.setNoDelay(true);
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('connect timeout')); }, timeout);
    sock.once('connect', () => { clearTimeout(timer); resolve(sock); });
    sock.once('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

/** Connect and run any STARTTLS preamble. Returns an IO. */
async function open(target) {
  // UDP protocols (OpenVPN over UDP) supply a datagram transport that looks like a socket.
  let sock = target.wrapUdp
    ? await target.wrapUdp(target).catch((e) => { e.preamble = true; throw e; })
    : await connect(target.ip || target.host, target.port, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats);
  // Protocol wrapper (MSSQL TDS, VNC VeNCrypt, OpenVPN control channel ...): runs the
  // protocol's own preamble and returns a socket-like object carrying raw TLS records.
  if (target.wrap) {
    try { sock = await target.wrap(sock, target); }
    catch (e) { try { sock.destroy(); } catch { /* ignore */ } e.preamble = true; throw e; }
  }
  const io = new IO(sock, target.readTimeout || 8000);
  if (target.service && STARTTLS.has(target.service)) {
    try { await negotiate(target.service, io, target.sni || target.host); }
    catch (e) { io.close(); e.preamble = true; throw e; }
  }
  return io;
}

/** Interprets a server flight (plaintext part). */
function interpret(buf, opts = {}) {
  const res = { tls: looksLikeTLS(buf), bytes: buf.length, alert: null, serverHello: null,
    certs: null, ske: null, ocspStapled: false, done: false, encrypted: false };
  const { records } = splitRecords(buf);
  let hs = Buffer.alloc(0);
  for (const rec of records) {
    if (rec.type === CONTENT.ALERT && rec.payload.length >= 2 && !res.encrypted) {
      res.alert = { level: rec.payload[0], code: rec.payload[1], name: ALERTS[rec.payload[1]] || `alert_${rec.payload[1]}` };
      res.done = true;
      break;
    }
    if (rec.type === CONTENT.HANDSHAKE && !res.encrypted) hs = Buffer.concat([hs, rec.payload]);
    if (rec.type === CONTENT.APPLICATION_DATA) { res.encrypted = true; }
  }
  const { msgs } = splitHandshake(hs);
  res.messages = msgs.map((m) => m.type);
  for (const m of msgs) {
    try {
      if (m.type === HS.SERVER_HELLO) {
        res.serverHello = parseServerHello(m.body);
        res.serverHelloRaw = m.raw;
        if (opts.stopAtServerHello || res.serverHello.version === 0x0304 || res.serverHello.isHRR) res.done = true;
      } else if (m.type === HS.CERTIFICATE && res.serverHello && res.serverHello.version < 0x0304) {
        res.certs = parseCertificates(m.body, false);
      } else if (m.type === HS.SERVER_KEY_EXCHANGE && res.serverHello) {
        res.ske = parseServerKeyExchange(m.body, suiteInfo(res.serverHello.cipher).kx, res.serverHello.version);
      } else if (m.type === HS.CERTIFICATE_STATUS) {
        res.ocspStapled = true;
      } else if (m.type === HS.SERVER_HELLO_DONE) {
        res.done = true;
      }
    } catch (e) { res.parseError = e.message; res.done = true; }
  }
  // Non-TLS reply (e.g. HTTP error page) - nothing more will come that we can use
  if (buf.length >= 5 && !res.tls) res.done = true;
  return res;
}

/**
 * One handshake probe. helloOpts are passed to buildClientHello.
 * Returns interpret() output plus { reason, error, offered }.
 */
async function probe(target, helloOpts, opts = {}) {
  let io;
  try { io = await open(target); }
  catch (e) { return { connectError: !e.preamble, preambleError: !!e.preamble, error: e.message }; }
  try {
    const hello = buildClientHello({ sni: target.sni, ...helloOpts });
    io.write(hello.record);
    const r = await io.read((buf) => interpret(buf, opts).done);
    const res = interpret(r.data, opts);
    res.reason = r.reason;
    if (r.error) res.error = r.error.code || r.error.message;
    res.clientHello = hello.handshake;
    return res;
  } finally { io.close(); }
}

async function probeSSLv2(target, cipherKinds) {
  let io;
  try { io = await open(target); }
  catch (e) { return { connectError: !e.preamble, preambleError: !!e.preamble, error: e.message }; }
  try {
    io.write(buildSSLv2Hello(cipherKinds));
    const r = await io.read((buf) => {
      if (buf.length && (buf[0] === 21 || buf[0] === 22) && buf[1] === 3) return true; // TLS alert/hello
      try { return !!parseSSLv2ServerHello(buf); } catch { return true; }
    });
    let sh = null;
    try { sh = parseSSLv2ServerHello(r.data); } catch { /* not SSLv2 */ }
    if (sh && !sh.error && sh.version === 0x0002) return { supported: true, ...sh };
    return { supported: false, reason: r.reason, detail: sh && sh.error };
  } finally { io.close(); }
}

module.exports = { IO, connect, connectOnce, open, probe, probeSSLv2, interpret };
