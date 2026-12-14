'use strict';
// Hand-written SSH transport (RFC 4253) up to the server's key-exchange reply:
// banner, KEXINIT parsing, and one key exchange per host-key type to read the
// server's public host keys. node:crypto supplies only DH/ECDH key generation
// and the SHA-256 fingerprint.
const crypto = require('crypto');
const { connect, IO } = require('../tls/conn');
const { bitLength } = require('../tls/parser');
const A = require('./algorithms');

const MSG = { DISCONNECT: 1, IGNORE: 2, UNIMPLEMENTED: 3, DEBUG: 4, KEXINIT: 20, NEWKEYS: 21,
  KEXDH_INIT: 30, KEXDH_REPLY: 31, GEX_GROUP: 31, GEX_INIT: 32, GEX_REPLY: 33, GEX_REQUEST: 34 };
const CLIENT_BANNER = 'SSH-2.0-TLSScanner_1.0';

// ---------- wire helpers ----------
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
const sshString = (b) => { b = Buffer.isBuffer(b) ? b : Buffer.from(b); return Buffer.concat([u32(b.length), b]); };
const nameList = (arr) => sshString(arr.join(','));
function mpint(buf) {
  let i = 0; while (i < buf.length - 1 && buf[i] === 0) i++;
  buf = buf.subarray(i);
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0]), buf]);
  return sshString(buf);
}
function bigToBuf(n) { let h = n.toString(16); if (h.length % 2) h = '0' + h; return Buffer.from(h, 'hex'); }
function modPow(b, e, m) { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = (r * b) % m; e >>= 1n; b = (b * b) % m; } return r; }

class SReader {
  constructor(b) { this.b = b; this.o = 0; }
  get left() { return this.b.length - this.o; }
  byte() { if (this.left < 1) throw new Error('truncated'); return this.b[this.o++]; }
  u32() { if (this.left < 4) throw new Error('truncated'); const v = this.b.readUInt32BE(this.o); this.o += 4; return v; }
  bytes(n) { if (this.left < n) throw new Error('truncated'); const v = this.b.subarray(this.o, this.o + n); this.o += n; return v; }
  string() { return this.bytes(this.u32()); }
  list() { const s = this.string().toString('latin1'); return s ? s.split(',') : []; }
}

function packet(payload) {
  let pad = 8 - ((payload.length + 5) % 8);
  if (pad < 4) pad += 8;
  return Buffer.concat([u32(payload.length + pad + 1), Buffer.from([pad]), payload, crypto.randomBytes(pad)]);
}

/** Splits unencrypted binary packets. Returns { payloads[], rest }. */
function splitPackets(buf) {
  const payloads = []; let o = 0;
  while (buf.length - o >= 5) {
    const len = buf.readUInt32BE(o);
    // Encrypted packets (after NEWKEYS) look like garbage: keep what we already have.
    if (len > 256 * 1024 || len < 5) { if (payloads.length) break; throw new Error('invalid SSH packet length'); }
    if (buf.length - o - 4 < len) break;
    const padLen = buf[o + 4];
    payloads.push(buf.subarray(o + 5, o + 4 + len - padLen));
    o += 4 + len;
  }
  return { payloads, rest: buf.subarray(o) };
}

function kexinitPayload(lists, strict = false) {
  const kex = [...lists.kex, 'ext-info-c', ...(strict ? ['kex-strict-c-v00@openssh.com'] : [])];
  return Buffer.concat([Buffer.from([MSG.KEXINIT]), crypto.randomBytes(16), nameList(kex), nameList(lists.hostkey),
    nameList(lists.cipher), nameList(lists.cipher), nameList(lists.mac), nameList(lists.mac),
    nameList(lists.compression), nameList(lists.compression), nameList([]), nameList([]), Buffer.from([0]), u32(0)]);
}

function parseKexinit(payload) {
  const r = new SReader(payload);
  r.byte(); r.bytes(16);
  return { kex: r.list(), hostkey: r.list(), cipherC2S: r.list(), cipherS2C: r.list(), macC2S: r.list(), macS2C: r.list(),
    compressionC2S: r.list(), compressionS2C: r.list(), langC2S: r.list(), langS2C: r.list(), firstKexFollows: r.byte() !== 0 };
}

/** Parse a public host key blob. */
function parseHostKey(blob) {
  const r = new SReader(blob);
  let type = r.string().toString('latin1');
  const k = { type, fingerprint: 'SHA256:' + crypto.createHash('sha256').update(blob).digest('base64').replace(/=+$/, '') };
  if (/-cert-v0[01]@openssh\.com$/.test(type)) { k.certificate = true; r.string(); type = type.replace(/-cert-v0[01]@openssh\.com$/, ''); }
  try {
    if (type === 'ssh-rsa') { r.string(); k.bits = bitLength(r.string()); k.keyType = 'RSA'; }
    else if (type === 'ssh-dss') { k.bits = bitLength(r.string()); k.keyType = 'DSA'; }
    else if (type.startsWith('ecdsa-sha2-')) { const c = r.string().toString(); k.keyType = 'ECDSA'; k.curve = c; k.bits = { nistp256: 256, nistp384: 384, nistp521: 521 }[c] || 0; }
    else if (type === 'ssh-ed25519' || type === 'sk-ssh-ed25519@openssh.com') { k.keyType = 'Ed25519'; k.bits = 256; }
    else if (type === 'ssh-ed448') { k.keyType = 'Ed448'; k.bits = 456; }
    else if (type.startsWith('sk-ecdsa')) { k.keyType = 'ECDSA-SK'; k.bits = 256; }
  } catch { /* partial */ }
  return k;
}

// ---------- session ----------
class Session {
  constructor(target) { this.t = target; this.pending = Buffer.alloc(0); }
  async open() {
    const sock = await connect(this.t.ip || this.t.host, this.t.port, this.t.connectTimeout || 5000, this.t.connectRetries ?? 0, this.t.stats);
    this.io = new IO(sock, this.t.readTimeout || 8000);
  }
  /** Reads lines until "SSH-..." banner. Returns { banner, preamble[] }. */
  async banner() {
    const r = await this.io.read((b) => /(^|\n)SSH-[^\n]*\n/.test(b.toString('latin1')), this.t.readTimeout || 8000);
    const text = r.data.toString('latin1');
    const m = text.match(/(^|\n)(SSH-[^\r\n]*)\r?\n/);
    if (!m) throw new Error(r.reason === 'match' ? 'no SSH banner' : `no SSH banner (${r.reason})`);
    const end = text.indexOf(m[2]) + m[0].length - m[1].length;
    this.pending = r.data.subarray(Buffer.byteLength(text.slice(0, end), 'latin1'));
    const pre = text.slice(0, text.indexOf(m[2])).split(/\r?\n/).filter(Boolean);
    return { banner: m[2], preamble: pre };
  }
  write(b) { this.io.write(b); }
  /** Next payload of interest (skips IGNORE/DEBUG). Throws on DISCONNECT. */
  async next() {
    for (;;) {
      const { payloads, rest } = splitPackets(this.pending);
      if (payloads.length) {
        // keep the unread remainder
        const first = payloads[0];
        const used = 4 + this.pending.readUInt32BE(0);
        this.pending = this.pending.subarray(used);
        void rest;
        if (first[0] === MSG.IGNORE || first[0] === MSG.DEBUG) continue;
        if (first[0] === MSG.DISCONNECT) {
          const r = new SReader(first.subarray(1)); const code = r.u32(); const why = r.string().toString();
          throw new Error(`server disconnected (${code}): ${why}`);
        }
        return first;
      }
      const r = await this.io.read((b) => { try { return splitPackets(Buffer.concat([this.pending, b])).payloads.length > 0; } catch { return true; } });
      this.pending = Buffer.concat([this.pending, r.data]);
      if (r.reason !== 'match') throw new Error(`connection ${r.reason} during key exchange`);
    }
  }
  close() { if (this.io) this.io.close(); }
}

const DH_GROUPS = {
  'diffie-hellman-group1-sha1': 'modp2', 'diffie-hellman-group14-sha1': 'modp14', 'diffie-hellman-group14-sha256': 'modp14',
  'diffie-hellman-group15-sha512': 'modp15', 'diffie-hellman-group16-sha512': 'modp16',
  'diffie-hellman-group17-sha512': 'modp17', 'diffie-hellman-group18-sha512': 'modp18',
};
const ECDH = { 'ecdh-sha2-nistp256': 'prime256v1', 'ecdh-sha2-nistp384': 'secp384r1', 'ecdh-sha2-nistp521': 'secp521r1' };
const KEX_PREFERENCE = ['curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256', 'ecdh-sha2-nistp384',
  'ecdh-sha2-nistp521', 'diffie-hellman-group14-sha256', 'diffie-hellman-group16-sha512', 'diffie-hellman-group18-sha512',
  'diffie-hellman-group15-sha512', 'diffie-hellman-group17-sha512', 'diffie-hellman-group14-sha1',
  'diffie-hellman-group-exchange-sha256', 'diffie-hellman-group-exchange-sha1', 'diffie-hellman-group1-sha1'];

function kexInitMessage(kex) {
  if (kex.startsWith('curve25519')) return Buffer.concat([Buffer.from([MSG.KEXDH_INIT]), sshString(crypto.randomBytes(32))]);
  if (ECDH[kex]) { const e = crypto.createECDH(ECDH[kex]); e.generateKeys(); return Buffer.concat([Buffer.from([MSG.KEXDH_INIT]), sshString(e.getPublicKey())]); }
  if (DH_GROUPS[kex]) { const d = crypto.getDiffieHellman(DH_GROUPS[kex]); d.generateKeys(); return Buffer.concat([Buffer.from([MSG.KEXDH_INIT]), mpint(d.getPublicKey())]); }
  return null;
}

/** Connect, exchange banners, send our KEXINIT, read the server's KEXINIT. */
async function hello(target, lists) {
  const s = new Session(target);
  await s.open();
  try {
    const b = await s.banner();
    s.bannerInfo = b;
    if (!/^SSH-(2\.0|1\.99)-/.test(b.banner)) return { s, banner: b };
    s.write(Buffer.from(`${CLIENT_BANNER}\r\n`));
    s.write(packet(kexinitPayload(lists)));
    const p = await s.next();
    if (p[0] !== MSG.KEXINIT) throw new Error(`expected KEXINIT, got message ${p[0]}`);
    return { s, banner: b, kexinit: parseKexinit(p) };
  } catch (e) { s.close(); throw e; }
}

/** Full key exchange restricted to one host-key algorithm; returns the parsed host key. */
async function fetchHostKey(target, server, hostkeyAlg) {
  const kex = KEX_PREFERENCE.find((k) => server.kex.includes(k));
  if (!kex) throw new Error('no supported key exchange in common');
  const lists = { kex: [kex], hostkey: [hostkeyAlg], cipher: server.cipherC2S, mac: server.macC2S.length ? server.macC2S : ['none'], compression: server.compressionC2S };
  const { s } = await hello(target, lists);
  try {
    if (kex.startsWith('diffie-hellman-group-exchange')) {
      s.write(packet(Buffer.concat([Buffer.from([MSG.GEX_REQUEST]), u32(2048), u32(3072), u32(8192)])));
      const g = await s.next();
      if (g[0] !== MSG.GEX_GROUP) throw new Error(`expected GEX group, got ${g[0]}`);
      const r = new SReader(g.subarray(1));
      const p = BigInt('0x' + r.string().toString('hex')); const gen = BigInt('0x' + r.string().toString('hex'));
      const x = BigInt('0x' + crypto.randomBytes(32).toString('hex'));
      s.write(packet(Buffer.concat([Buffer.from([MSG.GEX_INIT]), mpint(bigToBuf(modPow(gen, x, p)))])));
      const rep = await s.next();
      if (rep[0] !== MSG.GEX_REPLY) throw new Error(`expected GEX reply, got ${rep[0]}`);
      return { ...parseHostKey(new SReader(rep.subarray(1)).string()), alg: hostkeyAlg, kex };
    }
    s.write(packet(kexInitMessage(kex)));
    const rep = await s.next();
    if (rep[0] !== MSG.KEXDH_REPLY) throw new Error(`expected KEX reply, got ${rep[0]}`);
    return { ...parseHostKey(new SReader(rep.subarray(1)).string()), alg: hostkeyAlg, kex };
  } finally { s.close(); }
}

/** Ask for a small group-exchange modulus; returns the size the server actually sends. */
async function gexModulus(target, server, kex, min, n, max) {
  const lists = { kex: [kex], hostkey: server.hostkey, cipher: server.cipherC2S, mac: server.macC2S, compression: server.compressionC2S };
  const { s } = await hello(target, lists);
  try {
    s.write(packet(Buffer.concat([Buffer.from([MSG.GEX_REQUEST]), u32(min), u32(n), u32(max)])));
    const g = await s.next();
    if (g[0] !== MSG.GEX_GROUP) return null;
    return bitLength(new SReader(g.subarray(1)).string());
  } catch { return null; } finally { s.close(); }
}

/** Host-key algorithm name -> underlying key type, used to avoid duplicate key fetches. */
function keyFamily(alg) {
  const base = alg.replace(/-cert-v0[01]@openssh\.com$/, '');
  if (['ssh-rsa', 'rsa-sha2-256', 'rsa-sha2-512'].includes(base)) return alg === base ? 'rsa' : 'rsa-cert';
  return alg;
}

/** Full SSH analysis of one endpoint. */
async function analyzeSSH(target, opts = {}) {
  const out = { banner: null, protocolVersion: null, software: null, ssh1: false, ssh2: false, algorithms: null,
    hostKeys: [], features: {}, errors: [] };
  let first;
  try { first = await hello(target, A.ALL); }
  catch (e) { out.errors.push(e.message); return out; }
  const { s, banner, kexinit } = first;
  s.close();
  out.banner = banner.banner;
  if (banner.preamble.length) out.preamble = banner.preamble.slice(0, 5);
  const m = banner.banner.match(/^SSH-([\d.]+)-(\S*)\s*(.*)$/);
  if (m) { out.protocolVersion = m[1]; out.software = m[2]; if (m[3]) out.comment = m[3]; }
  out.ssh1 = /^1\./.test(out.protocolVersion || '');
  out.ssh2 = out.protocolVersion === '2.0' || out.protocolVersion === '1.99';
  if (!kexinit) return out;

  const rateAll = (table, list, pre) => list.map((n) => A.rate(table, n, pre));
  const realKex = kexinit.kex.filter((k) => !A.KEX_SIGNALS.has(k));
  const ciphers = [...new Set([...kexinit.cipherS2C, ...kexinit.cipherC2S])];
  const macs = [...new Set([...kexinit.macS2C, ...kexinit.macC2S])];
  out.algorithms = {
    kex: rateAll(A.KEX, realKex, A.KEX_PREFIX),
    hostkey: rateAll(A.HOSTKEY, kexinit.hostkey),
    cipher: rateAll(A.CIPHER, ciphers),
    mac: rateAll(A.MAC, macs),
    compression: rateAll(A.COMPRESSION, [...new Set([...kexinit.compressionS2C, ...kexinit.compressionC2S])]),
  };
  if (kexinit.cipherC2S.join() !== kexinit.cipherS2C.join() || kexinit.macC2S.join() !== kexinit.macS2C.join()) out.features.asymmetricAlgorithms = true;
  out.features.strictKex = kexinit.kex.some((k) => /^kex-strict-s/.test(k));
  out.features.extInfo = kexinit.kex.includes('ext-info-s');
  // Terrapin: ChaCha20-Poly1305 or (CBC + EtM MAC) without strict key exchange
  const chacha = ciphers.includes('chacha20-poly1305@openssh.com');
  const cbcEtm = ciphers.some((c) => /-cbc/.test(c)) && macs.some((x) => /-etm@openssh\.com$/.test(x));
  out.features.terrapinVulnerable = !out.features.strictKex && (chacha || cbcEtm);

  // Host keys: one key exchange per key family
  if (opts.hostKeys !== false) {
    const seen = new Set();
    for (const alg of kexinit.hostkey) {
      if (opts.signal && opts.signal.aborted) break;
      const fam = keyFamily(alg);
      if (seen.has(fam)) continue;
      seen.add(fam);
      try { out.hostKeys.push(await fetchHostKey(target, kexinit, alg)); }
      catch (e) { out.errors.push(`host key ${alg}: ${e.message}`); }
    }
  }
  // Group exchange: does the server hand out sub-2048-bit moduli?
  const gex = realKex.find((k) => k.startsWith('diffie-hellman-group-exchange'));
  if (gex && opts.gexCheck !== false) {
    out.features.gexMinBits = await gexModulus(target, kexinit, gex, 1024, 1024, 1024);
    out.features.gexDefaultBits = await gexModulus(target, kexinit, gex, 2048, 3072, 8192);
  }
  return out;
}

/** Quick check: does the port present an SSH banner? */
async function sshBanner(target, timeout = 3000) {
  const s = new Session({ ...target, readTimeout: timeout });
  try { await s.open(); } catch (e) { s.close(); e.connectFailure = true; throw e; } // unreachable != "not SSH"
  try { return (await s.banner()).banner; } catch { return null; } finally { s.close(); }
}

module.exports = { analyzeSSH, sshBanner, parseHostKey, parseKexinit, kexinitPayload, splitPackets, packet };
