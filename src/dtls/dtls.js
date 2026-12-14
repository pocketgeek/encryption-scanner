'use strict';
// DTLS 1.0 / 1.2 / 1.3 scanner over UDP, hand-built (RFC 6347 / RFC 9147):
//  * DTLS record layer (epoch + 48-bit sequence) and handshake fragmentation
//    (message_seq / fragment_offset / fragment_length) with reassembly
//  * HelloVerifyRequest cookie round-trip, DTLS 1.3 HelloRetryRequest cookie
//  * retransmission of our ClientHello when a server flight is lost
//  * version detection, full cipher-suite enumeration per version, server preference,
//    certificate chain, DH / ECDH parameters, extended master secret, renegotiation_info
// The ClientHello is produced by src/tls/hello.js and converted to DTLS here.
// node:crypto supplies only random bytes and EC key pairs for DTLS 1.3 key shares.
const crypto = require('crypto');
const { buildClientHello, u16, u24, vec8, vec16 } = require('../tls/hello');
const { parseServerHello, parseCertificates, parseServerKeyExchange, Reader, parseExtensions } = require('../tls/parser');
const { ALERTS, EXT, GROUPS, GROUP_BITS } = require('../tls/constants');
const { suiteInfo, LEGACY_SUITE_IDS } = require('../tls/ciphers');
const { parseCertificate, hostMatches } = require('../x509');
const { openUdp, sleep } = require('./udpsession');

const VERSIONS = { 'DTLS1.0': 0xfeff, 'DTLS1.2': 0xfefd, 'DTLS1.3': 0xfefc };
const VERSION_NAMES = { 0xfeff: 'DTLS1.0', 0xfefd: 'DTLS1.2', 0xfefc: 'DTLS1.3', 0x0100: 'DTLS0.9 (Cisco)' };
const TLS_EQUIV = { 0xfeff: 0x0302, 0xfefd: 0x0303, 0xfefc: 0x0304 };
const HS = { CLIENT_HELLO: 1, SERVER_HELLO: 2, HELLO_VERIFY_REQUEST: 3, CERTIFICATE: 11, SERVER_KEY_EXCHANGE: 12, CERTIFICATE_REQUEST: 13, SERVER_HELLO_DONE: 14 };
const DTLS13_SUITES = [0x1301, 0x1302, 0x1303, 0x1304, 0x1305];
const CHUNK = 140; // suites per ClientHello: keeps the datagram well below a 1280-byte path MTU

// Common suites first: used for version detection and as the head of the enumeration order.
const COMMON = [0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc0ac, 0xc0ae, 0xc0ad, 0xc0af, 0xc009, 0xc013, 0xc00a, 0xc014,
  0xc023, 0xc027, 0xc024, 0xc028, 0x009e, 0x009f, 0xccaa, 0x0033, 0x0039, 0x0067, 0x006b, 0x009c, 0x009d, 0x002f, 0x0035,
  0x003c, 0x003d, 0xc09c, 0xc09d, 0xc0a0, 0xc0a1, 0x000a, 0xc012, 0xc008, 0x0016, 0x0013, 0x0045, 0x0088, 0x0041, 0x0084,
  0x0009, 0x0015, 0x0012, 0x0003, 0x0008, 0x0014, 0x0011, 0x0006, 0x0004, 0x0005, 0x0001, 0x0002, 0x003b, 0x00a8, 0x00a9,
  0x00ae, 0x00af, 0x008c, 0x008d, 0xc0a8, 0xc0a9, 0xc035, 0xc036, 0xc037, 0xc038, 0x0018, 0x0034, 0x003a, 0x00a6, 0x00a7,
  0xc018, 0xc019, 0xc017, 0xc016, 0xc0ab, 0xc0aa, 0xc0a2, 0xc0a3];
const ORDERED = [...new Set([...COMMON, ...LEGACY_SUITE_IDS])].filter((id) => LEGACY_SUITE_IDS.includes(id));

// ---------------- wire format ----------------
function u48(n) { const b = Buffer.alloc(6); b.writeUIntBE(n, 0, 6); return b; }

function record(type, version, epoch, seq, payload) {
  return Buffer.concat([Buffer.from([type]), u16(version), u16(epoch), u48(seq), u16(payload.length), payload]);
}

/** One handshake message as a single (unfragmented) DTLS handshake fragment. */
function hsMessage(type, msgSeq, body) {
  return Buffer.concat([Buffer.from([type]), u24(body.length), u16(msgSeq), u24(0), u24(body.length), body]);
}

/** Split a datagram into DTLS records. DTLS 1.3 unified-header (encrypted) records are flagged. */
function parseRecords(dgram) {
  const out = [];
  let off = 0;
  while (off < dgram.length) {
    const first = dgram[off];
    if ((first & 0xe0) === 0x20) { // DTLS 1.3 ciphertext, RFC 9147 4.1
      const cid = first & 0x10; const s16 = first & 0x08; const len = first & 0x04;
      if (cid) break; // connection id length is unknown to us
      let h = 1 + (s16 ? 2 : 1);
      let l = dgram.length - off - h;
      if (len) { if (off + h + 2 > dgram.length) break; l = dgram.readUInt16BE(off + h); h += 2; }
      out.push({ type: 'encrypted13', epochBits: first & 3, payload: dgram.subarray(off + h, off + h + l) });
      off += h + l;
      continue;
    }
    if (dgram.length - off < 13) break;
    const len = dgram.readUInt16BE(off + 11);
    if (off + 13 + len > dgram.length) break;
    out.push({ type: first, version: dgram.readUInt16BE(off + 1), epoch: dgram.readUInt16BE(off + 3),
      seq: dgram.readUIntBE(off + 5, 6), payload: dgram.subarray(off + 13, off + 13 + len) });
    off += 13 + len;
  }
  return out;
}

/** Reassembles fragmented handshake messages keyed by message_seq. */
class Reassembler {
  constructor() { this.msgs = new Map(); }
  addRecord(payload) {
    let off = 0;
    while (payload.length - off >= 12) {
      const type = payload[off]; const len = payload.readUIntBE(off + 1, 3);
      const seq = payload.readUInt16BE(off + 4); const fo = payload.readUIntBE(off + 6, 3);
      const fl = payload.readUIntBE(off + 9, 3);
      if (off + 12 + fl > payload.length || fo + fl > len || len > 1 << 20) break;
      let m = this.msgs.get(seq);
      if (!m || m.type !== type || m.len !== len) { m = { type, len, seq, body: Buffer.alloc(len), have: new Uint8Array(len), done: len === 0 }; this.msgs.set(seq, m); }
      payload.copy(m.body, fo, off + 12, off + 12 + fl);
      m.have.fill(1, fo, fo + fl);
      if (!m.done && m.have.every((x) => x)) m.done = true;
      off += 12 + fl;
    }
  }
  /** Complete messages in message_seq order. */
  complete() { return [...this.msgs.values()].filter((m) => m.done).sort((a, b) => a.seq - b.seq); }
  partial() { return [...this.msgs.values()].some((m) => !m.done); }
}

/** Append extensions to a ClientHello body (patching the extensions length). */
function appendExtensions(chBody, exts, dtls = true) {
  if (!exts.length) return chBody;
  const r = new Reader(chBody);
  r.bytes(2 + 32); r.vec8(); if (dtls) r.vec8(); r.vec16(); r.vec8();
  const head = chBody.subarray(0, r.off);
  const old = r.left >= 2 ? r.vec16() : Buffer.alloc(0);
  return Buffer.concat([head, vec16(Buffer.concat([old, ...exts]))]);
}

/**
 * DTLS ClientHello body: hello.js builds the TLS form; we rewrite the version, insert
 * the cookie after the session id and optionally append extra extensions.
 */
function buildDtlsClientHello(o) {
  const tls13 = o.version === 0xfefc;
  const h = buildClientHello({
    version: TLS_EQUIV[o.version], tls13, ciphers: o.ciphers, sni: o.sni, random: o.random,
    sessionId: Buffer.alloc(0), groups: o.groups, keyShares: o.keyShares, supportedVersions: [0xfefc],
    sessionTicket: false, statusRequest: false, heartbeat: false, padding: false, alpn: o.alpn,
  });
  const body = h.handshake.subarray(4);
  const sidEnd = 35 + body[34];
  let out = Buffer.concat([u16(tls13 ? 0xfefd : o.version), body.subarray(2, sidEnd), vec8(o.cookie || Buffer.alloc(0)), body.subarray(sidEnd)]);
  out = appendExtensions(out, o.extraExts || []);
  return out;
}

// DTLS 1.3 key shares (only needed so the server can answer; we never derive keys).
function keyShare(group) {
  if (group === 29 || group === 30) {
    const kp = crypto.generateKeyPairSync(group === 29 ? 'x25519' : 'x448');
    return { group, key: Buffer.from(kp.publicKey.export({ format: 'jwk' }).x, 'base64url') };
  }
  const curve = { 23: 'prime256v1', 24: 'secp384r1', 25: 'secp521r1' }[group];
  if (!curve) return null;
  const e = crypto.createECDH(curve); e.generateKeys();
  return { group, key: e.getPublicKey() };
}

// ---------------- one handshake attempt ----------------
/**
 * Send a ClientHello (handling HelloVerifyRequest / HRR cookies, retransmission and
 * fragment reassembly) and collect the server's plaintext flight.
 * Returns { ok, sh, version, cipher, certs, ske, hvr, alert, timeout, refused, error, records }.
 */
async function handshake(target, o) {
  const tries = o.tries || 3;
  const wait = o.timeout || 1500;
  let s;
  try { s = await openUdp(target, 443); } catch (e) { return { error: e.message }; }
  const res = { hvr: false, hrr: false, any: false };
  const random = crypto.randomBytes(32);
  const tls13 = o.version === 0xfefc;
  const recVersion = o.recordVersion || (o.version === 0xfefd && !o.modernRecord ? 0xfeff : (tls13 ? 0xfefd : o.version));
  let groups = o.groups || (tls13 ? [29, 23, 24] : undefined);
  let shares = tls13 ? (o.shareGroups || [29, 23]).map(keyShare).filter(Boolean) : undefined;
  let cookie = null; let cookieExt = null; let msgSeq = 0; let recSeq = 0;
  let ra = new Reassembler();
  const mkHello = () => buildDtlsClientHello({ version: o.version, ciphers: o.ciphers, sni: o.sni, random, cookie,
    groups, keyShares: shares, extraExts: cookieExt ? [cookieExt] : [], alpn: o.alpn });
  let hello = mkHello();
  const sendHello = () => s.send(record(22, recVersion, 0, recSeq++, hsMessage(HS.CLIENT_HELLO, msgSeq, hello)));
  try {
    sendHello();
    let sent = 1; let deadline = Date.now() + wait;
    for (;;) {
      if (o.signal && o.signal.aborted) { res.error = 'aborted'; break; }
      const d = await s.recv(Math.max(1, deadline - Date.now()));
      if (!d) {
        if (s.refused) { res.refused = true; break; }
        if (s.error) { res.error = s.error; break; }
        if (res.sh && !tls13 && !ra.partial()) break; // flight without ServerHelloDone yet: take what we have
        if (sent >= tries) { res.timeout = !res.sh; break; }
        sendHello(); sent++; deadline = Date.now() + wait;
        continue;
      }
      const recs = parseRecords(d);
      if (!recs.length) continue;
      res.any = true;
      let restart = false;
      for (const rec of recs) {
        if (rec.type === 'encrypted13') { res.encrypted13 = true; continue; }
        if (rec.epoch !== 0) continue;
        if (rec.type === 21 && rec.payload.length >= 2) {
          res.alert = ALERTS[rec.payload[1]] || rec.payload[1]; res.alertLevel = rec.payload[0];
          res.recordVersion = rec.version;
        } else if (rec.type === 22) { ra.addRecord(rec.payload); res.recordVersion = rec.version; }
      }
      if (res.alert && !res.sh) break;
      for (const m of ra.complete()) {
        if (m.type === HS.HELLO_VERIFY_REQUEST && !res.sh) {
          const r = new Reader(m.body);
          r.u16(); const c = Buffer.from(r.vec8());
          if (cookie && cookie.equals(c)) continue; // retransmitted HVR
          if (res.hvrCount >= 2) { res.error = 'cookie exchange did not converge'; return res; }
          res.hvr = true; res.hvrCount = (res.hvrCount || 0) + 1; res.cookieLen = c.length;
          cookie = c; msgSeq++; hello = mkHello(); restart = true; break;
        }
        if (m.type === HS.SERVER_HELLO && !res.sh) {
          let sh;
          try { sh = parseServerHello(m.body); } catch (e) { res.error = `bad ServerHello: ${e.message}`; return res; }
          if (sh.isHRR) {
            if (res.hrr) { res.error = 'second HelloRetryRequest'; return res; }
            res.hrr = true;
            const ck = sh.extensions.get(EXT.COOKIE);
            cookieExt = ck ? Buffer.concat([u16(EXT.COOKIE), vec16(ck)]) : null;
            if (sh.keyShareGroup != null) {
              res.hrrGroup = sh.keyShareGroup;
              const ks = keyShare(sh.keyShareGroup);
              if (!ks) { res.error = `HRR asks for unsupported group ${sh.keyShareGroup}`; res.sh = sh; return res; }
              shares = [ks];
            }
            msgSeq++; hello = mkHello(); restart = true; break;
          }
          res.sh = sh; res.serverHelloSeq = m.seq;
          res.version = sh.version === 0xfefc || sh.extensions.has(EXT.SUPPORTED_VERSIONS) ? sh.version : sh.legacyVersion;
          res.cipher = sh.cipher;
        }
        if (!res.sh || m.seq < res.serverHelloSeq) continue;
        if (m.type === HS.CERTIFICATE && !res.certs) {
          try { res.certs = parseCertificates(m.body, false); } catch { res.certs = []; }
        }
        if (m.type === HS.SERVER_KEY_EXCHANGE) res.skeBody = m.body;
        if (m.type === HS.CERTIFICATE_REQUEST) res.clientCertRequested = true;
        if (m.type === HS.SERVER_HELLO_DONE) res.done = true;
      }
      if (restart) { ra = new Reassembler(); sendHello(); sent = 1; deadline = Date.now() + wait; continue; }
      if (res.done || (res.sh && res.version === 0xfefc)) break;
      if (res.sh && !ra.partial()) deadline = Math.min(deadline, Date.now() + Math.min(400, wait)); // rest of flight should follow quickly
    }
    // Abort the half-open handshake so the server frees its state.
    if (res.sh || res.hvr) s.send(record(21, recVersion, 0, recSeq++, Buffer.from([2, 90])));
  } catch (e) { res.error = e.message; } finally { await sleep(5); s.close(); }
  res.ok = !!res.sh && !res.alert;
  if (res.alert && res.sh) res.ok = true; // alert after the flight (e.g. our abort echoed)
  return res;
}

// ---------------- analysis ----------------
const optsFor = (target, opts) => ({ timeout: Math.min(opts.timeout || target.readTimeout || 1500, 3000), signal: opts.signal, sni: sniOf(target) });
function sniOf(target) {
  const n = target.sni || target.host;
  return n && !require('net').isIP(n) ? n : undefined;
}

/** Probe one version with a broad offer. Returns { supported, res, reason }. */
async function probeVersion(target, version, o) {
  const tls13 = version === 0xfefc;
  const ciphers = tls13 ? DTLS13_SUITES : ORDERED.slice(0, CHUNK);
  let r = await handshake(target, { ...o, version, ciphers });
  // Some stacks reject a DTLS 1.0 record version on a 1.2 hello; retry once with 0xfefd.
  if (!r.sh && !tls13 && version === 0xfefd && r.alert) {
    const r2 = await handshake(target, { ...o, version, ciphers, modernRecord: true });
    if (r2.sh) r = r2;
  }
  const supported = !!r.sh && r.version === version;
  return { supported, res: r, negotiated: r.sh ? (VERSION_NAMES[r.version] || `0x${r.version.toString(16)}`) : null };
}

/** Enumerate all accepted suites for a version (offer, remove choice, repeat). */
async function enumerate(target, version, o, first) {
  const tls13 = version === 0xfefc;
  const accepted = []; const results = new Map();
  const note = (r) => { if (r && r.sh && r.version === version && !results.has(r.cipher)) { accepted.push(r.cipher); results.set(r.cipher, r); } };
  note(first);
  if (tls13) {
    for (const id of DTLS13_SUITES) {
      if (o.signal && o.signal.aborted) break;
      if (results.has(id)) continue;
      note(await handshake(target, { ...o, version, ciphers: [id] }));
      if (o.delay) await sleep(o.delay);
    }
    return { accepted, results };
  }
  let remaining = ORDERED.filter((id) => !results.has(id));
  while (remaining.length) {
    if (o.signal && o.signal.aborted) break;
    const chunk = remaining.slice(0, CHUNK);
    const r = await handshake(target, { ...o, version, ciphers: chunk });
    if (o.delay) await sleep(o.delay);
    if (r.sh && r.version === version && chunk.includes(r.cipher)) {
      note(r);
      remaining = remaining.filter((id) => id !== r.cipher);
      continue;
    }
    if (r.timeout && !r.any && remaining.length === ORDERED.length) break; // server went silent
    remaining = remaining.slice(CHUNK);
  }
  return { accepted, results };
}

function cipherEntry(id, r, version) {
  const info = suiteInfo(id);
  const e = { id, hex: `0x${id.toString(16).padStart(4, '0')}`, name: info.name, kx: info.kx, auth: info.auth, cipher: info.cipher,
    bits: info.bits, mode: info.mode, mac: info.mac, pfs: info.pfs, aead: info.aead, export: info.export, blockBits: info.blockBits,
    strength: info.strength, reasons: info.reasons };
  if (r && r.alert) e.handshakeAlert = r.alert; // ServerHello sent, then the server aborted
  if (r && r.skeBody) {
    const kd = parseServerKeyExchange(r.skeBody, info.kx, TLS_EQUIV[version]);
    if (kd.type) {
      e.kxDetail = kd; delete kd.prime;
      if (kd.group != null) kd.groupName = GROUPS[kd.group] || `0x${kd.group.toString(16)}`;
    }
  }
  return e;
}

/** Certificate observations, reported as info (mirrors the TLS checks). */
function certFindings(chain, host, add) {
  const leaf = chain[0];
  if (!leaf || leaf.parseError) return;
  const now = Date.now();
  const na = Date.parse(leaf.notAfter); const nb = Date.parse(leaf.notBefore);
  if (na < now) add('info', 'certificate', 'Certificate expired', `Expired ${leaf.notAfter.slice(0, 10)}`);
  else if (na - now < 30 * 864e5) add('info', 'certificate', 'Certificate expires within 30 days', leaf.notAfter.slice(0, 10));
  if (nb > now) add('info', 'certificate', 'Certificate not yet valid', leaf.notBefore.slice(0, 10));
  if (leaf.selfSigned) add('info', 'certificate', 'Self-signed certificate', leaf.subject && leaf.subject.text);
  if (host && hostMatches(leaf, host) === false) add('info', 'certificate', 'Certificate name mismatch', `${host} not in ${(leaf.san || []).join(', ') || (leaf.subject && leaf.subject.CN)}`);
  const k = leaf.key || {};
  if ((k.type === 'RSA' || k.type === 'DSA') && k.bits && k.bits < 2048) add('info', 'certificate', `Weak ${k.type} key (${k.bits} bits)`, 'Use RSA 2048+ or ECDSA P-256+.');
  if (k.type === 'EC' && k.bits && k.bits < 224) add('info', 'certificate', `Weak EC key (${k.curve})`, '');
  chain.forEach((c, i) => {
    if (!c.signatureAlgorithm || (i > 0 && c.selfSigned)) return;
    if (/md2|md5/i.test(c.signatureAlgorithm)) add('info', 'certificate', `MD5/MD2 signature (chain #${i})`, c.subject && c.subject.text);
    else if (/sha1/i.test(c.signatureAlgorithm)) add('info', 'certificate', `SHA-1 signature (chain #${i})`, c.subject && c.subject.text);
  });
}

function buildFindings(details, host) {
  const f = [];
  const add = (severity, category, title, detail) => f.push({ severity, category, title, detail });
  const V = details.versions;
  const sup = (v) => V[v] && V[v].supported;
  if (sup('DTLS1.0')) add('medium', 'protocol', 'DTLS 1.0 supported', 'DTLS 1.0 is based on TLS 1.1, deprecated by RFC 8996.');
  if (!sup('DTLS1.2') && !sup('DTLS1.3') && sup('DTLS1.0')) add('high', 'protocol', 'No DTLS 1.2 or DTLS 1.3', 'Only the obsolete DTLS 1.0 is offered.');
  if (sup('DTLS1.2') && !sup('DTLS1.3')) add('info', 'protocol', 'DTLS 1.3 not supported', 'DTLS 1.3 (RFC 9147) encrypts more of the handshake; still rarely deployed.');

  const all = [];
  for (const [proto, v] of Object.entries(V)) if (v.supported) for (const c of v.ciphers || []) all.push({ ...c, proto });
  const names = (list) => [...new Set(list.map((c) => c.name))].slice(0, 12).join(', ') + (list.length > 12 ? ', ...' : '');
  const by = (p) => all.filter(p);
  const rules = [
    ['critical', 'NULL (unencrypted) cipher suites', (c) => c.cipher === 'NULL' || c.bits === 0],
    ['critical', 'RSA export ciphers (FREAK)', (c) => c.export && c.kx === 'RSA'],
    ['critical', 'DH/other export ciphers (Logjam)', (c) => c.export && c.kx !== 'RSA'],
    ['high', 'Anonymous (unauthenticated) cipher suites', (c) => c.auth === 'none' && c.bits > 0],
    ['high', 'RC4 cipher suites (forbidden in DTLS)', (c) => c.cipher === 'RC4' && !c.export],
    ['high', 'DES / RC2 cipher suites', (c) => (c.cipher === 'DES' || c.cipher === 'RC2') && !c.export],
    ['medium', '64-bit block ciphers (SWEET32)', (c) => c.blockBits === 64 && c.strength !== 'insecure'],
    ['medium', 'MD5-based MAC', (c) => c.mac === 'MD5' && c.strength !== 'insecure'],
    ['low', 'Cipher suites without forward secrecy', (c) => !c.pfs && c.strength !== 'insecure' && c.kx !== 'PSK' && c.proto !== 'DTLS1.3'],
    ['low', 'Obsolete cipher suites', (c) => ['IDEA', 'SEED', 'GOST28147'].includes(c.cipher) || ['KRB5', 'FORTEZZA'].includes(c.kx)],
  ];
  for (const [sev, title, pred] of rules) { const l = by(pred); if (l.length) add(sev, 'cipher', title, names(l)); }
  for (const [proto, v] of Object.entries(V)) {
    if (v.supported && v.preference === 'client' && (v.ciphers || []).length > 1 && proto !== 'DTLS1.3') {
      add('low', 'cipher', `No server cipher order on ${proto}`, 'The server honors the client\'s preference, so a client may negotiate the weakest suite.');
    }
  }
  const dh = all.filter((c) => c.kxDetail && c.kxDetail.type === 'DH' && c.kxDetail.bits).map((c) => c.kxDetail.bits);
  if (dh.length) {
    const min = Math.min(...dh);
    if (min < 1024) add('critical', 'kx', `Weak DH parameters (${min} bits)`, 'Logjam: breakable by well-funded attackers.');
    else if (min < 2048) add('medium', 'kx', `DH parameters below 2048 bits (${min})`, 'Use 2048-bit or larger groups (RFC 7919).');
  }
  const weakEc = all.filter((c) => c.kxDetail && c.kxDetail.group != null && (GROUP_BITS[c.kxDetail.group] || 128) < 112);
  if (weakEc.length) add('medium', 'kx', 'Weak ECDH curve negotiated', [...new Set(weakEc.map((c) => c.kxDetail.groupName))].join(', '));
  const ft = details.features;
  const legacy = sup('DTLS1.0') || sup('DTLS1.2');
  if (ft.compression) add('high', 'feature', 'Compression enabled (CRIME)', 'Disable DEFLATE compression.');
  if (legacy && ft.secureRenegotiation === false) add('medium', 'feature', 'Secure renegotiation not supported', 'RFC 5746 renegotiation_info missing (CVE-2009-3555).');
  if (legacy && ft.extendedMasterSecret === false) add('low', 'feature', 'Extended Master Secret not supported', 'RFC 7627 (triple handshake).');
  if (details.cookie && details.cookie.helloVerifyRequest === false && legacy) {
    add('low', 'feature', 'No HelloVerifyRequest cookie', 'The server answers a spoofable ClientHello with its full flight (UDP amplification / DoS, RFC 6347 4.2.1).');
  }
  if (details.cert && details.cert.chain) certFindings(details.cert.chain, host, add);
  const rank = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  f.sort((a, b) => rank[b.severity] - rank[a.severity]);
  return f;
}

async function detect(target, opts = {}) {
  try {
    const o = { ...optsFor(target, opts), tries: 2, timeout: Math.min(opts.timeout || target.readTimeout || 1500, 2000) };
    const r = await handshake(target, { ...o, version: 0xfefd, ciphers: ORDERED.slice(0, CHUNK) });
    if (r.any) return true;
    if (r.refused) return false;
    const r0 = await handshake(target, { ...o, version: 0xfeff, ciphers: ORDERED.slice(0, CHUNK), tries: 1 });
    return !!r0.any;
  } catch { return false; }
}

async function analyze(target, opts = {}) {
  const out = { service: 'dtls', encrypted: false, protocolList: [], details: {}, findings: [] };
  try {
    const o = { ...optsFor(target, opts), delay: opts.delay || 0 };
    const details = { port: target.port, versions: {}, cookie: {}, features: {}, cert: null };
    const host = sniOf(target);
    let anyAnswer = false; let refused = false;
    const firsts = {};
    for (const [name, v] of [['DTLS1.2', 0xfefd], ['DTLS1.0', 0xfeff], ['DTLS1.3', 0xfefc]]) {
      if (o.signal && o.signal.aborted) break;
      const p = await probeVersion(target, v, o);
      anyAnswer = anyAnswer || !!p.res.any;
      refused = refused || !!p.res.refused;
      details.versions[name] = { supported: p.supported };
      if (!p.supported) {
        details.versions[name].reason = p.res.alert ? `alert ${p.res.alert}` : p.negotiated ? `server chose ${p.negotiated}` : p.res.timeout ? 'no response' : (p.res.error || 'refused');
        if (refused && !anyAnswer) break;
        continue;
      }
      firsts[name] = p.res;
      if (v !== 0xfefc) details.cookie.helloVerifyRequest = details.cookie.helloVerifyRequest || p.res.hvr;
      if (v !== 0xfefc && p.res.hvr) details.cookie.length = p.res.cookieLen;
      if (v === 0xfefc) details.versions[name].helloRetryRequest = !!p.res.hrr;
      if (!anyAnswer) break;
    }
    if (!anyAnswer) {
      out.error = refused ? 'port closed (ICMP unreachable)' : 'no DTLS response';
      out.details = details;
      return out;
    }
    for (const [name, v] of Object.entries(VERSIONS)) {
      const ver = details.versions[name];
      if (!ver || !ver.supported) continue;
      out.protocolList.push(name);
      const first = firsts[name];
      let accepted = [first.cipher]; let results = new Map([[first.cipher, first]]);
      if (opts.enumerate !== false) ({ accepted, results } = await enumerate(target, v, o, first));
      ver.ciphers = accepted.map((id) => cipherEntry(id, results.get(id), v));
      if (v === 0xfefc) for (const c of ver.ciphers) { c.kx = 'ECDHE/DHE'; c.pfs = true; }
      if (accepted.length > 1 && !(o.signal && o.signal.aborted)) {
        const a = await handshake(target, { ...o, version: v, ciphers: accepted });
        const b = await handshake(target, { ...o, version: v, ciphers: [...accepted].reverse() });
        if (a.sh && b.sh) ver.preference = a.cipher === b.cipher ? 'server' : 'client';
        if (ver.preference === 'server') {
          // Order the list by the server's preference.
          const order = []; let left = [...accepted];
          while (left.length > 1 && order.length < 40) {
            const r = await handshake(target, { ...o, version: v, ciphers: left });
            if (!r.sh || !left.includes(r.cipher)) break;
            order.push(r.cipher); left = left.filter((x) => x !== r.cipher);
          }
          if (order.length + left.length === accepted.length) {
            const idx = new Map([...order, ...left].map((id, i) => [id, i]));
            ver.ciphers.sort((x, y) => idx.get(x.id) - idx.get(y.id));
          }
        }
      } else if (accepted.length === 1) ver.preference = 'n/a';
      if (v !== 0xfefc) {
        const sh = first.sh;
        details.features.extendedMasterSecret = details.features.extendedMasterSecret || sh.extensions.has(EXT.EXTENDED_MASTER_SECRET);
        details.features.secureRenegotiation = details.features.secureRenegotiation || sh.extensions.has(EXT.RENEGOTIATION_INFO);
        details.features.encryptThenMac = details.features.encryptThenMac || sh.extensions.has(EXT.ENCRYPT_THEN_MAC);
        if (sh.compression) details.features.compression = sh.compression;
        if (first.clientCertRequested) details.features.clientCertRequested = true;
        if (!details.cert && first.certs && first.certs.length) {
          const chain = first.certs.map((der) => parseCertificate(der));
          details.cert = { chain, hostMatch: host ? hostMatches(chain[0], host) : null, version: name };
        }
      } else {
        ver.group = first.sh.keyShareGroup != null ? (GROUPS[first.sh.keyShareGroup] || first.sh.keyShareGroup) : null;
        ver.note = 'DTLS 1.3 handshake is encrypted after ServerHello; certificate taken from DTLS 1.2/1.0.';
      }
    }
    if (!out.protocolList.length) {
      out.error = 'DTLS endpoint answered but no handshake succeeded';
      const v12 = details.versions['DTLS1.2'];
      if (v12 && v12.reason) out.error += ` (${v12.reason})`;
    }
    const kx = { dhBits: [], curves: [] };
    for (const v of Object.values(details.versions)) for (const c of v.ciphers || []) {
      if (c.kxDetail && c.kxDetail.type === 'DH' && c.kxDetail.bits) kx.dhBits.push(c.kxDetail.bits);
      if (c.kxDetail && c.kxDetail.groupName) kx.curves.push(c.kxDetail.groupName);
    }
    details.keyExchange = { dhBits: [...new Set(kx.dhBits)], curves: [...new Set(kx.curves)] };
    out.encrypted = out.protocolList.length > 0;
    out.details = details;
    out.findings = buildFindings(details, host);
  } catch (e) {
    out.error = e.message;
  }
  return out;
}

module.exports = {
  detect, analyze, handshake, buildDtlsClientHello, parseRecords, Reassembler, record, hsMessage,
  appendExtensions, certFindings, VERSIONS, VERSION_NAMES,
};
