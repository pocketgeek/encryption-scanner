'use strict';
// Parsers for TLS records, handshake messages and SSL 2.0 server messages.
const { HRR_RANDOM, EXT, SIGALGS } = require('./constants');

class Reader {
  constructor(buf) { this.buf = buf; this.off = 0; }
  get left() { return this.buf.length - this.off; }
  need(n) { if (this.left < n) throw new Error(`truncated: need ${n}, have ${this.left}`); }
  u8() { this.need(1); return this.buf[this.off++]; }
  u16() { this.need(2); const v = this.buf.readUInt16BE(this.off); this.off += 2; return v; }
  u24() { this.need(3); const v = this.buf.readUIntBE(this.off, 3); this.off += 3; return v; }
  bytes(n) { this.need(n); const b = this.buf.subarray(this.off, this.off + n); this.off += n; return b; }
  vec8() { return this.bytes(this.u8()); }
  vec16() { return this.bytes(this.u16()); }
  vec24() { return this.bytes(this.u24()); }
}

function bitLength(buf) {
  let i = 0;
  while (i < buf.length && buf[i] === 0) i++;
  if (i === buf.length) return 0;
  return (buf.length - i - 1) * 8 + (32 - Math.clz32(buf[i]));
}

/** Splits a byte stream into TLS records. Returns { records, rest }. */
function splitRecords(buf) {
  const records = [];
  let off = 0;
  while (buf.length - off >= 5) {
    const type = buf[off];
    const version = buf.readUInt16BE(off + 1);
    const len = buf.readUInt16BE(off + 3);
    if (buf.length - off - 5 < len) break;
    records.push({ type, version, payload: buf.subarray(off + 5, off + 5 + len),
      header: buf.subarray(off, off + 5) });
    off += 5 + len;
  }
  return { records, rest: buf.subarray(off) };
}

/**
 * Does this look like the start of a server's TLS records? Other protocols can answer a hello with
 * its own first bytes, so a handshake record must also begin with what a server may send first:
 * ServerHello (2), or an empty HelloRequest (0).
 */
function looksLikeTLS(buf) {
  if (buf.length < 3) return false;
  if (![20, 21, 22, 23, 24].includes(buf[0]) || !(buf[1] === 3 || (buf[1] === 0 && buf[2] === 2))) return false;
  return buf[0] !== 22 || buf.length < 6 || buf[5] === 2 || (buf[5] === 0 && buf.length >= 9 && buf.readUIntBE(6, 3) === 0);
}

/** Splits a handshake byte stream into messages. */
function splitHandshake(buf) {
  const msgs = [];
  let off = 0;
  while (buf.length - off >= 4) {
    const type = buf[off];
    const len = buf.readUIntBE(off + 1, 3);
    if (buf.length - off - 4 < len) break;
    msgs.push({ type, body: buf.subarray(off + 4, off + 4 + len), raw: buf.subarray(off, off + 4 + len) });
    off += 4 + len;
  }
  return { msgs, rest: buf.subarray(off) };
}

function parseExtensions(r) {
  const exts = new Map();
  if (r.left < 2) return exts;
  const data = new Reader(r.vec16());
  while (data.left >= 4) {
    const type = data.u16();
    exts.set(type, data.vec16());
  }
  return exts;
}

function parseServerHello(body) {
  const r = new Reader(body);
  const sh = {};
  sh.legacyVersion = r.u16();
  sh.random = r.bytes(32);
  sh.sessionId = r.vec8();
  sh.cipher = r.u16();
  sh.compression = r.u8();
  sh.extensions = parseExtensions(r);
  sh.isHRR = sh.random.equals(HRR_RANDOM);
  sh.version = sh.legacyVersion;
  const sv = sh.extensions.get(EXT.SUPPORTED_VERSIONS);
  if (sv && sv.length >= 2) sh.version = sv.readUInt16BE(0);
  const ks = sh.extensions.get(EXT.KEY_SHARE);
  if (ks && ks.length >= 2) {
    const kr = new Reader(ks);
    sh.keyShareGroup = kr.u16();
    if (!sh.isHRR && kr.left >= 2) sh.keyShare = kr.vec16();
  }
  const alpn = sh.extensions.get(EXT.ALPN);
  if (alpn && alpn.length > 3) {
    try { sh.alpn = new Reader(new Reader(alpn).vec16()).vec8().toString(); } catch { /* ignore */ }
  }
  // TLS 1.3 downgrade sentinel (RFC 8446 4.1.3)
  const tail = sh.random.subarray(24).toString('hex');
  sh.downgradeSentinel = tail === '444f574e47524401' ? 'TLS1.2' : tail === '444f574e47524400' ? 'TLS1.1-' : null;
  return sh;
}

function parseCertificates(body, tls13) {
  const r = new Reader(body);
  if (tls13) r.vec8(); // certificate_request_context
  const list = new Reader(r.vec24());
  const certs = [];
  while (list.left > 3) {
    certs.push(Buffer.from(list.vec24()));
    if (tls13) list.vec16();
  }
  return certs;
}

/** ServerKeyExchange: returns { type, bits, group, sigalg } depending on key exchange. */
function parseServerKeyExchange(body, kx, version) {
  const r = new Reader(body);
  const out = {};
  try {
    if (kx === 'DHE' || kx === 'DH') {
      const p = r.vec16(); r.vec16(); r.vec16();
      out.type = 'DH'; out.bits = bitLength(p); out.prime = p.toString('hex');
    } else if (kx === 'ECDHE' || kx === 'ECDH') {
      const curveType = r.u8();
      if (curveType === 3) { out.type = 'ECDH'; out.group = r.u16(); r.vec8(); }
      else { out.type = 'ECDH'; out.explicitCurve = curveType === 1 ? 'explicit_prime' : 'explicit_char2'; return out; }
    } else if (kx === 'RSA') {
      // RSA_EXPORT temporary key
      const mod = r.vec16(); r.vec16();
      out.type = 'RSA'; out.bits = bitLength(mod);
    } else {
      return out;
    }
    if (version >= 0x0303 && r.left >= 2) {
      const sa = r.u16();
      out.sigalg = SIGALGS[sa] || `0x${sa.toString(16)}`;
    }
  } catch { /* partial info is fine */ }
  return out;
}

/** SSL 2.0 SERVER-HELLO from the raw stream. Returns null if incomplete/not SSLv2. */
function parseSSLv2ServerHello(buf) {
  if (buf.length < 2) return null;
  let hdr, len;
  if (buf[0] & 0x80) { len = ((buf[0] & 0x7f) << 8) | buf[1]; hdr = 2; }
  else { len = ((buf[0] & 0x3f) << 8) | buf[1]; hdr = 3; }
  if (buf.length < hdr + len) return null;
  const r = new Reader(buf.subarray(hdr, hdr + len));
  const type = r.u8();
  if (type === 0) return { error: 'SSLv2 ERROR message', errorCode: r.left >= 2 ? r.u16() : null };
  if (type !== 4) return { error: `unexpected SSLv2 message type ${type}` };
  r.u8(); // session id hit
  const certType = r.u8();
  const version = r.u16();
  const certLen = r.u16();
  const specLen = r.u16();
  const connIdLen = r.u16();
  const cert = r.bytes(certLen);
  const specs = r.bytes(specLen);
  r.bytes(connIdLen);
  const ciphers = [];
  for (let i = 0; i + 3 <= specs.length; i += 3) ciphers.push(specs.readUIntBE(i, 3));
  return { version, certType, cert: certType === 1 ? Buffer.from(cert) : null, ciphers };
}

module.exports = {
  Reader, bitLength, splitRecords, splitHandshake, parseServerHello, parseCertificates,
  parseServerKeyExchange, parseSSLv2ServerHello, looksLikeTLS, parseExtensions,
};
