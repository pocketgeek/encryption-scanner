'use strict';
// Hand-built ClientHello messages for SSL 2.0 .. TLS 1.3.
const crypto = require('crypto'); // used only for random bytes
const { EXT, GROUPS, SIGALGS, PROTOCOLS } = require('./constants');

const u8 = (n) => Buffer.from([n & 0xff]);
const u16 = (n) => Buffer.from([(n >> 8) & 0xff, n & 0xff]);
const u24 = (n) => Buffer.from([(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
const vec8 = (b) => Buffer.concat([u8(b.length), b]);
const vec16 = (b) => Buffer.concat([u16(b.length), b]);
const vec24 = (b) => Buffer.concat([u24(b.length), b]);
const ext = (type, data) => Buffer.concat([u16(type), vec16(data)]);
const list16 = (ids) => Buffer.concat(ids.map(u16));

const ALL_GROUP_IDS = Object.keys(GROUPS).map(Number).filter((g) => g < 0xff00);
// Groups that make sense for <= TLS 1.2 ECDHE (curves only).
const EC_GROUP_IDS = ALL_GROUP_IDS.filter((g) => g < 256);
const ALL_SIGALG_IDS = Object.keys(SIGALGS).map(Number);

/**
 * Key share bytes as sent. Placeholder X25519 shares are random bytes; RFC 7748 public keys have
 * the top bit clear, and strict stacks (Windows Schannel, e.g. RDP/IIS) reset the connection when
 * it is set. Clearing it makes any 32 bytes a valid-looking key; real keys are unchanged.
 */
function canonicalShare(ks) {
  if (ks.group !== 29 || !ks.key || ks.key.length !== 32 || !(ks.key[31] & 0x80)) return ks.key;
  const k = Buffer.from(ks.key); k[31] &= 0x7f; return k;
}

function sniExt(host) {
  const name = Buffer.from(host, 'ascii');
  return ext(EXT.SERVER_NAME, vec16(Buffer.concat([u8(0), vec16(name)])));
}

/**
 * Build a TLS-style ClientHello (SSL 3.0 .. TLS 1.3) wrapped in a record.
 * opts: { version, ciphers[], sni, extensions(bool), groups[], compression[], alpn[],
 *         heartbeat, statusRequest, sessionTicket, ems, etm, renegInfo,
 *         keyShares:[{group,key}], tls13(bool), random, sessionId }
 */
function buildClientHello(opts) {
  const version = opts.version;
  const tls13 = !!opts.tls13;
  const random = opts.random || crypto.randomBytes(32);
  const sessionId = opts.sessionId || (tls13 ? crypto.randomBytes(32) : Buffer.alloc(0));
  const legacyVersion = tls13 ? 0x0303 : version;
  const compression = opts.compression || [0];

  const exts = [];
  const useExt = opts.extensions !== false && version >= 0x0301;
  if (useExt) {
    if (opts.sni) exts.push(sniExt(opts.sni));
    const groups = opts.groups || (tls13 ? ALL_GROUP_IDS : EC_GROUP_IDS);
    exts.push(ext(EXT.SUPPORTED_GROUPS, vec16(list16(groups))));
    if (!tls13 || opts.ecPointFormats !== false) {
      exts.push(ext(EXT.EC_POINT_FORMATS, vec8(Buffer.from([0, 1, 2]))));
    }
    if (version >= 0x0303 || tls13) {
      exts.push(ext(EXT.SIGNATURE_ALGORITHMS, vec16(list16(opts.sigalgs || ALL_SIGALG_IDS))));
    }
    if (opts.statusRequest !== false) {
      exts.push(ext(EXT.STATUS_REQUEST, Buffer.from([1, 0, 0, 0, 0]))); // ocsp, no ids, no exts
    }
    if (opts.alpn && opts.alpn.length) {
      exts.push(ext(EXT.ALPN, vec16(Buffer.concat(opts.alpn.map((p) => vec8(Buffer.from(p)))))));
    }
    if (opts.heartbeat) exts.push(ext(EXT.HEARTBEAT, Buffer.from([1]))); // peer_allowed_to_send
    if (opts.sessionTicket !== false) exts.push(ext(EXT.SESSION_TICKET, Buffer.alloc(0)));
    if (opts.ems !== false) exts.push(ext(EXT.EXTENDED_MASTER_SECRET, Buffer.alloc(0)));
    if (opts.etm !== false && !tls13) exts.push(ext(EXT.ENCRYPT_THEN_MAC, Buffer.alloc(0)));
    if (opts.renegInfo !== false && !tls13) exts.push(ext(EXT.RENEGOTIATION_INFO, Buffer.from([0])));
    if (tls13) {
      exts.push(ext(EXT.SUPPORTED_VERSIONS, vec8(list16(opts.supportedVersions || [0x0304]))));
      exts.push(ext(EXT.PSK_KEY_EXCHANGE_MODES, vec8(Buffer.from([1]))));
      const shares = (opts.keyShares || []).map((ks) => Buffer.concat([u16(ks.group), vec16(canonicalShare(ks))]));
      exts.push(ext(EXT.KEY_SHARE, vec16(Buffer.concat(shares))));
    }
  }

  const build = (extBuf) => {
    const body = Buffer.concat([
      u16(legacyVersion), random, vec8(sessionId),
      vec16(list16(opts.ciphers)), vec8(Buffer.from(compression)),
      extBuf ? vec16(extBuf) : Buffer.alloc(0),
    ]);
    return Buffer.concat([u8(1), vec24(body)]);
  };

  let extBuf = useExt ? Buffer.concat(exts) : null;
  let hs = build(extBuf);
  // Some TLS stacks (notably old F5 devices) hang on hellos of 256..511 bytes.
  // Pad with the padding extension (RFC 7685) to step over that window.
  if (useExt && opts.padding !== false && hs.length >= 256 && hs.length < 512) {
    const need = Math.max(1, 512 - hs.length - 4);
    extBuf = Buffer.concat([extBuf, ext(EXT.PADDING, Buffer.alloc(need))]);
    hs = build(extBuf);
  }
  const recordVersion = Math.min(tls13 ? 0x0301 : version, 0x0301);
  return { record: wrapRecord(22, recordVersion, hs), handshake: hs, random };
}

function wrapRecord(type, version, payload) {
  const out = [];
  for (let off = 0; off < payload.length || off === 0; off += 16384) {
    const chunk = payload.subarray(off, off + 16384);
    out.push(Buffer.concat([u8(type), u16(version), u16(chunk.length), chunk]));
    if (payload.length === 0) break;
  }
  return Buffer.concat(out);
}

/** SSL 2.0 CLIENT-HELLO (2-byte record header, 3-byte cipher kinds). */
function buildSSLv2Hello(cipherKinds) {
  const specs = Buffer.concat(cipherKinds.map((k) =>
    Buffer.from([(k >> 16) & 0xff, (k >> 8) & 0xff, k & 0xff])));
  const challenge = crypto.randomBytes(16);
  const body = Buffer.concat([
    u8(1), u16(PROTOCOLS.SSLv2.version), u16(specs.length), u16(0), u16(challenge.length),
    specs, challenge,
  ]);
  return Buffer.concat([u16(0x8000 | body.length), body]);
}

module.exports = {
  buildClientHello, buildSSLv2Hello, wrapRecord, ALL_GROUP_IDS, EC_GROUP_IDS, ALL_SIGALG_IDS,
  u8, u16, u24, vec8, vec16, vec24, ext,
};
