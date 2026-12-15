'use strict';
// QUIC (RFC 9000 / 9001 / 9369) scanner, hand-built over UDP:
//  * Version Negotiation probe with a greased version -> supported versions
//  * QUIC v1 / v2 Initial packets: initial secrets from the DCID, AEAD_AES_128_GCM
//    payload protection, AES / ChaCha20 header protection, CRYPTO frames carrying a
//    TLS 1.3 ClientHello (src/tls/hello.js + quic_transport_parameters)
//  * Retry (integrity tag verified, token echoed) and HelloRetryRequest
//  * TLS 1.3 key schedule (as in src/tls/tls13.js) to decrypt Handshake packets:
//    EncryptedExtensions (ALPN, server transport parameters) and Certificate
//  * enumeration of TLS 1.3 cipher suites and key-exchange groups, one at a time
// node:crypto supplies only primitives (random, HMAC/SHA-2, AES-GCM/ECB, ChaCha20, ECDH/X25519).
const crypto = require('crypto');
const net = require('net');
const { buildClientHello, ext } = require('../tls/hello');
const { splitHandshake, parseServerHello, parseCertificates, parseExtensions, Reader } = require('../tls/parser');
const { ALERTS, EXT, GROUPS } = require('../tls/constants');
const { suiteInfo } = require('../tls/ciphers');
const { parseCertificate, hostMatches } = require('../x509');
const { openUdp, sleep } = require('../dtls/udpsession');
const { appendExtensions, certFindings } = require('../dtls/dtls');

const QV1 = 0x00000001;
const QV2 = 0x6b3343cf;
const VP = {
  [QV1]: { name: 'QUICv1', salt: '38762cf7f55934b34d179ae6a4c80cadccbb7f0a', label: 'quic', types: { initial: 0, zeroRtt: 1, handshake: 2, retry: 3 },
    retryKey: 'be0c690b9f66575a1d766b54e368c84e', retryNonce: '461599d35d632bf2239825bb' },
  [QV2]: { name: 'QUICv2', salt: '0dede3def700a6db819381be6e269dcbf9bd2ed9', label: 'quicv2', types: { initial: 1, zeroRtt: 2, handshake: 3, retry: 0 },
    retryKey: '8fb4b01b56ac48e260fbcbcead7ccc92', retryNonce: 'd86969bc2d7c6d9990efb04a' },
};
const TYPE_NAMES = (v) => Object.fromEntries(Object.entries(VP[v].types).map(([k, t]) => [t, k]));

// TLS 1.3 suites usable with QUIC (RFC 9001 5.3; CCM_8 is excluded).
const SUITES = {
  0x1301: { hash: 'sha256', hashLen: 32, keyLen: 16, aead: 'aes-128-gcm', hp: 'aes-128-ecb' },
  0x1302: { hash: 'sha384', hashLen: 48, keyLen: 32, aead: 'aes-256-gcm', hp: 'aes-256-ecb' },
  0x1303: { hash: 'sha256', hashLen: 32, keyLen: 32, aead: 'chacha20-poly1305', hp: 'chacha20' },
  0x1304: { hash: 'sha256', hashLen: 32, keyLen: 16, aead: 'aes-128-ccm', hp: 'aes-128-ecb' },
};
const ENUM_GROUPS = [29, 23, 24, 25, 30, 4588, 4587, 4589, 512, 513, 514];
const TP_NAMES = {
  0x00: 'original_destination_connection_id', 0x01: 'max_idle_timeout', 0x02: 'stateless_reset_token', 0x03: 'max_udp_payload_size',
  0x04: 'initial_max_data', 0x05: 'initial_max_stream_data_bidi_local', 0x06: 'initial_max_stream_data_bidi_remote',
  0x07: 'initial_max_stream_data_uni', 0x08: 'initial_max_streams_bidi', 0x09: 'initial_max_streams_uni', 0x0a: 'ack_delay_exponent',
  0x0b: 'max_ack_delay', 0x0c: 'disable_active_migration', 0x0d: 'preferred_address', 0x0e: 'active_connection_id_limit',
  0x0f: 'initial_source_connection_id', 0x10: 'retry_source_connection_id', 0x11: 'version_information', 0x20: 'max_datagram_frame_size',
  0x2ab2: 'grease_quic_bit', 0xff04de1b: 'min_ack_delay',
};
const TP_INT = new Set([0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0e, 0x20, 0xff04de1b]);
const TRANSPORT_ERRORS = {
  0x0: 'NO_ERROR', 0x1: 'INTERNAL_ERROR', 0x2: 'CONNECTION_REFUSED', 0x3: 'FLOW_CONTROL_ERROR', 0x4: 'STREAM_LIMIT_ERROR',
  0x5: 'STREAM_STATE_ERROR', 0x6: 'FINAL_SIZE_ERROR', 0x7: 'FRAME_ENCODING_ERROR', 0x8: 'TRANSPORT_PARAMETER_ERROR',
  0x9: 'CONNECTION_ID_LIMIT_ERROR', 0xa: 'PROTOCOL_VIOLATION', 0xb: 'INVALID_TOKEN', 0xc: 'APPLICATION_ERROR',
  0xd: 'CRYPTO_BUFFER_EXCEEDED', 0xe: 'KEY_UPDATE_ERROR', 0xf: 'AEAD_LIMIT_REACHED', 0x10: 'NO_VIABLE_PATH', 0x11: 'VERSION_NEGOTIATION_ERROR',
};

// ---------------- primitives ----------------
const hex = (s) => Buffer.from(s, 'hex');
const hmac = (hash, key, data) => crypto.createHmac(hash, key).update(data).digest();
const digest = (hash, data) => crypto.createHash(hash).update(data).digest();
// HKDF-Expand-Label (RFC 8446 7.1) - same construction as src/tls/tls13.js (not exported there).
function hkdfExpand(hash, prk, info, len) {
  const out = []; let t = Buffer.alloc(0); let n = 0;
  for (let i = 1; n < len; i++) { t = hmac(hash, prk, Buffer.concat([t, info, Buffer.from([i])])); out.push(t); n += t.length; }
  return Buffer.concat(out).subarray(0, len);
}
function expandLabel(hash, secret, label, context, len) {
  const full = Buffer.from(`tls13 ${label}`, 'ascii');
  return hkdfExpand(hash, secret, Buffer.concat([Buffer.from([len >> 8, len & 0xff, full.length]), full, Buffer.from([context.length]), context]), len);
}

function encVarint(n) {
  n = Number(n);
  if (n < 0x40) return Buffer.from([n]);
  if (n < 0x4000) return Buffer.from([0x40 | (n >> 8), n & 0xff]);
  if (n < 0x40000000) { const b = Buffer.alloc(4); b.writeUInt32BE(n); b[0] |= 0x80; return b; }
  const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); b[0] |= 0xc0; return b;
}
/** Returns [value, nextOffset]; throws when truncated. */
function readVarint(buf, off) {
  if (off >= buf.length) throw new Error('truncated varint');
  const len = 1 << (buf[off] >> 6);
  if (off + len > buf.length) throw new Error('truncated varint');
  let v = buf[off] & 0x3f;
  for (let i = 1; i < len; i++) v = v * 256 + buf[off + i];
  return [v, off + len];
}

/** Packet-protection keys from a traffic secret (RFC 9001 5.1). */
function packetKeys(secret, suite, version = QV1) {
  const p = SUITES[suite];
  const l = VP[version].label;
  return { suite, aead: p.aead, hpAlg: p.hp,
    key: expandLabel(p.hash, secret, `${l} key`, Buffer.alloc(0), p.keyLen),
    iv: expandLabel(p.hash, secret, `${l} iv`, Buffer.alloc(0), 12),
    hp: expandLabel(p.hash, secret, `${l} hp`, Buffer.alloc(0), p.keyLen) };
}
/** Initial secrets / keys for both directions (RFC 9001 5.2, RFC 9369 3.3.1). */
function initialKeys(dcid, version = QV1) {
  const initial = hmac('sha256', hex(VP[version].salt), dcid);
  const cs = expandLabel('sha256', initial, 'client in', Buffer.alloc(0), 32);
  const ss = expandLabel('sha256', initial, 'server in', Buffer.alloc(0), 32);
  return { initialSecret: initial, clientSecret: cs, serverSecret: ss,
    client: packetKeys(cs, 0x1301, version), server: packetKeys(ss, 0x1301, version) };
}

function hpMask(keys, sample) {
  if (keys.hpAlg === 'chacha20') {
    const c = crypto.createCipheriv('chacha20', keys.hp, sample); // counter(4, LE) || nonce(12) = sample
    return c.update(Buffer.alloc(5));
  }
  const c = crypto.createCipheriv(keys.hpAlg, keys.hp, null); c.setAutoPadding(false);
  return c.update(sample).subarray(0, 5);
}
function nonceFor(iv, pn) {
  const n = Buffer.from(iv);
  const pb = Buffer.alloc(8); pb.writeBigUInt64BE(BigInt(pn));
  for (let i = 0; i < 8; i++) n[4 + i] ^= pb[i];
  return n;
}
function aeadSeal(keys, pn, aad, plain) {
  const c = crypto.createCipheriv(keys.aead, keys.key, nonceFor(keys.iv, pn), { authTagLength: 16 });
  if (keys.aead === 'aes-128-ccm') c.setAAD(aad, { plaintextLength: plain.length }); else c.setAAD(aad);
  return Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
}
function aeadOpen(keys, pn, aad, ct) {
  const d = crypto.createDecipheriv(keys.aead, keys.key, nonceFor(keys.iv, pn), { authTagLength: 16 });
  d.setAuthTag(ct.subarray(ct.length - 16));
  if (keys.aead === 'aes-128-ccm') d.setAAD(aad, { plaintextLength: ct.length - 16 }); else d.setAAD(aad);
  return Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
}

// ---------------- packets ----------------
/**
 * Build a protected long-header packet. type: 'initial' | 'handshake'.
 * minSize pads the payload (PADDING frames) so the packet reaches that size.
 */
function buildLongPacket({ version = QV1, type, dcid, scid, token, pn, pnLen = 4, payload, keys, minSize = 0 }) {
  const isInitial = type === 'initial';
  const first = 0xc0 | (VP[version].types[type] << 4) | (pnLen - 1);
  const pre = Buffer.concat([Buffer.from([first]), u32(version), Buffer.from([dcid.length]), dcid, Buffer.from([scid.length]), scid,
    isInitial ? Buffer.concat([encVarint(token ? token.length : 0), token || Buffer.alloc(0)]) : Buffer.alloc(0)]);
  let body = payload;
  const fixed = pre.length + 2 + pnLen + 16;
  if (fixed + body.length < minSize) body = Buffer.concat([body, Buffer.alloc(minSize - fixed - body.length)]);
  if (pnLen + body.length < 4) body = Buffer.concat([body, Buffer.alloc(4 - pnLen - body.length)]); // room for the HP sample
  const len = pnLen + body.length + 16;
  const lenBuf = Buffer.from([0x40 | (len >> 8), len & 0xff]);
  const pnBuf = Buffer.alloc(pnLen); pnBuf.writeUIntBE(pn % 2 ** (8 * pnLen), 0, pnLen);
  const header = Buffer.concat([pre, lenBuf, pnBuf]);
  const ct = aeadSeal(keys, pn, header, body);
  const pkt = Buffer.concat([header, ct]);
  const pnOff = pre.length + 2;
  const mask = hpMask(keys, pkt.subarray(pnOff + 4, pnOff + 20));
  pkt[0] ^= mask[0] & 0x0f;
  for (let i = 0; i < pnLen; i++) pkt[pnOff + i] ^= mask[1 + i];
  return pkt;
}
function u32(n) { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; }

/** Split a datagram into packets (coalesced long headers; a short header ends the datagram). */
function splitPackets(dgram) {
  const out = []; let off = 0;
  while (off < dgram.length) {
    const first = dgram[off];
    if (!(first & 0x80)) { out.push({ form: 'short', raw: dgram.subarray(off) }); break; }
    if (dgram.length - off < 7) break;
    const version = dgram.readUInt32BE(off + 1);
    let o = off + 5;
    const dcid = dgram.subarray(o + 1, o + 1 + dgram[o]); o += 1 + dgram[o];
    if (o >= dgram.length) break;
    const scid = dgram.subarray(o + 1, o + 1 + dgram[o]); o += 1 + dgram[o];
    if (o > dgram.length) break;
    if (version === 0) {
      const versions = [];
      for (; o + 4 <= dgram.length; o += 4) versions.push(dgram.readUInt32BE(o));
      out.push({ form: 'vn', dcid, scid, versions, raw: dgram.subarray(off) });
      break;
    }
    if (!VP[version]) { out.push({ form: 'long', version, unknownVersion: true, dcid, scid, raw: dgram.subarray(off) }); break; }
    const type = TYPE_NAMES(version)[(first >> 4) & 3];
    if (type === 'retry') {
      out.push({ form: 'long', type, version, dcid, scid, token: dgram.subarray(o, dgram.length - 16), tag: dgram.subarray(dgram.length - 16), raw: dgram.subarray(off) });
      break;
    }
    let token = null;
    try {
      if (type === 'initial') { let tl; [tl, o] = readVarint(dgram, o); token = dgram.subarray(o, o + tl); o += tl; }
      let len; [len, o] = readVarint(dgram, o);
      if (o + len > dgram.length) break;
      out.push({ form: 'long', type, version, dcid, scid, token, pnOffset: o - off, raw: dgram.subarray(off, o + len) });
      off = o + len;
    } catch { break; }
  }
  return out;
}

/** Remove header protection and decrypt. Returns { pn, payload } or throws. */
function openPacket(pkt, keys, largestPn = -1) {
  const raw = Buffer.from(pkt.raw);
  const po = pkt.pnOffset;
  if (raw.length < po + 20) throw new Error('packet too short');
  const mask = hpMask(keys, raw.subarray(po + 4, po + 20));
  raw[0] ^= mask[0] & (raw[0] & 0x80 ? 0x0f : 0x1f);
  const pnLen = (raw[0] & 3) + 1;
  for (let i = 0; i < pnLen; i++) raw[po + i] ^= mask[1 + i];
  const trunc = raw.readUIntBE(po, pnLen);
  // RFC 9000 A.3 packet-number decoding
  const expected = largestPn + 1; const win = 2 ** (8 * pnLen); const hwin = win / 2;
  let pn = expected - (expected % win) + trunc;
  if (pn <= expected - hwin && pn < 2 ** 62 - win) pn += win;
  else if (pn > expected + hwin && pn >= win) pn -= win;
  const header = raw.subarray(0, po + pnLen);
  return { pn, header, payload: aeadOpen(keys, pn, header, raw.subarray(po + pnLen)) };
}

/** Retry integrity tag (RFC 9001 5.8). */
function retryTag(retryWithoutTag, odcid, version = QV1) {
  const pseudo = Buffer.concat([Buffer.from([odcid.length]), odcid, retryWithoutTag]);
  const c = crypto.createCipheriv('aes-128-gcm', hex(VP[version].retryKey), hex(VP[version].retryNonce));
  c.setAAD(pseudo); c.final();
  return c.getAuthTag();
}

// ---------------- frames ----------------
function parseFrames(p) {
  const out = { crypto: [], close: null, ackEliciting: false, newToken: null };
  let o = 0;
  while (o < p.length) {
    let t; [t, o] = readVarint(p, o);
    if (t === 0x00) continue;
    if (t === 0x01) { out.ackEliciting = true; continue; }
    if (t === 0x02 || t === 0x03) {
      let v; let n;
      [v, o] = readVarint(p, o); [v, o] = readVarint(p, o); [n, o] = readVarint(p, o); [v, o] = readVarint(p, o);
      for (let i = 0; i < n; i++) { [v, o] = readVarint(p, o); [v, o] = readVarint(p, o); }
      if (t === 0x03) for (let i = 0; i < 3; i++) [v, o] = readVarint(p, o);
      continue;
    }
    if (t === 0x06) {
      let off; let len;
      [off, o] = readVarint(p, o); [len, o] = readVarint(p, o);
      out.crypto.push({ offset: off, data: p.subarray(o, o + len) }); o += len; out.ackEliciting = true;
      continue;
    }
    if (t === 0x07) { let len; [len, o] = readVarint(p, o); out.newToken = p.subarray(o, o + len); o += len; continue; }
    if (t === 0x1c || t === 0x1d) {
      let code; let ft = null; let rl;
      [code, o] = readVarint(p, o);
      if (t === 0x1c) [ft, o] = readVarint(p, o);
      [rl, o] = readVarint(p, o);
      out.close = { code, application: t === 0x1d, frameType: ft, reason: p.subarray(o, o + rl).toString('utf8') };
      if (t === 0x1c) {
        if (code >= 0x100 && code <= 0x1ff) out.close.tlsAlert = ALERTS[code - 0x100] || code - 0x100;
        else out.close.error = TRANSPORT_ERRORS[code] || `0x${code.toString(16)}`;
      }
      o += rl; continue;
    }
    if (t === 0x1e) continue; // HANDSHAKE_DONE
    break; // frame not expected in Initial/Handshake packets
  }
  return out;
}
function ackFrame(pns) {
  const s = [...pns].sort((a, b) => b - a);
  const ranges = []; let hi = s[0]; let lo = s[0];
  for (const x of s.slice(1)) { if (x === lo - 1) lo = x; else { ranges.push([hi, lo]); hi = x; lo = x; } }
  ranges.push([hi, lo]);
  const parts = [encVarint(2), encVarint(ranges[0][0]), encVarint(0), encVarint(ranges.length - 1), encVarint(ranges[0][0] - ranges[0][1])];
  for (let i = 1; i < ranges.length; i++) {
    parts.push(encVarint(ranges[i - 1][1] - ranges[i][0] - 2), encVarint(ranges[i][0] - ranges[i][1]));
  }
  return Buffer.concat(parts);
}
const cryptoFrame = (offset, data) => Buffer.concat([encVarint(6), encVarint(offset), encVarint(data.length), data]);

class CryptoStream {
  constructor() { this.chunks = new Map(); this.data = Buffer.alloc(0); }
  add(offset, data) {
    if (offset + data.length <= this.data.length) return;
    this.chunks.set(offset, Buffer.from(data));
    for (let progress = true; progress;) {
      progress = false;
      for (const [o, d] of this.chunks) {
        if (o <= this.data.length && o + d.length > this.data.length) {
          this.data = Buffer.concat([this.data, d.subarray(this.data.length - o)]); this.chunks.delete(o); progress = true;
        } else if (o + d.length <= this.data.length) this.chunks.delete(o);
      }
    }
  }
}

// ---------------- transport parameters ----------------
function encodeTransportParams(scid) {
  const tp = (id, val) => Buffer.concat([encVarint(id), encVarint(val.length), val]);
  return Buffer.concat([
    tp(0x01, encVarint(10000)), tp(0x03, encVarint(1472)), tp(0x04, encVarint(1 << 20)), tp(0x05, encVarint(1 << 18)),
    tp(0x06, encVarint(1 << 18)), tp(0x07, encVarint(1 << 18)), tp(0x08, encVarint(16)), tp(0x09, encVarint(16)),
    tp(0x0e, encVarint(4)), tp(0x0f, scid),
  ]);
}
function decodeTransportParams(buf) {
  const out = {}; let o = 0;
  try {
    while (o < buf.length) {
      let id; let len;
      [id, o] = readVarint(buf, o); [len, o] = readVarint(buf, o);
      const v = buf.subarray(o, o + len); o += len;
      const name = TP_NAMES[id] || ((id % 31 === 27) ? null : `0x${id.toString(16)}`);
      if (!name) continue; // GREASE (31 * N + 27)
      if (TP_INT.has(id)) { try { out[name] = readVarint(v, 0)[0]; } catch { out[name] = v.toString('hex'); } }
      else if (id === 0x0c || id === 0x2ab2) out[name] = true;
      else if (id === 0x11 && v.length >= 4) {
        const vs = []; for (let i = 0; i + 4 <= v.length; i += 4) vs.push(versionName(v.readUInt32BE(i)));
        out[name] = { chosen: vs[0], available: vs.slice(1) };
      } else out[name] = v.toString('hex');
    }
  } catch { /* partial */ }
  return out;
}

// ---------------- TLS ----------------
/** Random ML-KEM encapsulation key: 12-bit coefficients < q, plus rho. Passes the FIPS 203 modulus check. */
function fakeMlkemKey(k) {
  const t = Buffer.alloc(384 * k);
  for (let i = 0; i < t.length; i += 3) {
    const a = crypto.randomInt(3329); const b = crypto.randomInt(3329);
    t[i] = a & 0xff; t[i + 1] = (a >> 8) | ((b & 0xf) << 4); t[i + 2] = b >> 4;
  }
  return Buffer.concat([t, crypto.randomBytes(32)]);
}
function ecShare(curve) { const e = crypto.createECDH(curve); e.generateKeys(); return { pub: e.getPublicKey(), derive: (k) => e.computeSecret(k) }; }
function okpShare(type) {
  const kp = crypto.generateKeyPairSync(type);
  const crv = type === 'x25519' ? 'X25519' : 'X448';
  return { pub: Buffer.from(kp.publicKey.export({ format: 'jwk' }).x, 'base64url'),
    derive: (k) => crypto.diffieHellman({ privateKey: kp.privateKey, publicKey: crypto.createPublicKey({ key: { kty: 'OKP', crv, x: k.toString('base64url') }, format: 'jwk' }) }) };
}
/**
 * Key share for a group. derive(serverShare) -> shared secret, or null when we cannot
 * (ML-KEM: node 22 has no ML-KEM, so a syntactically valid but unusable key is sent;
 * enough to learn whether the server accepts the group).
 */
function keyShare(group) {
  const ec = { 23: 'prime256v1', 24: 'secp384r1', 25: 'secp521r1' };
  if (group === 29) { const s = okpShare('x25519'); return { group, key: s.pub, derive: s.derive }; }
  if (group === 30) { const s = okpShare('x448'); return { group, key: s.pub, derive: s.derive }; }
  if (ec[group]) { const s = ecShare(ec[group]); return { group, key: s.pub, derive: s.derive }; }
  if (group === 4588) return { group, key: Buffer.concat([fakeMlkemKey(3), okpShare('x25519').pub]), derive: null, synthetic: true };
  if (group === 4587) return { group, key: Buffer.concat([ecShare('prime256v1').pub, fakeMlkemKey(3)]), derive: null, synthetic: true };
  if (group === 4589) return { group, key: Buffer.concat([ecShare('secp384r1').pub, fakeMlkemKey(4)]), derive: null, synthetic: true };
  if (group >= 512 && group <= 514) return { group, key: fakeMlkemKey(group - 510), derive: null, synthetic: true };
  return null;
}

/** TLS 1.3 ClientHello for QUIC: hello.js output + quic_transport_parameters (0x39). */
function buildQuicClientHello({ sni, ciphers, groups, shares, alpn, scid, random }) {
  const h = buildClientHello({
    version: 0x0304, tls13: true, sni, ciphers, groups, keyShares: shares.map((s) => ({ group: s.group, key: s.key })), alpn, random,
    sessionId: Buffer.alloc(0), sessionTicket: false, ems: false, padding: false, ecPointFormats: false, heartbeat: false,
  });
  const body = appendExtensions(h.handshake.subarray(4), [ext(0x39, encodeTransportParams(scid))], false);
  return Buffer.concat([Buffer.from([1, body.length >> 16, (body.length >> 8) & 0xff, body.length & 0xff]), body]);
}

const versionName = (v) => {
  if (VP[v]) return VP[v].name;
  if ((v & 0x0f0f0f0f) === 0x0a0a0a0a) return `grease-0x${v.toString(16).padStart(8, '0')}`;
  if ((v >>> 8) === 0xff0000) return `draft-${v & 0xff}`;
  if ((v >>> 24) === 0x51) return Buffer.from(u32(v)).toString('latin1'); // Google QUIC Q0xx
  if ((v >>> 24) === 0x54) return Buffer.from(u32(v)).toString('latin1'); // Google T0xx
  if ((v >>> 4) === 0xfaceb00) return `mvfst-${v & 0xf}`;
  if (v === 0x709a50c4) return 'QUICv2-draft';
  return `0x${v.toString(16).padStart(8, '0')}`;
};

// ---------------- version negotiation probe ----------------
async function versionNegotiation(target, o) {
  let s;
  try { s = await openUdp(target, 443); } catch (e) { return { error: e.message }; }
  const dcid = crypto.randomBytes(8); const scid = crypto.randomBytes(8);
  const grease = (crypto.randomBytes(4).readUInt32BE(0) & 0xf0f0f0f0 | 0x0a0a0a0a) >>> 0;
  const head = Buffer.concat([Buffer.from([0xc0 | crypto.randomInt(64)]), u32(grease), Buffer.from([8]), dcid, Buffer.from([8]), scid]);
  const pkt = Buffer.concat([head, crypto.randomBytes(1200 - head.length)]);
  const res = { grease: versionName(grease) };
  try {
    for (let i = 0; i < (o.tries || 2); i++) {
      s.send(pkt);
      const end = Date.now() + o.timeout;
      while (Date.now() < end) {
        const d = await s.recv(end - Date.now());
        if (!d) break;
        const p = splitPackets(d)[0];
        if (p && p.form === 'vn' && p.dcid.equals(scid)) {
          res.versions = p.versions.filter((v) => (v & 0x0f0f0f0f) !== 0x0a0a0a0a);
          res.greased = p.versions.length - res.versions.length;
          res.scidEcho = p.scid.equals(dcid);
          return res;
        }
        res.other = true;
      }
      if (s.refused) { res.refused = true; return res; }
      if (s.error) { res.error = s.error; return res; }
    }
    res.timeout = true;
    return res;
  } finally { s.close(); }
}

// ---------------- handshake ----------------
/**
 * One QUIC handshake attempt. o: { version, ciphers, groups, shareGroups, alpn, sni, full, timeout, tries }.
 * full=false stops at ServerHello (enough for enumeration); full=true continues through
 * the Handshake packets to EncryptedExtensions + Certificate.
 */
async function quicHandshake(target, o) {
  const version = o.version || QV1;
  const res = { version: VP[version].name, retry: false, hrr: null, packets: 0 };
  let s;
  try { s = await openUdp(target, 443); } catch (e) { res.error = e.message; return res; }
  const odcid = crypto.randomBytes(8); let dcid = odcid;
  const scid = crypto.randomBytes(8);
  let token = Buffer.alloc(0);
  const random = crypto.randomBytes(32);
  let groups = o.groups || [29, 23, 24];
  let shares = (o.shareGroups || [29, 23]).map(keyShare).filter(Boolean);
  const alpn = o.alpn || ['h3'];
  const mkCH = () => buildQuicClientHello({ sni: o.sni, ciphers: o.ciphers || [0x1301, 0x1302, 0x1303], groups, shares, alpn, scid, random });
  let ch1 = mkCH(); let ch2 = null;
  let serverVersion = version;
  let pnSend = 0; let hsPnSend = 0;
  const spaces = { initial: { stream: new CryptoStream(), pns: new Set(), largest: -1 }, handshake: { stream: new CryptoStream(), pns: new Set(), largest: -1 } };
  let hs = null; // { hash, sKeys, cKeys }
  const pending = [];
  let initialDcidForKeys = odcid; // keys stay bound to the DCID of the first Initial (or the Retry SCID)

  const sendCrypto = (data, base = 0) => {
    const MAX = o.maxChunk || 1100;
    for (let off = 0; off < data.length; off += MAX) {
      const chunk = data.subarray(off, off + MAX);
      const pkt = buildLongPacket({ version, type: 'initial', dcid, scid, token, pn: pnSend++, payload: cryptoFrame(base + off, chunk),
        keys: initialKeys(initialDcidForKeys, version).client, minSize: 1200 });
      s.send(pkt);
    }
  };
  const sendHello = () => { sendCrypto(ch1, 0); if (ch2) sendCrypto(ch2, ch1.length); };
  const sendAcks = () => {
    const parts = [];
    if (spaces.initial.pns.size) {
      parts.push(buildLongPacket({ version: serverVersion, type: 'initial', dcid, scid, token, pn: pnSend++, payload: ackFrame(spaces.initial.pns),
        keys: initialKeys(initialDcidForKeys, serverVersion).client, minSize: hs ? 0 : 1200 }));
    }
    if (hs && spaces.handshake.pns.size) {
      parts.push(buildLongPacket({ version: serverVersion, type: 'handshake', dcid, scid, pn: hsPnSend++, payload: ackFrame(spaces.handshake.pns), keys: hs.cKeys }));
    }
    let d = Buffer.concat(parts);
    if (d.length && d.length < 1200 && !hs) d = Buffer.concat([d, Buffer.alloc(1200 - d.length)]);
    if (d.length) s.send(d);
  };

  const processTls = () => {
    // Initial space: ServerHello (or HRR)
    if (!res.sh) {
      const { msgs } = splitHandshake(spaces.initial.stream.data);
      const off = ch2 ? res.hrrRawLen : 0;
      const m = off ? splitHandshake(spaces.initial.stream.data.subarray(off)).msgs[0] : msgs[0];
      if (!m) return;
      if (m.type !== 2) { res.error = `unexpected TLS message ${m.type} in Initial`; return 'stop'; }
      const sh = parseServerHello(m.body);
      if (sh.isHRR) {
        if (ch2) { res.error = 'second HelloRetryRequest'; return 'stop'; }
        res.hrr = GROUPS[sh.keyShareGroup] || sh.keyShareGroup;
        res.hrrGroup = sh.keyShareGroup;
        res.hrrRaw = Buffer.from(m.raw); res.hrrRawLen = m.raw.length; res.hrrCipher = sh.cipher;
        if (o.stopAtHrr) { res.cipher = sh.cipher; res.group = sh.keyShareGroup; res.helloRetryOnly = true; return 'stop'; }
        const ks = keyShare(sh.keyShareGroup);
        if (!ks) { res.error = `HelloRetryRequest for unsupported group ${res.hrr}`; res.cipher = sh.cipher; res.group = sh.keyShareGroup; res.helloRetryOnly = true; return 'stop'; }
        shares = [ks];
        const cookie = sh.extensions.get(EXT.COOKIE);
        let c2 = mkCH();
        if (cookie) { // echo the cookie extension verbatim
          const b = appendExtensions(c2.subarray(4), [ext(EXT.COOKIE, cookie)], false);
          c2 = Buffer.concat([Buffer.from([1, b.length >> 16, (b.length >> 8) & 0xff, b.length & 0xff]), b]);
        }
        ch2 = c2;
        sendCrypto(ch2, ch1.length);
        return null;
      }
      res.sh = sh; res.cipher = sh.cipher; res.group = sh.keyShareGroup;
      if (sh.version !== 0x0304) { res.error = 'server did not negotiate TLS 1.3'; return 'stop'; }
      if (!o.full) return 'stop';
      const p = SUITES[sh.cipher];
      const share = shares.find((x) => x.group === sh.keyShareGroup);
      if (!p) { res.error = `cannot decrypt cipher 0x${sh.cipher.toString(16)}`; return 'stop'; }
      if (!share || !share.derive) { res.error = 'key share cannot be derived (synthetic share)'; return 'stop'; }
      const shared = share.derive(sh.keyShare);
      let transcript;
      if (ch2) {
        const h1 = digest(p.hash, ch1);
        transcript = Buffer.concat([Buffer.from([0xfe, 0, 0, h1.length]), h1, res.hrrRaw, ch2, m.raw]);
      } else transcript = Buffer.concat([ch1, m.raw]);
      const zero = Buffer.alloc(p.hashLen);
      const early = hmac(p.hash, zero, zero);
      const derived = expandLabel(p.hash, early, 'derived', digest(p.hash, Buffer.alloc(0)), p.hashLen);
      const hsSecret = hmac(p.hash, derived, shared);
      const th = digest(p.hash, transcript);
      const sHs = expandLabel(p.hash, hsSecret, 's hs traffic', th, p.hashLen);
      const cHs = expandLabel(p.hash, hsSecret, 'c hs traffic', th, p.hashLen);
      hs = { sKeys: packetKeys(sHs, sh.cipher, serverVersion), cKeys: packetKeys(cHs, sh.cipher, serverVersion) };
      return 'keys';
    }
    // Handshake space: EncryptedExtensions, Certificate ...
    const { msgs } = splitHandshake(spaces.handshake.stream.data);
    for (const m of msgs) {
      if (m.type === 8 && !res.ee) {
        const ee = parseExtensions(new Reader(m.body));
        res.ee = [...ee.keys()];
        const a = ee.get(EXT.ALPN);
        if (a && a.length > 3) res.alpn = a.subarray(3, 3 + a[2]).toString();
        const tp = ee.get(0x39) || ee.get(0xffa5);
        if (tp) res.transportParams = decodeTransportParams(tp);
        if (ee.has(EXT.EARLY_DATA)) res.earlyData = true;
      }
      if (m.type === 13) res.clientCertRequested = true;
      if (m.type === 11 && !res.certs) { try { res.certs = parseCertificates(m.body, true); } catch { res.certs = []; } return 'stop'; }
      if (m.type === 25 && !res.certs) { res.compressedCert = true; return 'stop'; }
      if (m.type === 20) return 'stop';
    }
    return null;
  };

  const handlePacket = (pkt) => {
    if (pkt.form === 'vn') { if (pkt.dcid.equals(scid)) { res.vn = pkt.versions.map(versionName); return 'stop'; } return null; }
    if (pkt.form !== 'long' || pkt.unknownVersion) return null;
    if (pkt.type === 'retry') {
      if (res.retry || res.sh) return null;
      const tagOk = retryTag(pkt.raw.subarray(0, pkt.raw.length - 16), dcid, pkt.version).equals(pkt.tag);
      res.retryTagValid = tagOk;
      if (!tagOk) return null;
      res.retry = true; res.retryTokenLen = pkt.token.length;
      token = Buffer.from(pkt.token); dcid = Buffer.from(pkt.scid); initialDcidForKeys = dcid;
      sendHello();
      return null;
    }
    if (pkt.type === 'initial') {
      if (pkt.version !== version) serverVersion = pkt.version; // compatible version negotiation (RFC 9368)
      let r;
      try { r = openPacket(pkt, initialKeys(initialDcidForKeys, pkt.version).server, spaces.initial.largest); } catch { return null; }
      res.packets++;
      if (!res.serverScid) { res.serverScid = pkt.scid.toString('hex'); dcid = Buffer.from(pkt.scid); }
      spaces.initial.pns.add(r.pn); spaces.initial.largest = Math.max(spaces.initial.largest, r.pn);
      const f = parseFrames(r.payload);
      if (f.close) { res.close = f.close; return 'stop'; }
      for (const c of f.crypto) spaces.initial.stream.add(c.offset, c.data);
      return processTls();
    }
    if (pkt.type === 'handshake') {
      if (!hs) { pending.push(pkt); return null; }
      let r;
      try { r = openPacket(pkt, hs.sKeys, spaces.handshake.largest); } catch { res.hsDecryptErrors = (res.hsDecryptErrors || 0) + 1; return null; }
      res.packets++;
      spaces.handshake.pns.add(r.pn); spaces.handshake.largest = Math.max(spaces.handshake.largest, r.pn);
      const f = parseFrames(r.payload);
      if (f.close) { res.close = f.close; return 'stop'; }
      for (const c of f.crypto) spaces.handshake.stream.add(c.offset, c.data);
      return processTls();
    }
    return null;
  };

  try {
    sendHello();
    let sent = 1; let idleAcks = 0;
    let deadline = Date.now() + o.timeout;
    let stop = false;
    while (!stop) {
      if (o.signal && o.signal.aborted) { res.error = 'aborted'; break; }
      const d = await s.recv(Math.max(1, deadline - Date.now()));
      if (!d) {
        if (s.refused) { res.refused = true; break; }
        if (s.error) { res.error = s.error; break; }
        if (res.sh && hs && idleAcks < 4) { idleAcks++; sendAcks(); deadline = Date.now() + o.timeout; continue; }
        if (sent >= (o.tries || 3)) { res.timeout = true; break; }
        sent++; sendHello(); deadline = Date.now() + o.timeout;
        continue;
      }
      res.any = true;
      for (const pkt of splitPackets(d)) {
        const r = handlePacket(pkt);
        if (r === 'stop') { stop = true; break; }
        if (r === 'keys') {
          while (pending.length && !stop) if (handlePacket(pending.shift()) === 'stop') stop = true;
        }
      }
      if (!stop && (res.sh || spaces.initial.pns.size)) { sendAcks(); deadline = Math.min(deadline, Date.now() + o.timeout); }
    }
    // Close politely so the server drops its state (CONNECTION_CLOSE in an Initial packet).
    if (res.any && !res.close && !res.vn) {
      try {
        s.send(buildLongPacket({ version: serverVersion, type: 'initial', dcid, scid, token, pn: pnSend++,
          payload: Buffer.concat([encVarint(0x1c), encVarint(0), encVarint(0), encVarint(0)]),
          keys: initialKeys(initialDcidForKeys, serverVersion).client, minSize: 1200 }));
      } catch { /* ignore */ }
    }
  } catch (e) { res.error = e.message; } finally { await sleep(2); s.close(); }
  res.serverVersion = VP[serverVersion].name;
  res.ok = !!res.sh && !res.close;
  return res;
}

// ---------------- analysis ----------------
function sniOf(target) {
  const n = target.sni || target.host;
  return n && !net.isIP(n) ? n : undefined;
}
const baseOpts = (target, opts) => ({ timeout: Math.min(opts.timeout || target.readTimeout || 1500, 3000), signal: opts.signal, sni: sniOf(target) });

async function detect(target, opts = {}) {
  try {
    const o = { ...baseOpts(target, opts), tries: 2, timeout: Math.min(opts.timeout || target.readTimeout || 1500, 2000) };
    const vn = await versionNegotiation(target, o);
    if (vn.versions) return true;
    if (vn.refused) return false;
    const r = await quicHandshake(target, { ...o, tries: 1, full: false });
    return !!(r.sh || r.close || r.retry || r.vn);
  } catch { return false; }
}

async function analyze(target, opts = {}) {
  const out = { service: 'quic', encrypted: false, protocolList: [], details: {}, findings: [] };
  try {
    const o = { ...baseOpts(target, opts) };
    const details = { port: target.port || 443 };
    const host = sniOf(target);
    const vn = await versionNegotiation(target, o);
    details.versionNegotiation = vn.versions ? { versions: vn.versions.map(versionName), raw: vn.versions.map((v) => `0x${v.toString(16).padStart(8, '0')}`), greaseEchoed: vn.greased } : { answered: false, reason: vn.refused ? 'refused' : vn.error || 'no response' };
    if (vn.refused) { out.error = 'port closed (ICMP unreachable)'; out.details = details; return out; }
    const offered = vn.versions || [];
    const v1Expected = !vn.versions || offered.includes(QV1);

    // Main handshake (full): try h3 first, then other ALPNs if the server rejects it.
    let main = null;
    for (const alpn of [opts.alpn || ['h3'], ['h3', 'h3-29', 'hq-interop', 'hq-29', 'doq', 'smb', 'h2', 'http/1.1']]) {
      if (!v1Expected && !offered.includes(QV2)) break;
      const ver = v1Expected ? QV1 : QV2;
      main = await quicHandshake(target, { ...o, version: ver, alpn, full: true });
      if (!(main.close && main.close.tlsAlert === 'no_application_protocol')) break;
    }
    if (main && !main.sh && main.hrrGroup != null && keyShare(main.hrrGroup) && !keyShare(main.hrrGroup).synthetic) {
      // HelloRetryRequest did not complete (some stacks fail the second ClientHello):
      // start over offering the requested group's key share directly.
      const again = await quicHandshake(target, { ...o, version: main.serverVersion === 'QUICv2' ? QV2 : QV1, alpn: opts.alpn || ['h3'],
        groups: [main.hrrGroup], shareGroups: [main.hrrGroup], full: true });
      if (again.sh) { again.hrr = main.hrr; again.hrrSecondHelloFailed = !!main.timeout; main = again; }
    }
    if (!main && !vn.versions) { out.error = 'no QUIC response'; out.details = details; return out; }
    if (main && !main.any && !vn.versions) { out.error = main.refused ? 'port closed (ICMP unreachable)' : 'no QUIC response'; out.details = details; return out; }

    const supported = new Set();
    if (main && main.sh) supported.add(main.serverVersion);
    for (const v of offered) if (VP[v]) supported.add(VP[v].name);
    // QUICv2: confirm with a v2 Initial (unless the VN list excludes it).
    if (!(o.signal && o.signal.aborted) && (!vn.versions || offered.includes(QV2))) {
      const r2 = await quicHandshake(target, { ...o, version: QV2, full: false });
      details.quicv2 = { handshake: !!r2.sh, retry: r2.retry, error: r2.error || (r2.close && (r2.close.tlsAlert || r2.close.error)) || (r2.vn ? 'version negotiation' : r2.timeout ? 'no response' : undefined) };
      if (r2.sh) supported.add('QUICv2');
    }
    out.protocolList = ['QUICv1', 'QUICv2'].filter((n) => supported.has(n));
    for (const v of offered) if (!VP[v] && !out.protocolList.includes(versionName(v))) out.protocolList.push(versionName(v));

    if (main) {
      const h = { completed: !!main.certs, version: main.serverVersion, retry: main.retry, retryTokenLength: main.retryTokenLen,
        helloRetryRequest: main.hrr, packetsDecrypted: main.packets };
      if (main.hrrSecondHelloFailed) h.helloRetrySecondHelloUnanswered = true;
      if (main.sh) {
        const ci = suiteInfo(main.cipher);
        h.cipher = { id: main.cipher, hex: `0x${main.cipher.toString(16)}`, name: ci.name, strength: ci.strength };
        h.group = GROUPS[main.group] || main.group;
      }
      if (main.alpn) h.alpn = main.alpn;
      if (main.transportParams) h.transportParameters = main.transportParams;
      if (main.ee) h.encryptedExtensions = main.ee;
      if (main.compressedCert) h.note = 'server sent a CompressedCertificate';
      if (main.clientCertRequested) h.clientCertRequested = true;
      if (main.close) h.closed = main.close;
      if (main.error) h.error = main.error;
      details.handshake = h;
      if (main.certs && main.certs.length) {
        const chain = main.certs.map((der) => parseCertificate(der));
        details.cert = { chain, hostMatch: host ? hostMatches(chain[0], host) : null };
      }
    }

    // Enumerate TLS 1.3 cipher suites and groups, one at a time.
    const ver = main && main.sh && main.serverVersion === 'QUICv2' ? QV2 : QV1;
    if (opts.enumerate !== false && main && (main.sh || main.close)) {
      const ciphers = [];
      // Offer the key share the server accepted so the probes do not depend on HelloRetryRequest.
      const kxOpts = main.sh && keyShare(main.group) && !keyShare(main.group).synthetic ? { groups: [main.group], shareGroups: [main.group] } : {};
      for (const id of [0x1301, 0x1302, 0x1303, 0x1304]) {
        if (o.signal && o.signal.aborted) break;
        const r = await quicHandshake(target, { ...o, version: ver, ciphers: [id], ...kxOpts, tries: 2, full: false });
        if (r.sh && r.cipher === id) { const ci = suiteInfo(id); ciphers.push({ id, hex: `0x${id.toString(16)}`, name: ci.name, strength: ci.strength }); }
        if (opts.delay) await sleep(opts.delay);
      }
      details.ciphers = ciphers;
      const groups = []; const rejected = [];
      for (const g of ENUM_GROUPS) {
        if (o.signal && o.signal.aborted) break;
        const ks = keyShare(g);
        if (!ks) continue;
        // Classic groups: send a real key share (ServerHello proves it). Large ML-KEM shares
        // need a multi-datagram ClientHello that some servers mishandle, so for those offer
        // the group with an empty key_share list and accept a HelloRetryRequest for it.
        const r = ks.synthetic
          ? await quicHandshake(target, { ...o, version: ver, groups: [g], shareGroups: [], stopAtHrr: true, tries: 2, full: false })
          : await quicHandshake(target, { ...o, version: ver, groups: [g], shareGroups: [g], tries: 2, full: false });
        const ok = (r.sh && r.group === g) || (r.hrr && r.helloRetryOnly && r.group === g);
        if (ok) groups.push({ id: g, name: GROUPS[g] || String(g), ...(ks.synthetic ? { detectedWith: 'HelloRetryRequest' } : {}) });
        else rejected.push(GROUPS[g] || String(g));
        if (opts.delay) await sleep(opts.delay);
      }
      details.groups = groups;
      details.groupsRejected = rejected;
      // Group the server prefers when the client offers everything (shares for x25519 + P-256 only).
      const pref = await quicHandshake(target, { ...o, version: ver, groups: ENUM_GROUPS.filter((g) => keyShare(g)), shareGroups: [29, 23], stopAtHrr: true, full: false });
      if (pref.sh || pref.hrr) details.preferredGroup = pref.hrr || GROUPS[pref.group] || pref.group;
    }

    out.encrypted = !!(vn.versions || (main && main.any));
    out.details = details;
    // Without a single ServerHello only the version list is known: no cipher, group or certificate to rate
    if (!(main && main.sh) && !details.quicv2?.handshake && !(details.ciphers && details.ciphers.length)) {
      out.inconclusive = !main ? `No handshake tried: the server offers only ${offered.map(versionName).join(', ')}`
        : main.close ? `The server refused the QUIC handshake: ${main.close.tlsAlert || main.close.error || 'connection closed'}`
          : 'No answer to the QUIC handshake';
    }
    out.findings = buildFindings(details, out.protocolList, host);
    if (out.inconclusive) {
      out.findings.push({ severity: 'info', category: 'protocol', title: 'QUIC not analysed: no handshake succeeded', detail: `${out.inconclusive}. Its ciphers, key exchange and certificate are not known.${
        main && !main.close ? ' The server does answer small QUIC packets, so the handshake is probably lost on the way: either a VPN or tunnel has too small an MTU (handshake packets are at least 1228 bytes over IPv4 and 1248 over IPv6, and may not be fragmented), or a firewall filters QUIC. Check the MTU at both ends of the tunnel, or try from another network.' : ''}` });
    }
    if (main && !main.sh && !vn.versions) out.error = main.error || (main.close ? `connection closed: ${main.close.tlsAlert || main.close.error}` : 'handshake failed');
  } catch (e) { out.error = e.message; }
  return out;
}

function buildFindings(details, protocols, host) {
  const f = [];
  const add = (severity, category, title, detail) => f.push({ severity, category, title, detail });
  const old = protocols.filter((p) => /^draft-|^Q0|^T0|^mvfst/.test(p));
  if (old.length) add('low', 'protocol', 'Pre-standard QUIC versions offered', `${old.join(', ')}: drafts / Google QUIC are obsolete.`);
  if (protocols.includes('QUICv1')) add('info', 'protocol', 'QUIC / HTTP/3 endpoint', `Versions: ${protocols.join(', ')}; TLS 1.3 only.`);
  const h = details.handshake || {};
  if (h.transportParameters && h.transportParameters.disable_active_migration === undefined && h.transportParameters.preferred_address) {
    add('info', 'feature', 'Server announces a preferred address', h.transportParameters.preferred_address);
  }
  if (details.groups && details.groups.length && !details.groups.some((g) => [4587, 4588, 4589, 512, 513, 514].includes(g.id))) {
    add('info', 'kx', 'No post-quantum hybrid key exchange', 'Consider X25519MLKEM768 against harvest-now-decrypt-later.');
  }
  if (details.cert && details.cert.chain) certFindings(details.cert.chain, host, add);
  const rank = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  f.sort((a, b) => rank[b.severity] - rank[a.severity]);
  return f;
}

module.exports = {
  detect, analyze, quicHandshake, versionNegotiation,
  initialKeys, packetKeys, expandLabel, buildLongPacket, splitPackets, openPacket, retryTag, parseFrames, ackFrame,
  encVarint, readVarint, encodeTransportParams, decodeTransportParams, buildQuicClientHello, versionName, hpMask, aeadOpen,
  QV1, QV2,
};
