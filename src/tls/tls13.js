'use strict';
// TLS 1.3 handshake far enough to decrypt the server's encrypted flight, so we can
// read EncryptedExtensions and the Certificate chain (they are encrypted in 1.3).
// The protocol logic (key schedule, record protection, message parsing) is written
// here; node:crypto supplies only modern primitives (X25519/P-256, SHA-2, HMAC,
// AES-GCM, ChaCha20-Poly1305), which are not at risk of being removed.
const crypto = require('crypto');
const { open } = require('./conn');
const { buildClientHello } = require('./hello');
const { splitRecords, splitHandshake, parseServerHello, parseCertificates, parseExtensions, Reader } = require('./parser');
const { HS, ALERTS, EXT } = require('./constants');

const SUITE_PARAMS = {
  0x1301: { hash: 'sha256', hashLen: 32, keyLen: 16, aead: 'aes-128-gcm' },
  0x1302: { hash: 'sha384', hashLen: 48, keyLen: 32, aead: 'aes-256-gcm' },
  0x1303: { hash: 'sha256', hashLen: 32, keyLen: 32, aead: 'chacha20-poly1305' },
};

const hmac = (hash, key, data) => crypto.createHmac(hash, key).update(data).digest();
const digest = (hash, data) => crypto.createHash(hash).update(data).digest();

function hkdfExpand(hash, prk, info, len) {
  const out = [];
  let t = Buffer.alloc(0);
  for (let i = 1; Buffer.concat(out).length < len; i++) {
    t = hmac(hash, prk, Buffer.concat([t, info, Buffer.from([i])]));
    out.push(t);
  }
  return Buffer.concat(out).subarray(0, len);
}
function expandLabel(hash, secret, label, context, len) {
  const full = Buffer.from(`tls13 ${label}`, 'ascii');
  const info = Buffer.concat([Buffer.from([len >> 8, len & 0xff, full.length]), full,
    Buffer.from([context.length]), context]);
  return hkdfExpand(hash, secret, info, len);
}

function makeShares() {
  const x = crypto.generateKeyPairSync('x25519');
  const xPub = Buffer.from(x.publicKey.export({ format: 'jwk' }).x, 'base64url');
  const p256 = crypto.createECDH('prime256v1'); p256.generateKeys();
  return {
    shares: [{ group: 29, key: xPub }, { group: 23, key: p256.getPublicKey() }],
    derive(group, serverKey) {
      if (group === 29) {
        const pub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: serverKey.toString('base64url') }, format: 'jwk' });
        return crypto.diffieHellman({ privateKey: x.privateKey, publicKey: pub });
      }
      if (group === 23) return p256.computeSecret(serverKey);
      throw new Error(`unsupported key share group ${group}`);
    },
  };
}

/**
 * Performs a TLS 1.3 handshake up to the server Certificate.
 * Returns { ok, cipher, group, certs[], alpn, extensions[], error }.
 */
async function fetchTLS13(target, opts = {}) {
  const kp = makeShares();
  const hello = buildClientHello({
    version: 0x0304, tls13: true, sni: target.sni, ciphers: [0x1301, 0x1302, 0x1303],
    groups: [29, 23], keyShares: kp.shares, alpn: opts.alpn || ['h2', 'http/1.1'],
  });
  let io;
  try { io = await open(target); } catch (e) { return { ok: false, error: e.message }; }

  const state = { sh: null, keys: null, seq: 0n, hs: Buffer.alloc(0), certs: null, ee: null, alert: null, error: null, consumed: 0 };
  const step = (buf) => {
    const { records } = splitRecords(buf);
    let plainHs = Buffer.alloc(0);
    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      if (!state.sh) {
        if (rec.type === 21) { state.alert = ALERTS[rec.payload[1]] || rec.payload[1]; return true; }
        if (rec.type !== 22) continue;
        plainHs = Buffer.concat([plainHs, rec.payload]);
        const { msgs } = splitHandshake(plainHs);
        if (!msgs.length) continue;
        const m = msgs[0];
        if (m.type !== HS.SERVER_HELLO) { state.error = 'unexpected message'; return true; }
        const sh = parseServerHello(m.body);
        state.sh = sh;
        if (sh.isHRR) { state.error = 'server sent HelloRetryRequest for an unsupported group'; return true; }
        if (sh.version !== 0x0304) { state.error = 'server did not negotiate TLS 1.3'; return true; }
        const p = SUITE_PARAMS[sh.cipher];
        if (!p) { state.error = `cannot decrypt cipher 0x${sh.cipher.toString(16)}`; return true; }
        const shared = kp.derive(sh.keyShareGroup, sh.keyShare);
        const zero = Buffer.alloc(p.hashLen);
        const early = hmac(p.hash, zero, zero);
        const derived = expandLabel(p.hash, early, 'derived', digest(p.hash, Buffer.alloc(0)), p.hashLen);
        const hsSecret = hmac(p.hash, derived, shared);
        const th = digest(p.hash, Buffer.concat([hello.handshake, m.raw]));
        const sHs = expandLabel(p.hash, hsSecret, 's hs traffic', th, p.hashLen);
        state.keys = { p, key: expandLabel(p.hash, sHs, 'key', Buffer.alloc(0), p.keyLen),
          iv: expandLabel(p.hash, sHs, 'iv', Buffer.alloc(0), 12) };
        state.firstEncrypted = i + 1;
        state.seq = 0n; state.hs = Buffer.alloc(0);
        continue;
      }
      if (i < state.firstEncrypted) continue;
      if (rec.type === 20) continue; // middlebox-compat CCS
      if (rec.type === 21) { state.alert = ALERTS[rec.payload[1]] || rec.payload[1]; return true; }
      if (rec.type !== 23) continue;
      // decrypt (records are re-walked each time; recompute seq from index)
      const encIndex = records.slice(state.firstEncrypted, i).filter((r) => r.type === 23).length;
      const nonce = Buffer.from(state.keys.iv);
      const seqBuf = Buffer.alloc(8); seqBuf.writeBigUInt64BE(BigInt(encIndex));
      for (let j = 0; j < 8; j++) nonce[4 + j] ^= seqBuf[j];
      const ct = rec.payload.subarray(0, rec.payload.length - 16);
      const tag = rec.payload.subarray(rec.payload.length - 16);
      let plain;
      try {
        const d = crypto.createDecipheriv(state.keys.p.aead, state.keys.key, nonce, { authTagLength: 16 });
        d.setAAD(rec.header); d.setAuthTag(tag);
        plain = Buffer.concat([d.update(ct), d.final()]);
      } catch { state.error = 'record decryption failed'; return true; }
      let end = plain.length - 1;
      while (end >= 0 && plain[end] === 0) end--;
      const ctype = plain[end];
      const content = plain.subarray(0, end);
      if (ctype === 21) { state.alert = ALERTS[content[1]] || content[1]; return true; }
      if (ctype !== 22) continue;
      if (encIndex === 0) state.hs = Buffer.alloc(0);
      state.hs = Buffer.concat([state.hs, content]);
    }
    if (!state.keys) return false;
    const { msgs } = splitHandshake(state.hs);
    for (const m of msgs) {
      if (m.type === HS.ENCRYPTED_EXTENSIONS) state.ee = parseExtensions(new Reader(m.body));
      if (m.type === HS.CERTIFICATE_REQUEST) state.clientCertRequested = true;
      if (m.type === HS.CERTIFICATE) { state.certs = parseCertificates(m.body, true); return true; }
      if (m.type === HS.FINISHED) return true; // PSK / no cert
    }
    return false;
  };

  try {
    io.write(hello.record);
    // Re-parse the whole accumulated stream each time new data arrives.
    let acc = Buffer.alloc(0);
    for (;;) {
      const r = await io.read((buf) => buf.length > 0);
      if (r.reason !== 'match') { if (!state.certs) state.error = state.error || `connection ${r.reason}`; break; }
      acc = Buffer.concat([acc, r.data]);
      state.hs = Buffer.alloc(0);
      if (step(acc)) break;
    }
  } finally { io.close(); }

  const out = { ok: !!state.certs, error: state.error, alert: state.alert };
  if (state.sh) { out.cipher = state.sh.cipher; out.group = state.sh.keyShareGroup; }
  if (state.certs) out.certs = state.certs;
  if (state.ee) {
    out.extensions = [...state.ee.keys()];
    const alpn = state.ee.get(EXT.ALPN);
    if (alpn && alpn.length > 3) out.alpn = alpn.subarray(3, 3 + alpn[2]).toString();
  }
  out.clientCertRequested = !!state.clientCertRequested;
  return out;
}

module.exports = { fetchTLS13 };
