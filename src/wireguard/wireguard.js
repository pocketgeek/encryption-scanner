'use strict';
// WireGuard probe, UDP 51820. WireGuard (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s) is silent
// to anyone who is not an authorised peer and has no cipher negotiation, so there is no
// unauthenticated way to confirm it or to weaken it. We send a correctly built 148-byte
// handshake initiation (real Noise IK first message: ephemeral, encrypted static,
// encrypted TAI64N timestamp, MAC1 keyed with the responder public key) and classify:
//   closed        ICMP port unreachable
//   open|filtered silence (consistent with WireGuard, unconfirmable)
//   responded     handshake response (type 2) or cookie reply (type 3) -> confirmed WireGuard
// node:crypto supplies X25519, ChaCha20-Poly1305, BLAKE2s-256 and HMAC-BLAKE2s.
// Keyed BLAKE2s with a 16-byte output (MAC1) is not exposed by node, so BLAKE2s is
// implemented here (verified against node's blake2s256 and RFC 7693 / reference KATs).
const dgram = require('dgram');
const net = require('net');
const crypto = require('crypto');

// ---------------- BLAKE2s (RFC 7693) ----------------
const IV = Uint32Array.from([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4], [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13], [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11], [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5], [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];
const rotr = (x, n) => (x >>> n) | (x << (32 - n));

function compress(h, block, t, last) {
  const v = new Uint32Array(16); const m = new Uint32Array(16);
  for (let i = 0; i < 16; i++) m[i] = block.readUInt32LE(i * 4);
  for (let i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = IV[i]; }
  v[12] ^= t >>> 0; v[13] ^= Math.floor(t / 0x100000000) >>> 0;
  if (last) v[14] = ~v[14];
  const G = (a, b, c, d, x, y) => {
    v[a] = v[a] + v[b] + x; v[d] = rotr(v[d] ^ v[a], 16);
    v[c] = v[c] + v[d]; v[b] = rotr(v[b] ^ v[c], 12);
    v[a] = v[a] + v[b] + y; v[d] = rotr(v[d] ^ v[a], 8);
    v[c] = v[c] + v[d]; v[b] = rotr(v[b] ^ v[c], 7);
  };
  for (let r = 0; r < 10; r++) {
    const s = SIGMA[r];
    G(0, 4, 8, 12, m[s[0]], m[s[1]]); G(1, 5, 9, 13, m[s[2]], m[s[3]]);
    G(2, 6, 10, 14, m[s[4]], m[s[5]]); G(3, 7, 11, 15, m[s[6]], m[s[7]]);
    G(0, 5, 10, 15, m[s[8]], m[s[9]]); G(1, 6, 11, 12, m[s[10]], m[s[11]]);
    G(2, 7, 8, 13, m[s[12]], m[s[13]]); G(3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
}

/** BLAKE2s(data, outLen 1..32, optional key up to 32 bytes). */
function blake2s(data, outLen = 32, key = null) {
  const kl = key ? key.length : 0;
  if (outLen < 1 || outLen > 32 || kl > 32) throw new Error('blake2s: bad parameters');
  const h = Uint32Array.from(IV);
  h[0] ^= 0x01010000 ^ (kl << 8) ^ outLen;
  let input = Buffer.from(data);
  if (kl) { const kb = Buffer.alloc(64); key.copy(kb); input = Buffer.concat([kb, input]); }
  let t = 0; let off = 0;
  while (input.length - off > 64) { t += 64; compress(h, input.subarray(off, off + 64), t, false); off += 64; }
  const last = Buffer.alloc(64); input.copy(last, 0, off);
  t += input.length - off;
  compress(h, last, t, true);
  const out = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) out.writeUInt32LE(h[i], i * 4);
  return out.subarray(0, outLen);
}

// ---------------- Noise / WireGuard primitives ----------------
const CONSTRUCTION = Buffer.from('Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s');
const IDENTIFIER = Buffer.from('WireGuard v1 zx2c4 Jason@zx2c4.com');
const LABEL_MAC1 = Buffer.from('mac1----');
const LABEL_COOKIE = Buffer.from('cookie--');

const HASH = (...parts) => blake2s(Buffer.concat(parts), 32);
const MAC = (key, data) => blake2s(data, 16, key);
const HMAC = (key, data) => crypto.createHmac('blake2s256', key).update(data).digest();
function KDF(n, key, input) {
  const t0 = HMAC(key, input); const out = [];
  let prev = Buffer.alloc(0);
  for (let i = 1; i <= n; i++) { prev = HMAC(t0, Buffer.concat([prev, Buffer.from([i])])); out.push(prev); }
  return out;
}
function aead(key, counter, plain, ad) {
  const nonce = Buffer.alloc(12); nonce.writeBigUInt64LE(BigInt(counter), 4);
  const c = crypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  c.setAAD(ad, { plaintextLength: plain.length });
  return Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
}
function aeadOpen(key, counter, ct, ad) {
  const nonce = Buffer.alloc(12); nonce.writeBigUInt64LE(BigInt(counter), 4);
  const d = crypto.createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  d.setAAD(ad, { plaintextLength: ct.length - 16 }); d.setAuthTag(ct.subarray(ct.length - 16));
  return Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
}
const rawPub = (keyObj) => Buffer.from(keyObj.export({ format: 'jwk' }).x, 'base64url');
const pubFromRaw = (raw) => crypto.createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: raw.toString('base64url') }, format: 'jwk' });
function privFromRaw(raw) {
  const priv = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), raw]), format: 'der', type: 'pkcs8' });
  return { priv, pub: rawPub(crypto.createPublicKey(priv)) };
}
const DH = (priv, pubRaw) => crypto.diffieHellman({ privateKey: priv, publicKey: pubFromRaw(pubRaw) });
function keypair() { const k = crypto.generateKeyPairSync('x25519'); return { priv: k.privateKey, pub: rawPub(k.publicKey) }; }

function tai64n(date = new Date()) {
  const b = Buffer.alloc(12);
  b.writeBigUInt64BE(0x400000000000000an + BigInt(Math.floor(date.getTime() / 1000)), 0);
  b.writeUInt32BE((date.getTime() % 1000) * 1e6, 8);
  return b;
}

function decodeKey(s) {
  if (!s) return null;
  const b = Buffer.from(String(s).trim(), 'base64');
  return b.length === 32 ? b : null;
}

/** mac1 over msg[0 .. len-32] keyed with HASH("mac1----" || responder public key). */
function computeMac1(responderPub, msgWithoutMacs) { return MAC(HASH(LABEL_MAC1, responderPub), msgWithoutMacs); }

/**
 * Build a 148-byte handshake initiation. opts: { responderPub (32B), staticPriv (32B raw, optional),
 * senderIndex, ephemeral (keypair, for tests), timestamp (12B) }. Returns { packet, senderIndex, state }.
 */
function buildInitiation(opts = {}) {
  const spubR = opts.responderPub || crypto.randomBytes(32);
  const sI = opts.staticPriv ? privFromRaw(opts.staticPriv) : keypair();
  const eI = opts.ephemeral || keypair();
  const senderIndex = opts.senderIndex ?? crypto.randomBytes(4).readUInt32LE(0);
  let C = HASH(CONSTRUCTION);
  let H = HASH(C, IDENTIFIER);
  H = HASH(H, spubR);
  [C] = KDF(1, C, eI.pub);
  H = HASH(H, eI.pub);
  let k;
  let encStatic; let encTs;
  try {
    [C, k] = KDF(2, C, DH(eI.priv, spubR));
    encStatic = aead(k, 0, sI.pub, H); H = HASH(H, encStatic);
    [C, k] = KDF(2, C, DH(sI.priv, spubR));
    encTs = aead(k, 0, opts.timestamp || tai64n(), H); H = HASH(H, encTs);
  } catch {
    // responder key is not a valid point (random/low-order): send well-formed random fields
    encStatic = crypto.randomBytes(48); encTs = crypto.randomBytes(28);
  }
  const head = Buffer.alloc(8); head[0] = 1; head.writeUInt32LE(senderIndex, 4);
  const body = Buffer.concat([head, eI.pub, encStatic, encTs]); // 116 bytes
  const mac1 = computeMac1(spubR, body);
  const packet = Buffer.concat([body, mac1, Buffer.alloc(16)]);
  return { packet, senderIndex, mac1, state: { C, H, ephemeral: eI, static: sI } };
}

/** Classify a received datagram relative to our initiation. */
function parseReply(msg, senderIndex) {
  if (!msg || msg.length < 4 || msg[1] || msg[2] || msg[3]) return null;
  const type = msg[0];
  if (type === 2 && msg.length === 92) {
    const receiver = msg.readUInt32LE(8);
    return { type: 'handshake-response', senderIndex: msg.readUInt32LE(4), receiverIndex: receiver, matches: receiver === senderIndex };
  }
  if (type === 3 && msg.length === 64) {
    const receiver = msg.readUInt32LE(4);
    return { type: 'cookie-reply', receiverIndex: receiver, matches: receiver === senderIndex };
  }
  return null;
}

/** Send the initiation (up to `tries` times) and wait. Resolves { state, reply?, error? }. */
function probe(target, opts = {}) {
  const ip = target.ip || target.host;
  const port = target.port || 51820;
  const responderPub = decodeKey(opts.wireguardPublicKey);
  const staticPriv = decodeKey(opts.wireguardPrivateKey);
  const timeout = Math.min(target.readTimeout || 3000, 10000);
  const tries = opts.tries || 2;
  return new Promise((resolve) => {
    let sock;
    try { sock = dgram.createSocket(net.isIPv6(ip) ? 'udp6' : 'udp4'); } catch (e) { resolve({ state: 'error', error: e.message }); return; }
    let timer = null; let n = 0; let finished = false; let init;
    const done = (v) => { if (finished) return; finished = true; clearTimeout(timer); try { sock.close(); } catch { /* ignore */ } resolve(v); };
    sock.on('error', (e) => done(e.code === 'ECONNREFUSED' ? { state: 'closed' } : { state: 'error', error: e.message }));
    sock.on('message', (m) => {
      const r = parseReply(m, init.senderIndex);
      if (r && r.matches) done({ state: 'responded', reply: r, keyKnown: !!responderPub });
      else if (!r) done({ state: 'unexpected', bytes: m.length, firstBytes: m.subarray(0, 16).toString('hex') });
    });
    const send = () => {
      n++;
      // a fresh initiation each time (new ephemeral + timestamp), as a real initiator would
      init = buildInitiation({ responderPub: responderPub || undefined, staticPriv: staticPriv || undefined, senderIndex: init && init.senderIndex });
      sock.send(init.packet, (e) => { if (e) done(e.code === 'ECONNREFUSED' ? { state: 'closed' } : { state: 'error', error: e.message }); });
      timer = setTimeout(() => (n < tries ? send() : done({ state: 'open|filtered', keyKnown: !!responderPub })), Math.max(300, Math.floor(timeout / tries)));
    };
    sock.connect(port, ip, (e) => { if (e) done({ state: 'error', error: e.message }); else send(); });
  });
}

async function detect(target, opts = {}) {
  try { return (await probe(target, opts)).state === 'responded'; } catch { return false; }
}

const SUITE = { handshake: 'Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s', keyExchange: 'X25519', cipher: 'ChaCha20-Poly1305', hash: 'BLAKE2s', negotiable: false };

async function analyze(target, opts = {}) {
  const res = { service: 'wireguard', encrypted: null, protocolList: [], details: {}, findings: [] };
  const info = (title, detail) => res.findings.push({ severity: 'info', category: 'wireguard', title, detail });
  try {
    if (opts.wireguardPublicKey && !decodeKey(opts.wireguardPublicKey)) res.details.keyError = 'wireguardPublicKey is not 32 bytes of base64; using a random key';
    const r = await probe(target, opts);
    res.details.state = r.state;
    res.details.responderKeySupplied = !!decodeKey(opts.wireguardPublicKey);
    res.details.clientKeySupplied = !!decodeKey(opts.wireguardPrivateKey);
    if (r.state === 'closed') { res.error = 'port closed (ICMP unreachable)'; return res; }
    if (r.state === 'error') { res.error = r.error; return res; }
    if (r.state === 'unexpected') {
      res.details.reply = { bytes: r.bytes, firstBytes: r.firstBytes };
      res.error = 'non-WireGuard reply';
      return res;
    }
    if (r.state === 'responded') {
      res.encrypted = true;
      res.protocolList = ['WireGuard'];
      res.details.reply = r.reply.type;
      res.details.suite = SUITE;
      info('WireGuard confirmed',
        r.reply.type === 'cookie-reply'
          ? 'The server answered the handshake initiation with a cookie reply (it is under load / rate limiting), which proves a WireGuard responder holding the private key for the supplied public key.'
          : 'The server answered with a handshake response: the supplied client key is an authorised peer.');
      info('WireGuard uses a fixed modern suite',
        'Noise_IKpsk2 with X25519, ChaCha20-Poly1305 and BLAKE2s; there is no cipher or version negotiation, so there is nothing to downgrade or weaken. '
        + 'Security rests on key management (private key secrecy, optional pre-shared key for post-quantum hedging).');
      return res;
    }
    // open|filtered
    info('No reply to WireGuard handshake initiation (open|filtered)',
      `A well-formed 148-byte handshake initiation${res.details.responderKeySupplied ? ' with MAC1 keyed to the supplied server public key' : ' (random server public key, so MAC1 cannot validate)'} `
      + 'got no answer and no ICMP unreachable. This is consistent with WireGuard, which silently drops packets from anyone who is not an authorised peer, '
      + 'but also with a firewall or any other silent UDP service. WireGuard cannot be confirmed or assessed without its public key, and no unauthenticated '
      + 'test can weaken it: its cryptography is fixed (X25519, ChaCha20-Poly1305, BLAKE2s) and modern.');
  } catch (e) { res.error = e.message; }
  return res;
}

module.exports = {
  detect, analyze, probe, buildInitiation, parseReply, computeMac1, blake2s, HASH, MAC, HMAC, KDF, aead, aeadOpen, DH,
  keypair, privFromRaw, rawPub, tai64n, decodeKey, CONSTRUCTION, IDENTIFIER, LABEL_MAC1, LABEL_COOKIE, SUITE,
};
