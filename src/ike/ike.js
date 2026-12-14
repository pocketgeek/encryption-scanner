'use strict';
// IPsec IKE checks over UDP, hand-built:
//  * IKEv2 IKE_SA_INIT: enumerate encryption, PRF, integrity and DH groups
//    (uses INVALID_KE_PAYLOAD and COOKIE handling, never completes the exchange)
//  * IKEv1 Main Mode: enumerate accepted transform sets (enc/hash/auth/group)
//  * IKEv1 Aggressive Mode with pre-shared key (offline PSK cracking exposure)
// node:crypto supplies only random bytes and EC points for KE payloads.
const dgram = require('dgram');
const net = require('net');
const crypto = require('crypto');

// ---------------- IKEv2 registries ----------------
const V2 = {
  ENCR: { 2: 'DES', 3: '3DES', 5: 'IDEA', 6: 'CAST', 7: 'BLOWFISH', 11: 'NULL', 12: 'AES-CBC', 13: 'AES-CTR',
    14: 'AES-CCM-8', 15: 'AES-CCM-12', 16: 'AES-CCM-16', 18: 'AES-GCM-8', 19: 'AES-GCM-12', 20: 'AES-GCM-16',
    23: 'CAMELLIA-CBC', 28: 'CHACHA20-POLY1305' },
  PRF: { 1: 'HMAC-MD5', 2: 'HMAC-SHA1', 3: 'HMAC-TIGER', 4: 'AES128-XCBC', 5: 'HMAC-SHA2-256', 6: 'HMAC-SHA2-384', 7: 'HMAC-SHA2-512', 8: 'AES128-CMAC' },
  INTEG: { 1: 'HMAC-MD5-96', 2: 'HMAC-SHA1-96', 3: 'DES-MAC', 4: 'KPDK-MD5', 5: 'AES-XCBC-96', 6: 'HMAC-MD5-128',
    7: 'HMAC-SHA1-160', 8: 'AES-CMAC-96', 12: 'HMAC-SHA2-256-128', 13: 'HMAC-SHA2-384-192', 14: 'HMAC-SHA2-512-256' },
};
const DH = {
  1: ['modp768', 96], 2: ['modp1024', 128], 5: ['modp1536', 192], 14: ['modp2048', 256], 15: ['modp3072', 384],
  16: ['modp4096', 512], 17: ['modp6144', 768], 18: ['modp8192', 1024], 19: ['ecp256', 64, 'prime256v1'],
  20: ['ecp384', 96, 'secp384r1'], 21: ['ecp521', 132, 'secp521r1'], 22: ['modp1024s160', 128], 23: ['modp2048s224', 256],
  24: ['modp2048s256', 256], 25: ['ecp192', 48, 'prime192v1'], 26: ['ecp224', 56, 'secp224r1'],
  27: ['brainpoolP224r1', 56, 'brainpoolP224r1'], 28: ['brainpoolP256r1', 64, 'brainpoolP256r1'],
  29: ['brainpoolP384r1', 96, 'brainpoolP384r1'], 30: ['brainpoolP512r1', 128, 'brainpoolP512r1'],
  31: ['curve25519', 32], 32: ['curve448', 56],
};
// Encryption transforms with key lengths to try
const V2_ENCR = [[20, 256], [20, 128], [19, 256], [19, 128], [18, 256], [18, 128], [28, 0], [16, 256], [16, 128],
  [14, 128], [12, 256], [12, 192], [12, 128], [13, 256], [13, 128], [23, 256], [23, 128], [3, 0], [2, 0], [7, 128], [6, 128], [5, 0], [11, 0]];
const AEAD = new Set([14, 15, 16, 18, 19, 20, 28]);
const V2_PRF = [7, 6, 5, 8, 4, 2, 1, 3];
const V2_INTEG = [14, 13, 12, 8, 5, 2, 7, 1, 6, 3, 4];
const V2_DH = [31, 32, 21, 20, 19, 30, 29, 28, 27, 18, 17, 16, 15, 14, 24, 23, 26, 25, 5, 22, 2, 1];

// ---------------- IKEv1 registries ----------------
const V1 = {
  ENC: { 1: 'DES', 2: 'IDEA', 3: 'Blowfish', 4: 'RC5', 5: '3DES', 6: 'CAST', 7: 'AES' },
  HASH: { 1: 'MD5', 2: 'SHA1', 3: 'Tiger', 4: 'SHA2-256', 5: 'SHA2-384', 6: 'SHA2-512' },
  AUTH: { 1: 'PSK', 2: 'DSS-Sig', 3: 'RSA-Sig', 4: 'RSA-Enc', 5: 'RSA-RevEnc', 64221: 'Hybrid-RSA', 65001: 'XAUTH-PSK', 65005: 'XAUTH-RSA' },
};
const V1_ENC = [[7, 256], [7, 192], [7, 128], [5, 0], [1, 0], [3, 128], [6, 128], [2, 0]];
const V1_HASH = [6, 5, 4, 2, 1];
const V1_AUTH = [1, 3, 65001, 64221, 65005, 2];
const V1_GROUP = [14, 15, 16, 19, 20, 21, 24, 5, 2, 1];

const VENDOR_IDS = [
  ['afcad71368a1f1c96b8696fc77570100', 'Dead Peer Detection v1.0'], ['4a131c81070358455c5728f20e95452f', 'RFC 3947 NAT-T'],
  ['90cb80913ebb696e086381b5ec427b1f', 'NAT-T draft-02'], ['4485152d18b6bbcd0be8a8469579ddcc', 'NAT-T draft-00'],
  ['09002689dfd6b712', 'XAUTH'], ['12f5f28c457168a9702d9fe274cc', 'Cisco Unity'], ['4048b7d56ebce88525e7de7f00d6c2d3', 'IKE Fragmentation'],
  ['1e2b516905991c7d7c96fcbfb587e461', 'Microsoft Windows'], ['882fe56d6fd20dbc2251613b2ebe5beb', 'strongSwan'],
  ['166f932d55eb64d8e4df4fd37e2313f0d0fd8451', 'Microsoft Vista/2008 AuthIP'],
];
const vendorName = (hex) => (VENDOR_IDS.find(([p]) => hex.startsWith(p)) || [null, null])[1];

// ---------------- wire helpers ----------------
const u16 = (n) => Buffer.from([(n >> 8) & 0xff, n & 0xff]);
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
const genPayload = (next, body) => Buffer.concat([Buffer.from([next, 0]), u16(body.length + 4), body]);

function keData(group) {
  const [, len, curve] = DH[group] || [null, 256];
  if (curve) { try { const e = crypto.createECDH(curve); e.generateKeys(); return e.getPublicKey().subarray(1); } catch { /* fall through */ } }
  const b = crypto.randomBytes(len); b[0] = 0x01; // below every MODP prime, above 1
  return b;
}

// ---------------- UDP transport ----------------
/** Send one datagram and wait for a reply whose initiator SPI matches. Retries once. */
function exchange(target, packet, spi, opts = {}) {
  const port = target.port || 500;
  const natt = port === 4500;
  const data = natt ? Buffer.concat([Buffer.alloc(4), packet]) : packet;
  const ip = target.ip || target.host;
  const timeout = Math.min(opts.timeout || 2500, 10000);
  return new Promise((resolve) => {
    const sock = dgram.createSocket(net.isIPv6(ip) ? 'udp6' : 'udp4');
    let tries = 0; let timer;
    const done = (v) => { clearTimeout(timer); try { sock.close(); } catch { /* ignore */ } resolve(v); };
    sock.on('error', (e) => done({ error: e.message }));
    sock.on('message', (msg) => {
      let m = msg;
      if (natt) { if (m.length < 4 || m.readUInt32BE(0) !== 0) return; m = m.subarray(4); }
      if (m.length >= 28 && m.subarray(0, 8).equals(spi)) done({ data: m });
    });
    const send = () => {
      tries++;
      sock.send(data, port, ip, (e) => { if (e) done({ error: e.message }); });
      timer = setTimeout(() => (tries < (opts.tries || 2) ? send() : done({ timeout: true })), timeout);
    };
    send();
  });
}

// ---------------- IKEv2 ----------------
function v2Transform(last, type, id, keylen) {
  const attr = keylen ? Buffer.concat([u16(0x800e), u16(keylen)]) : Buffer.alloc(0);
  const body = Buffer.concat([Buffer.from([type, 0]), u16(id), attr]);
  return Buffer.concat([Buffer.from([last ? 0 : 3, 0]), u16(body.length + 4), body]);
}
function v2Proposal(num, last, transforms) {
  const t = transforms.map(([type, id, kl], i) => v2Transform(i === transforms.length - 1, type, id, kl));
  const body = Buffer.concat([Buffer.from([num, 1, 0, transforms.length]), ...t]);
  return Buffer.concat([Buffer.from([last ? 0 : 2, 0]), u16(body.length + 4), body]);
}
/** sets: { encr:[[id,kl]], prf:[], integ:[], dh:[] } -> SA payload body (1 or 2 proposals) */
function v2SA(sets) {
  const normal = sets.encr.filter(([id]) => !AEAD.has(id));
  const aead = sets.encr.filter(([id]) => AEAD.has(id));
  const prf = sets.prf.map((id) => [2, id]);
  const dh = sets.dh.map((id) => [4, id]);
  const props = [];
  if (normal.length && sets.integ.length) props.push([...normal.map(([id, kl]) => [1, id, kl]), ...prf, ...sets.integ.map((id) => [3, id]), ...dh]);
  if (aead.length) props.push([...aead.map(([id, kl]) => [1, id, kl]), ...prf, ...dh]);
  return Buffer.concat(props.map((t, i) => v2Proposal(i + 1, i === props.length - 1, t)));
}

function v2Packet(spi, sets, keGroup, cookie) {
  const nonce = crypto.randomBytes(32);
  const payloads = [];
  if (cookie) payloads.push([41, Buffer.concat([Buffer.from([0, 0]), u16(16390), cookie])]);
  payloads.push([33, v2SA(sets)]);
  payloads.push([34, Buffer.concat([u16(keGroup), u16(0), keData(keGroup)])]);
  payloads.push([40, nonce]);
  let body = Buffer.alloc(0);
  for (let i = payloads.length - 1; i >= 0; i--) body = Buffer.concat([genPayload(i + 1 < payloads.length ? payloads[i + 1][0] : 0, payloads[i][1]), body]);
  const hdr = Buffer.concat([spi, Buffer.alloc(8), Buffer.from([payloads[0][0], 0x20, 34, 0x08]), u32(0), u32(28 + body.length)]);
  return Buffer.concat([hdr, body]);
}

function parseV2(m) {
  const out = { version: m[17], exchange: m[18], notifies: [], vendorIds: [], transforms: {} };
  let next = m[16]; let o = 28;
  while (next && o + 4 <= m.length) {
    const len = m.readUInt16BE(o + 2);
    if (len < 4) break;
    const body = m.subarray(o + 4, o + len);
    if (next === 41 && body.length >= 4) {
      const spiSize = body[1];
      out.notifies.push({ type: body.readUInt16BE(2), data: body.subarray(4 + spiSize) });
    } else if (next === 43) out.vendorIds.push(body.toString('hex'));
    else if (next === 33) {
      // first proposal's transforms
      const plen = body.readUInt16BE(2); const nt = body[7]; let to = 8 + body[6];
      for (let i = 0; i < nt && to + 8 <= plen; i++) {
        const tlen = body.readUInt16BE(to + 2); const type = body[to + 4]; const id = body.readUInt16BE(to + 6);
        let kl = 0; if (tlen >= 12 && body.readUInt16BE(to + 8) === 0x800e) kl = body.readUInt16BE(to + 10);
        out.transforms[type] = [id, kl]; to += tlen;
      }
    } else if (next === 34 && body.length >= 2) out.keGroup = body.readUInt16BE(0);
    next = m[o]; o += len;
  }
  return out;
}

const fullSets = () => ({ encr: [...V2_ENCR], prf: [...V2_PRF], integ: [...V2_INTEG], dh: [...V2_DH] });

/** One IKE_SA_INIT attempt, following COOKIE and INVALID_KE_PAYLOAD once each. */
async function v2Try(target, sets, opts) {
  let ke = sets.dh[0]; let cookie = null;
  for (let step = 0; step < 4; step++) {
    if (opts.signal && opts.signal.aborted) return { aborted: true };
    if (opts.delay) await new Promise((r) => setTimeout(r, opts.delay));
    const spi = crypto.randomBytes(8);
    const r = await exchange(target, v2Packet(spi, sets, ke, cookie), spi, opts);
    if (!r.data) return { noResponse: true, error: r.error };
    const p = parseV2(r.data);
    const ck = p.notifies.find((n) => n.type === 16390);
    if (ck && !cookie) { cookie = ck.data; continue; }
    const ike = p.notifies.find((n) => n.type === 17);
    if (ike && ike.data.length >= 2) { const g = ike.data.readUInt16BE(0); if (g === ke || !sets.dh.includes(g)) return { ...p, invalidKE: g }; ke = g; continue; }
    if (p.notifies.some((n) => n.type === 14)) return { ...p, noProposal: true };
    if (p.transforms[1]) return { ...p, accepted: true };
    return { ...p, other: p.notifies.map((n) => n.type) };
  }
  return { error: 'too many retries' };
}

async function analyzeV2(target, opts) {
  const res = { supported: false, encryption: [], prf: [], integrity: [], dhGroups: [], vendorIds: [] };
  const first = await v2Try(target, fullSets(), opts);
  if (!first.accepted && !first.noProposal) { if (first.version) res.responded = true; return res; }
  res.supported = true;
  const noteVid = (p) => { for (const v of p.vendorIds || []) if (!res.vendorIds.some((x) => x.hex === v)) res.vendorIds.push({ hex: v, name: vendorName(v) }); };
  noteVid(first);
  if (!first.accepted) return res;

  // Enumerate one transform type at a time, holding the others at "everything".
  const enumerate = async (key, list, type, label) => {
    let left = [...list];
    for (let i = 0; i < list.length && left.length; i++) {
      const sets = fullSets(); sets[key] = left;
      const r = await v2Try(target, sets, opts);
      if (!r.accepted) break;
      noteVid(r);
      const [id, kl] = r.transforms[type];
      const pick = key === 'encr' ? left.find(([a, b]) => a === id && (b === kl || !b)) : left.find((a) => a === id);
      if (pick === undefined) break;
      label(id, kl);
      left = left.filter((x) => x !== pick);
    }
  };
  await enumerate('encr', V2_ENCR, 1, (id, kl) => res.encryption.push({ id, name: V2.ENCR[id] + (kl ? `-${kl}` : ''), ...rateV2('encr', id, kl) }));
  await enumerate('prf', V2_PRF, 2, (id) => res.prf.push({ id, name: V2.PRF[id], ...rateV2('prf', id) }));
  // integrity only matters for non-AEAD proposals: restrict encryption to non-AEAD
  {
    let left = [...V2_INTEG];
    while (left.length) {
      const sets = fullSets(); sets.encr = V2_ENCR.filter(([id]) => !AEAD.has(id)); sets.integ = left;
      const r = await v2Try(target, sets, opts);
      if (!r.accepted || !r.transforms[3]) break;
      const id = r.transforms[3][0];
      if (!left.includes(id)) break;
      res.integrity.push({ id, name: V2.INTEG[id], ...rateV2('integ', id) });
      left = left.filter((x) => x !== id);
    }
  }
  // DH groups: the server answers INVALID_KE_PAYLOAD with a group it accepts
  {
    let left = [...V2_DH];
    while (left.length) {
      const sets = fullSets(); sets.dh = left;
      const r = await v2Try(target, sets, opts);
      const g = r.accepted ? (r.keGroup ?? r.transforms[4]?.[0]) : r.invalidKE;
      if (g == null || !left.includes(g)) break;
      res.dhGroups.push({ id: g, name: DH[g]?.[0] || `group${g}`, ...rateGroup(g) });
      left = left.filter((x) => x !== g);
    }
  }
  return res;
}

// ---------------- IKEv1 ----------------
function v1Transform(num, last, [enc, kl], hash, auth, group) {
  const attrs = [[1, enc], [2, hash], [3, auth], [4, group], [11, 1], [12, 28800]];
  if (kl) attrs.push([14, kl]);
  const a = Buffer.concat(attrs.map(([t, v]) => Buffer.concat([u16(0x8000 | t), u16(v)])));
  return genPayload(last ? 0 : 3, Buffer.concat([Buffer.from([num, 1, 0, 0]), a]));
}
function v1SA(combos) {
  const t = combos.map((c, i) => v1Transform(i + 1, i === combos.length - 1, ...c));
  const prop = genPayload(0, Buffer.concat([Buffer.from([1, 1, 0, combos.length]), ...t]));
  return Buffer.concat([u32(1), u32(1), prop]);
}
function v1Packet(spi, exchangeType, payloads) {
  let body = Buffer.alloc(0);
  for (let i = payloads.length - 1; i >= 0; i--) body = Buffer.concat([genPayload(i + 1 < payloads.length ? payloads[i + 1][0] : 0, payloads[i][1]), body]);
  return Buffer.concat([spi, Buffer.alloc(8), Buffer.from([payloads[0][0], 0x10, exchangeType, 0]), u32(0), u32(28 + body.length), body]);
}
function parseV1(m) {
  const out = { version: m[17], exchange: m[18], notifies: [], vendorIds: [], payloadTypes: [] };
  let next = m[16]; let o = 28;
  while (next && o + 4 <= m.length) {
    const len = m.readUInt16BE(o + 2);
    if (len < 4) break;
    const body = m.subarray(o + 4, o + len);
    out.payloadTypes.push(next);
    if (next === 11 && body.length >= 8) out.notifies.push(body.readUInt16BE(6));
    else if (next === 13) out.vendorIds.push(body.toString('hex'));
    else if (next === 1 && body.length >= 8) {
      // SA -> proposal -> first transform attributes
      const prop = body.subarray(8); const t = prop.subarray(8 + prop[6]); const attrs = t.subarray(8, t.readUInt16BE(2));
      const sel = {};
      for (let a = 0; a + 4 <= attrs.length;) {
        const type = attrs.readUInt16BE(a);
        if (type & 0x8000) { sel[type & 0x7fff] = attrs.readUInt16BE(a + 2); a += 4; }
        else { const l = attrs.readUInt16BE(a + 2); sel[type] = attrs.subarray(a + 4, a + 4 + l).readUIntBE(0, Math.min(l, 6)); a += 4 + l; }
      }
      out.selected = sel;
    }
    next = m[o]; o += len;
  }
  return out;
}

function v1Combos() {
  const out = [];
  for (const e of V1_ENC) for (const h of V1_HASH) for (const a of V1_AUTH) for (const g of V1_GROUP) out.push([e, h, a, g]);
  return out;
}
const comboKey = ([[e, kl], h, a, g]) => `${e}/${kl}/${h}/${a}/${g}`;

async function v1MainMode(target, combos, opts) {
  if (opts.delay) await new Promise((r) => setTimeout(r, opts.delay));
  const spi = crypto.randomBytes(8);
  const r = await exchange(target, v1Packet(spi, 2, [[1, v1SA(combos)]]), spi, opts);
  if (!r.data) return { noResponse: true };
  if (r.data[17] >> 4 !== 1) return { notV1: true };
  return parseV1(r.data);
}

async function analyzeV1(target, opts) {
  const res = { supported: false, transforms: [], aggressiveMode: null, vendorIds: [] };
  const all = v1Combos();
  const chunk = opts.v1Chunk || 32;
  let left = [...all];
  let responded = false;
  const maxProbes = opts.v1MaxProbes || 80;
  let probes = 0;
  while (left.length && probes < maxProbes) {
    if (opts.signal && opts.signal.aborted) break;
    const part = left.slice(0, chunk);
    const r = await v1MainMode(target, part, opts); probes++;
    if (r.noResponse || r.notV1) { if (!responded) break; left = left.slice(chunk); continue; }
    responded = true;
    for (const v of r.vendorIds) if (!res.vendorIds.some((x) => x.hex === v)) res.vendorIds.push({ hex: v, name: vendorName(v) });
    if (r.selected && r.selected[1]) {
      const s = r.selected;
      const key = comboKey([[s[1], s[14] || 0], s[2], s[3], s[4]]);
      const idx = left.findIndex((c) => comboKey(c) === key);
      if (idx < 0) { left = left.slice(chunk); continue; }
      res.supported = true;
      const [[e, kl], h, a, g] = left[idx];
      res.transforms.push({ enc: V1.ENC[e] + (kl ? `-${kl}` : ''), hash: V1.HASH[h], auth: V1.AUTH[a] || a, group: DH[g]?.[0] || g, groupId: g, encId: e, hashId: h, authId: a, ...rateV1(e, h, g) });
      left.splice(idx, 1);
      if (!opts.enumerate) break;
    } else {
      // NO-PROPOSAL-CHOSEN (14) or silence for this chunk: none of it is acceptable
      if (r.notifies.length) res.supported = true;
      left = left.slice(chunk);
    }
  }
  res.responded = responded;
  if (responded) res.supported = true;

  // Aggressive Mode with PSK
  if (res.supported && opts.aggressive !== false) {
    const psk = res.transforms.filter((t) => t.authId === 1 || t.authId === 65001);
    const candidates = psk.length ? [psk[0]] : [{ encId: 5, kl: 0, hashId: 2, authId: 1, groupId: 2 }, { encId: 7, kl: 128, hashId: 2, authId: 1, groupId: 14 }];
    for (const c of candidates) {
      const kl = c.kl ?? (c.enc && /-(\d+)$/.test(c.enc) ? Number(c.enc.match(/-(\d+)$/)[1]) : 0);
      const spi = crypto.randomBytes(8);
      const id = Buffer.concat([Buffer.from([3, 0, 0, 0]), Buffer.from('vpn@scanner.invalid')]);
      const pkt = v1Packet(spi, 4, [[1, v1SA([[[c.encId, kl], c.hashId, c.authId, c.groupId]])],
        [4, keData(c.groupId)], [10, crypto.randomBytes(20)], [5, id]]);
      const r = await exchange(target, pkt, spi, opts);
      if (r.data) {
        const p = parseV1(r.data);
        if (p.exchange === 4 && p.payloadTypes.includes(8)) { res.aggressiveMode = { supported: true, returnsHash: true }; break; }
        if (p.exchange === 4 && p.payloadTypes.includes(1)) { res.aggressiveMode = { supported: true, returnsHash: false }; break; }
      }
      res.aggressiveMode = { supported: false };
    }
  }
  return res;
}

// ---------------- ratings ----------------
function rateV2(kind, id, kl) {
  if (kind === 'encr') {
    if (id === 11) return { strength: 'insecure', reasons: ['no encryption'] };
    if (id === 2) return { strength: 'insecure', reasons: ['single DES'] };
    if ([3, 5, 6, 7].includes(id)) return { strength: 'weak', reasons: ['64-bit block cipher'] };
    if (AEAD.has(id)) return { strength: id === 14 || id === 18 ? 'acceptable' : 'strong', reasons: id === 14 || id === 18 ? ['8-byte ICV'] : [] };
    return { strength: 'acceptable', reasons: ['CBC/CTR with separate integrity'] };
  }
  if (kind === 'prf') {
    if (id === 1) return { strength: 'insecure', reasons: ['MD5'] };
    if (id === 2 || id === 3) return { strength: 'weak', reasons: [id === 2 ? 'SHA-1' : 'Tiger'] };
    return { strength: 'strong', reasons: [] };
  }
  if (kind === 'integ') {
    if ([1, 3, 4, 6].includes(id)) return { strength: 'insecure', reasons: ['MD5/DES-MAC'] };
    if (id === 2 || id === 7) return { strength: 'weak', reasons: ['SHA-1'] };
    return { strength: 'strong', reasons: [] };
  }
  return { strength: 'unknown', reasons: [] };
}
function rateGroup(g) {
  if ([1, 2, 22].includes(g)) return { strength: 'insecure', reasons: ['≤1024-bit group (Logjam)'] };
  if ([5, 25].includes(g)) return { strength: 'weak', reasons: ['below 112-bit security'] };
  if ([23, 24].includes(g)) return { strength: 'weak', reasons: ['MODP with small prime-order subgroup (RFC 8247: SHOULD NOT)'] };
  if ([14, 26, 27].includes(g)) return { strength: 'acceptable', reasons: ['112-bit security'] };
  return { strength: 'strong', reasons: [] };
}
function rateV1(e, h, g) {
  const reasons = [];
  let s = 'acceptable';
  if (e === 1) { s = 'insecure'; reasons.push('single DES'); }
  else if ([2, 3, 5, 6].includes(e)) { s = 'weak'; reasons.push('64-bit block cipher'); }
  if (h === 1) { s = 'insecure'; reasons.push('MD5'); } else if (h === 2 && s !== 'insecure') { s = s === 'acceptable' ? 'weak' : s; reasons.push('SHA-1'); }
  const gr = rateGroup(g);
  if (gr.strength === 'insecure') { s = 'insecure'; reasons.push(...gr.reasons); }
  else if (gr.strength === 'weak' && s !== 'insecure') { s = 'weak'; reasons.push(...gr.reasons); }
  reasons.push('IKEv1');
  return { strength: s, reasons };
}

/** Quick detection: does anything answer IKE on this UDP port? */
async function detectIKE(target, opts = {}) {
  const o = { ...opts, tries: 2 };
  const [v2, v1] = await Promise.all([
    (async () => { const spi = crypto.randomBytes(8); const r = await exchange(target, v2Packet(spi, fullSets(), 14), spi, o); return !!r.data; })(),
    (async () => { const r = await v1MainMode(target, v1Combos().slice(0, 32), o); return !r.noResponse; })(),
  ]);
  return v2 || v1;
}

async function analyzeIKE(target, opts = {}) {
  const o = { timeout: opts.timeout || 2500, delay: opts.delay || 0, signal: opts.signal, enumerate: opts.enumerate !== false };
  const v2 = await analyzeV2(target, o);
  const v1 = await analyzeV1(target, o);
  return { ikev2: v2, ikev1: v1, vendorIds: [...v2.vendorIds, ...v1.vendorIds.filter((x) => !v2.vendorIds.some((y) => y.hex === x.hex))] };
}

module.exports = { analyzeIKE, detectIKE, v2Packet, parseV2, v1Packet, parseV1, v1SA, fullSets, DH, V2, V1 };
