'use strict';
// RDP security checks (MS-RDPBCGR), hand-built:
//  * X.224 negotiation: which security protocols the server accepts (Standard RDP
//    Security / TLS / CredSSP-NLA / RDSTLS / HYBRID_EX)
//  * For Standard RDP Security: MCS Connect-Initial with one encryption method at a
//    time, reading the server's encryption method/level and its RSA/X.509 key.
const { connect, IO } = require('../tls/conn');
const { bitLength } = require('../tls/parser');
const { parseCertificate } = require('../x509');

const PROTO = { RDP: 0x0, SSL: 0x1, HYBRID: 0x2, RDSTLS: 0x4, HYBRID_EX: 0x8, RDSAAD: 0x10 };
const FAILURE = { 1: 'SSL_REQUIRED_BY_SERVER', 2: 'SSL_NOT_ALLOWED_BY_SERVER', 3: 'SSL_CERT_NOT_ON_SERVER',
  4: 'INCONSISTENT_FLAGS', 5: 'HYBRID_REQUIRED_BY_SERVER', 6: 'SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER' };
const ENC_METHODS = { 0x01: '40-bit RC4', 0x08: '56-bit RC4', 0x02: '128-bit RC4', 0x10: 'FIPS 140-1 (3DES)' };
const ENC_LEVELS = { 0: 'None', 1: 'Low', 2: 'Client Compatible', 3: 'High', 4: 'FIPS' };

const u16le = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
const u32le = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const perLen = (n) => (n < 0x80 ? Buffer.from([n]) : Buffer.from([0x80 | (n >> 8), n & 0xff]));
const berLen = (n) => (n < 0x80 ? Buffer.from([n]) : Buffer.from([0x82, n >> 8, n & 0xff]));
const tpkt = (payload) => Buffer.concat([Buffer.from([3, 0]), Buffer.from([(payload.length + 4) >> 8, (payload.length + 4) & 0xff]), payload]);

function connectionRequest(requested, withNeg = true) {
  const neg = withNeg ? Buffer.concat([Buffer.from([0x01, 0x00, 0x08, 0x00]), u32le(requested)]) : Buffer.alloc(0);
  const body = Buffer.concat([Buffer.from([0xe0, 0, 0, 0, 0, 0]), neg]);
  return tpkt(Buffer.concat([Buffer.from([body.length]), body]));
}

function mcsConnectInitial(encryptionMethods, selectedProtocol) {
  const core = Buffer.alloc(216);
  let o = 0;
  const w16 = (v) => { core.writeUInt16LE(v, o); o += 2; };
  const w32 = (v) => { core.writeUInt32LE(v >>> 0, o); o += 4; };
  w16(0xc001); w16(216); w32(0x00080004); w16(1024); w16(768); w16(0xca01); w16(0xaa03); w32(0x409); w32(2600);
  Buffer.from('SCANNER', 'utf16le').copy(core, o); o += 32;
  w32(4); w32(0); w32(12); o += 64; // imeFileName
  w16(0xca01); w16(1); w32(0); w16(24); w16(0x0007); w16(0x0001); o += 64; // clientDigProductId
  core[o++] = 0; core[o++] = 0; w32(selectedProtocol);
  const sec = Buffer.concat([u16le(0xc002), u16le(12), u32le(encryptionMethods), u32le(0)]);
  const net = Buffer.concat([u16le(0xc003), u16le(8), u32le(0)]);
  const blocks = Buffer.concat([core, sec, net]);
  const x = Buffer.concat([Buffer.from('000800100001c00044756361', 'hex'), perLen(blocks.length), blocks]);
  const gcc = Buffer.concat([Buffer.from('000500147c0001', 'hex'), perLen(x.length), x]);
  const params = Buffer.from([
    '3019', '020122', '020102', '020100', '020101', '020100', '020101', '0202ffff', '020102', // target
    '3019', '020101', '020101', '020101', '020101', '020100', '020101', '02020420', '020102', // minimum
    '301c', '0202ffff', '0202fc17', '0202ffff', '020101', '020100', '020101', '0202ffff', '020102', // maximum
  ].join(''), 'hex');
  const body = Buffer.concat([Buffer.from('0401010401010101ff', 'hex'), params,
    Buffer.from([0x04]), berLen(gcc.length), gcc]);
  const mcs = Buffer.concat([Buffer.from([0x7f, 0x65]), berLen(body.length), body]);
  return tpkt(Buffer.concat([Buffer.from([0x02, 0xf0, 0x80]), mcs]));
}

const tpktComplete = (b) => b.length >= 4 && b[0] === 3 && b.length >= b.readUInt16BE(2);

async function session(target) {
  const sock = await connect(target.ip || target.host, target.port, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats);
  return new IO(sock, Math.min(target.readTimeout || 6000, 8000));
}

/** X.224 negotiation with a given requestedProtocols value. */
async function negotiate(target, requested, withNeg = true) {
  const io = await session(target);
  try {
    io.write(connectionRequest(requested, withNeg));
    const r = await io.read(tpktComplete);
    if (r.reason !== 'match') return { error: `no X.224 reply (${r.reason})` };
    const b = r.data;
    if (b.length < 11 || (b[5] & 0xf0) !== 0xd0) return { error: 'not an X.224 Connection Confirm' };
    if (b.length < 19) return { type: 'legacy' }; // server predates negotiation (Windows 2003 and older)
    if (b[11] === 0x02) return { type: 'response', selected: b.readUInt32LE(15), flags: b[12] };
    if (b[11] === 0x03) { const code = b.readUInt32LE(15); return { type: 'failure', code, reason: FAILURE[code] || `code ${code}` }; }
    return { error: `unexpected negotiation type ${b[11]}` };
  } catch (e) { return { error: e.message }; } finally { io.close(); }
}

function parseServerCert(buf) {
  const ver = buf.readUInt32LE(0);
  const kind = ver & 0x7fffffff;
  if (kind === 1) {
    // proprietary certificate: sigAlg, keyAlg, blobType, blobLen, RSA1 public key
    const blobLen = buf.readUInt16LE(14);
    const blob = buf.subarray(16, 16 + blobLen);
    if (blob.readUInt32LE(0) !== 0x31415352) return { type: 'proprietary', error: 'bad RSA1 magic' };
    const keylen = blob.readUInt32LE(4);
    const modulus = Buffer.from(blob.subarray(20, 20 + keylen)).reverse(); // little-endian
    return { type: 'proprietary', keyType: 'RSA', bits: bitLength(modulus) || blob.readUInt32LE(8), temporary: !!(ver & 0x80000000) };
  }
  if (kind === 2) {
    const n = buf.readUInt32LE(4);
    let o = 8; const chain = [];
    for (let i = 0; i < n && o + 4 <= buf.length; i++) {
      const len = buf.readUInt32LE(o); o += 4;
      chain.push(parseCertificate(buf.subarray(o, o + len))); o += len;
    }
    const leaf = chain.find((c) => !c.isCA) || chain[chain.length - 1];
    return { type: 'x509', keyType: leaf?.key?.type, bits: leaf?.key?.bits, chain };
  }
  return { type: `unknown(${kind})` };
}

/** Parse the server's GCC data blocks from an MCS Connect-Response. */
function parseServerData(b) {
  const i = b.indexOf(Buffer.from('McDn'));
  if (i < 0) return null;
  let o = i + 4;
  let len = b[o];
  if (len & 0x80) { len = ((len & 0x7f) << 8) | b[o + 1]; o += 2; } else o += 1;
  const end = Math.min(b.length, o + len);
  const out = {};
  while (o + 4 <= end) {
    const type = b.readUInt16LE(o); const blen = b.readUInt16LE(o + 2);
    if (blen < 4) break;
    const d = b.subarray(o + 4, o + blen);
    if (type === 0x0c01 && d.length >= 4) {
      out.version = d.readUInt32LE(0);
      if (d.length >= 8) out.clientRequestedProtocols = d.readUInt32LE(4);
    } else if (type === 0x0c02 && d.length >= 8) {
      out.encryptionMethod = d.readUInt32LE(0); out.encryptionLevel = d.readUInt32LE(4);
      if (d.length >= 16 && out.encryptionMethod) {
        const rlen = d.readUInt32LE(8); const clen = d.readUInt32LE(12);
        try { out.cert = parseServerCert(d.subarray(16 + rlen, 16 + rlen + clen)); } catch (e) { out.cert = { error: e.message }; }
      }
    }
    o += blen;
  }
  return out;
}

/** Standard RDP Security connect with one encryption method; returns server security data. */
async function standardSecurity(target, method, legacy) {
  const io = await session(target);
  try {
    io.write(connectionRequest(PROTO.RDP, !legacy));
    const cc = await io.read(tpktComplete);
    if (cc.reason !== 'match') return { error: 'no connection confirm' };
    if (cc.data.length >= 19 && cc.data[11] === 0x03) return { refused: true };
    io.write(mcsConnectInitial(method, PROTO.RDP));
    const r = await io.read(tpktComplete);
    if (r.reason !== 'match') return { refused: true, reason: r.reason };
    const sd = parseServerData(r.data);
    if (!sd || sd.encryptionMethod === undefined) return { refused: true, reason: 'no server security data' };
    return sd;
  } catch (e) { return { error: e.message }; } finally { io.close(); }
}

async function analyzeRDP(target, opts = {}) {
  const res = { negotiation: {}, standardSecurity: null, encryptionMethods: [], errors: [] };
  // 1. what does the server pick when offered everything modern?
  const all = await negotiate(target, PROTO.SSL | PROTO.HYBRID | PROTO.HYBRID_EX);
  if (all.error) { res.errors.push(all.error); return res; }
  res.legacyNoNegotiation = all.type === 'legacy';
  if (all.type === 'response') res.preferred = protoName(all.selected);

  // 2. each protocol on its own
  const tests = { RDP: PROTO.RDP, SSL: PROTO.SSL, HYBRID: PROTO.SSL | PROTO.HYBRID, HYBRID_EX: PROTO.SSL | PROTO.HYBRID | PROTO.HYBRID_EX, RDSTLS: PROTO.RDSTLS };
  if (!res.legacyNoNegotiation) {
    for (const [name, val] of Object.entries(tests)) {
      if (opts.signal && opts.signal.aborted) break;
      const r = await negotiate(target, val);
      const ok = r.type === 'response' && (name === 'RDP' ? r.selected === 0 : (r.selected & (name === 'HYBRID' ? PROTO.HYBRID : PROTO[name])) !== 0);
      res.negotiation[name] = { supported: ok, detail: r.type === 'failure' ? r.reason : r.error || (r.type === 'response' ? `selected ${protoName(r.selected)}` : r.type) };
    }
  } else {
    res.negotiation.RDP = { supported: true, detail: 'no protocol negotiation (legacy server)' };
  }
  res.tls = !!(res.negotiation.SSL?.supported || res.negotiation.HYBRID?.supported || res.negotiation.HYBRID_EX?.supported);
  res.nla = !!(res.negotiation.HYBRID?.supported || res.negotiation.HYBRID_EX?.supported);
  // NLA enforced when plain TLS is refused with HYBRID_REQUIRED
  res.nlaRequired = res.nla && !res.negotiation.SSL?.supported && !res.negotiation.RDP?.supported;

  // 3. Standard RDP Security details
  if (res.negotiation.RDP?.supported) {
    for (const m of [0x01, 0x08, 0x02, 0x10]) {
      if (opts.signal && opts.signal.aborted) break;
      const r = await standardSecurity(target, m, res.legacyNoNegotiation);
      if (r.error) { res.errors.push(`${ENC_METHODS[m]}: ${r.error}`); continue; }
      if (r.refused) continue;
      if (!res.standardSecurity) {
        res.standardSecurity = { encryptionLevel: ENC_LEVELS[r.encryptionLevel] ?? r.encryptionLevel, levelCode: r.encryptionLevel, serverKey: r.cert || null };
      }
      if (r.encryptionMethod === 0) { res.noEncryption = true; continue; }
      const name = ENC_METHODS[r.encryptionMethod] || `0x${r.encryptionMethod.toString(16)}`;
      if (r.encryptionMethod === m && !res.encryptionMethods.includes(name)) res.encryptionMethods.push(name);
    }
  }
  return res;
}

function protoName(v) {
  if (v === 0) return 'Standard RDP Security';
  const n = [];
  if (v & PROTO.SSL) n.push('TLS'); if (v & PROTO.HYBRID) n.push('CredSSP (NLA)'); if (v & PROTO.RDSTLS) n.push('RDSTLS');
  if (v & PROTO.HYBRID_EX) n.push('CredSSP early auth'); if (v & PROTO.RDSAAD) n.push('RDS AAD');
  return n.join(' + ');
}

/** Quick check whether a port speaks RDP (X.224). */
async function isRDP(target) {
  const r = await negotiate({ ...target, readTimeout: 2500 }, PROTO.SSL | PROTO.HYBRID);
  return !r.error;
}

module.exports = { analyzeRDP, isRDP, mcsConnectInitial, connectionRequest, parseServerData, parseServerCert, ENC_METHODS };
