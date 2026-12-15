'use strict';
// SMB security checks (MS-SMB / MS-SMB2), hand-built, unauthenticated only:
//  * SMB1 SMB_COM_NEGOTIATE: is SMB1 enabled, security mode (share-level, plaintext
//    passwords, signing), server/domain names
//  * SMB2/3 NEGOTIATE: each dialect probed on its own (2.0.2 .. 3.1.1), signing
//    enabled/required, capabilities, server GUID/time, SPNEGO mechs
//  * SMB 3.1.1 negotiate contexts: preauth hashes, encryption ciphers, signing
//    algorithms and compression algorithms, each offered one at a time
//  * SESSION_SETUP with an anonymous NTLMSSP NEGOTIATE only, to read the CHALLENGE
//    target info (names, OS version). Never sends AUTHENTICATE.
// Transport: direct TCP (445) or NetBIOS session service (139, *SMBSERVER request).
const crypto = require('crypto');
const { connect, IO } = require('../tls/conn');

// ---------------- registries ----------------
const DIALECTS = [[0x0202, '2.0.2'], [0x0210, '2.1'], [0x0300, '3.0'], [0x0302, '3.0.2'], [0x0311, '3.1.1']];
const DIALECT_NAME = Object.fromEntries(DIALECTS.map(([c, n]) => [c, n]));
const CIPHERS = { 1: 'AES-128-CCM', 2: 'AES-128-GCM', 3: 'AES-256-CCM', 4: 'AES-256-GCM' };
const SIGNING_ALGS = { 0: 'HMAC-SHA256', 1: 'AES-CMAC', 2: 'AES-GMAC' };
const COMPRESSION = { 0: 'NONE', 1: 'LZNT1', 2: 'LZ77', 3: 'LZ77+Huffman', 4: 'Pattern_V1', 5: 'LZ4' };
const HASHES = { 1: 'SHA-512' };
const RDMA_TRANSFORMS = { 0: 'NONE', 1: 'ENCRYPTION', 2: 'SIGNING' };
const CTX = { PREAUTH: 1, ENCRYPTION: 2, COMPRESSION: 3, NETNAME: 5, TRANSPORT: 6, RDMA: 7, SIGNING: 8 };
const CAPS2 = { 0x1: 'DFS', 0x2: 'LEASING', 0x4: 'LARGE_MTU', 0x8: 'MULTI_CHANNEL', 0x10: 'PERSISTENT_HANDLES',
  0x20: 'DIRECTORY_LEASING', 0x40: 'ENCRYPTION', 0x80: 'NOTIFICATIONS' };
const CAPS1 = { 0x1: 'RAW_MODE', 0x2: 'MPX_MODE', 0x4: 'UNICODE', 0x8: 'LARGE_FILES', 0x10: 'NT_SMBS', 0x20: 'RPC_REMOTE_APIS',
  0x40: 'STATUS32', 0x80: 'LEVEL_II_OPLOCKS', 0x100: 'LOCK_AND_READ', 0x200: 'NT_FIND', 0x1000: 'DFS', 0x2000: 'INFOLEVEL_PASSTHRU',
  0x4000: 'LARGE_READX', 0x8000: 'LARGE_WRITEX', 0x10000: 'LWIO', 0x800000: 'UNIX', 0x20000000: 'DYNAMIC_REAUTH',
  0x80000000: 'EXTENDED_SECURITY' };
const SMB1_DIALECTS = ['PC NETWORK PROGRAM 1.0', 'LANMAN1.0', 'Windows for Workgroups 3.1a', 'LM1.2X002', 'LANMAN2.1', 'NT LM 0.12'];
const STATUS = { 0: 'STATUS_SUCCESS', 0xc0000016: 'STATUS_MORE_PROCESSING_REQUIRED', 0xc00000bb: 'STATUS_NOT_SUPPORTED',
  0xc000000d: 'STATUS_INVALID_PARAMETER', 0xc0000022: 'STATUS_ACCESS_DENIED', 0xc0000001: 'STATUS_UNSUCCESSFUL',
  0xc0000002: 'STATUS_NOT_IMPLEMENTED', 0xc000009a: 'STATUS_INSUFFICIENT_RESOURCES', 0xc0000203: 'STATUS_USER_SESSION_DELETED' };
const statusName = (s) => STATUS[s] || `0x${(s >>> 0).toString(16).padStart(8, '0')}`;
const OIDS = { '1.2.840.48018.1.2.2': 'Kerberos (MS)', '1.2.840.113554.1.2.2': 'Kerberos', '1.2.840.113554.1.2.2.3': 'Kerberos User2User',
  '1.3.6.1.4.1.311.2.2.10': 'NTLMSSP', '1.3.6.1.4.1.311.2.2.30': 'NEGOEX', '1.3.6.1.5.5.2': 'SPNEGO', '1.3.6.1.5.2.5': 'IAKERB' };
const NTLM_AV = { 1: 'netbiosComputer', 2: 'netbiosDomain', 3: 'dnsComputer', 4: 'dnsDomain', 5: 'dnsTree', 9: 'targetName' };

// ---------------- wire helpers ----------------
const u16le = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
const u32le = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const pad8 = (n) => (8 - (n % 8)) % 8;
const flagNames = (v, table) => Object.entries(table).filter(([bit]) => (v & Number(bit)) >>> 0).map(([, n]) => n);

/** Direct-TCP / NBSS session message framing (type 0, 24-bit length). */
const frame = (msg) => Buffer.concat([Buffer.from([0, (msg.length >> 16) & 0xff, (msg.length >> 8) & 0xff, msg.length & 0xff]), msg]);
/** Predicate: a complete session-service message (skips NBSS keep-alives). */
function frameComplete(buf) {
  let off = 0;
  while (buf.length >= off + 4) {
    const len = buf.readUIntBE(off + 1, 3);
    if (buf[off] === 0x85) { off += 4 + len; continue; } // keep-alive
    return buf.length >= off + 4 + len;
  }
  return false;
}
/** Extract the first session message payload (or NBSS response). */
function unframe(buf) {
  let off = 0;
  while (buf.length >= off + 4) {
    const type = buf[off]; const len = buf.readUIntBE(off + 1, 3);
    if (type === 0x85) { off += 4 + len; continue; }
    if (buf.length < off + 4 + len) return null;
    return { type, payload: buf.subarray(off + 4, off + 4 + len) };
  }
  return null;
}

/** NetBIOS first-level name encoding (RFC 1001 14.1). */
function nbName(name, suffix = 0x20) {
  const raw = Buffer.alloc(16, 0x20);
  Buffer.from(name.toUpperCase().slice(0, 15), 'latin1').copy(raw);
  raw[15] = suffix;
  const out = Buffer.alloc(34);
  out[0] = 32;
  for (let i = 0; i < 16; i++) { out[1 + i * 2] = 0x41 + (raw[i] >> 4); out[2 + i * 2] = 0x41 + (raw[i] & 0xf); }
  return out; // trailing 0 = root scope
}
function nbssSessionRequest(called = '*SMBSERVER', calling = 'SCANNER') {
  const body = Buffer.concat([nbName(called), nbName(calling, 0x00)]);
  return Buffer.concat([Buffer.from([0x81, 0, body.length >> 8, body.length & 0xff]), body]);
}
const NBSS_ERR = { 0x80: 'Not listening on called name', 0x81: 'Not listening for calling name', 0x82: 'Called name not present',
  0x83: 'Called name present, but insufficient resources', 0x8f: 'Unspecified error' };

// ---------------- SMB1 ----------------
function smb1Negotiate(dialects = SMB1_DIALECTS) {
  const hdr = Buffer.alloc(32);
  hdr.write('\xffSMB', 0, 'latin1');
  hdr[4] = 0x72; // SMB_COM_NEGOTIATE
  hdr[9] = 0x18; // case-insensitive, canonical paths
  hdr.writeUInt16LE(0xc001 | 0x0002, 10); // unicode, NT status, EAs, long names (no extended security)
  hdr.writeUInt16LE(0xfeff, 26); // PID
  const bytes = Buffer.concat(dialects.map((d) => Buffer.concat([Buffer.from([0x02]), Buffer.from(d, 'latin1'), Buffer.from([0])])));
  return Buffer.concat([hdr, Buffer.from([0]), u16le(bytes.length), bytes]);
}

function utf16z(buf, off) {
  let end = off;
  while (end + 1 < buf.length && (buf[end] || buf[end + 1])) end += 2;
  return { str: buf.subarray(off, end).toString('utf16le'), next: end + 2 };
}

function parseSmb1NegotiateResponse(p, dialects = SMB1_DIALECTS) {
  if (p.length < 35 || p.readUInt32BE(0) !== 0xff534d42) return { error: 'not an SMB1 response' };
  if (p[4] !== 0x72) return { error: `unexpected SMB1 command 0x${p[4].toString(16)}` };
  const status = p.readUInt32LE(5);
  const flags2 = p.readUInt16LE(10);
  const wc = p[32];
  const words = p.subarray(33, 33 + wc * 2);
  const bcOff = 33 + wc * 2;
  const byteCount = p.length >= bcOff + 2 ? p.readUInt16LE(bcOff) : 0;
  const bytes = p.subarray(bcOff + 2, bcOff + 2 + byteCount);
  if (status !== 0) return { error: statusName(status), status };
  if (wc < 1) return { error: 'empty negotiate response' };
  const idx = words.readUInt16LE(0);
  if (idx === 0xffff) return { supported: false, reason: 'no dialect accepted' };
  const r = { supported: true, dialect: dialects[idx] || `index ${idx}`, dialectIndex: idx };
  if (wc === 17) {
    const sm = words[2];
    r.securityMode = { userLevel: !!(sm & 1), encryptPasswords: !!(sm & 2), signingEnabled: !!(sm & 4), signingRequired: !!(sm & 8) };
    r.maxMpxCount = words.readUInt16LE(3);
    r.maxBufferSize = words.readUInt32LE(7);
    const caps = words.readUInt32LE(19);
    r.capabilities = flagNames(caps, CAPS1);
    r.systemTime = filetime(words.readBigUInt64LE(23));
    const chLen = words[33];
    if (caps & 0x80000000) {
      if (bytes.length >= 16) r.serverGuid = guid(bytes.subarray(0, 16));
      if (bytes.length > 16) r.spnego = parseSpnego(bytes.subarray(16));
    } else {
      r.challengeLength = chLen;
      const o = chLen; // DomainName follows the challenge directly (no alignment pad)
      if (flags2 & 0x8000) {
        const d = utf16z(bytes, o); r.domain = d.str;
        if (d.next < bytes.length) r.server = utf16z(bytes, d.next).str;
      } else {
        const z = bytes.indexOf(0, o); r.domain = bytes.subarray(o, z < 0 ? bytes.length : z).toString('latin1');
      }
    }
  } else if (wc === 13) { // LANMAN dialects
    const sm = words.readUInt16LE(2);
    r.securityMode = { userLevel: !!(sm & 1), encryptPasswords: !!(sm & 2), signingEnabled: false, signingRequired: false };
    r.maxBufferSize = words.readUInt16LE(4);
  } else if (wc === 1) {
    r.securityMode = { userLevel: false, encryptPasswords: false, signingEnabled: false, signingRequired: false };
  }
  return r;
}

// ---------------- SMB2 ----------------
function smb2Header(command, messageId, { creditCharge = 0, credits = 31, sessionId = 0n } = {}) {
  const h = Buffer.alloc(64);
  h.write('\xfeSMB', 0, 'latin1');
  h.writeUInt16LE(64, 4);
  h.writeUInt16LE(creditCharge, 6);
  h.writeUInt16LE(command, 12);
  h.writeUInt16LE(credits, 14);
  h.writeBigUInt64LE(BigInt(messageId), 24);
  h.writeUInt32LE(0xfeff, 32);
  h.writeBigUInt64LE(sessionId, 40);
  return h;
}

function negContext(type, data) {
  return Buffer.concat([u16le(type), u16le(data.length), Buffer.alloc(4), data]);
}
const ctxPreauth = (salt = crypto.randomBytes(32)) => negContext(CTX.PREAUTH, Buffer.concat([u16le(1), u16le(salt.length), u16le(1), salt]));
const ctxEncryption = (ids) => negContext(CTX.ENCRYPTION, Buffer.concat([u16le(ids.length), ...ids.map(u16le)]));
const ctxSigning = (ids) => negContext(CTX.SIGNING, Buffer.concat([u16le(ids.length), ...ids.map(u16le)]));
const ctxCompression = (ids, flags = 0) => negContext(CTX.COMPRESSION, Buffer.concat([u16le(ids.length), u16le(0), u32le(flags), ...ids.map(u16le)]));
const ctxNetname = (name) => negContext(CTX.NETNAME, Buffer.from(name, 'utf16le'));
const ctxTransport = () => negContext(CTX.TRANSPORT, u32le(1));
const ctxRdma = () => negContext(CTX.RDMA, Buffer.concat([u16le(2), u16le(0), u32le(0), u16le(1), u16le(2)]));

/**
 * SMB2 NEGOTIATE request (without transport framing).
 * opts: { dialects:[codes], contexts:[Buffer] (3.1.1 only), securityMode, capabilities, clientGuid }
 */
function smb2Negotiate(opts = {}) {
  const dialects = opts.dialects || DIALECTS.map(([c]) => c);
  const has311 = dialects.includes(0x0311);
  const contexts = has311 ? (opts.contexts || [ctxPreauth(), ctxEncryption([2, 4, 1, 3]), ctxSigning([2, 1, 0])]) : [];
  const fixed = Buffer.alloc(36);
  fixed.writeUInt16LE(36, 0);
  fixed.writeUInt16LE(dialects.length, 2);
  fixed.writeUInt16LE(opts.securityMode ?? 1, 4); // signing enabled, not required
  fixed.writeUInt32LE(opts.capabilities ?? 0x7f, 8);
  (opts.clientGuid || crypto.randomBytes(16)).copy(fixed, 12);
  const dl = Buffer.concat(dialects.map(u16le));
  let body = Buffer.concat([fixed, dl]);
  if (contexts.length) {
    const ctxOff = 64 + body.length + pad8(64 + body.length);
    fixed.writeUInt32LE(ctxOff, 28);
    fixed.writeUInt16LE(contexts.length, 32);
    const parts = [];
    let pos = ctxOff;
    contexts.forEach((c, i) => {
      parts.push(c); pos += c.length;
      if (i < contexts.length - 1) { const p = pad8(pos); parts.push(Buffer.alloc(p)); pos += p; }
    });
    body = Buffer.concat([fixed, dl, Buffer.alloc(pad8(64 + 36 + dl.length)), ...parts]);
  }
  return Buffer.concat([smb2Header(0, 0, { creditCharge: 0 }), body]);
}

function parseSmb2Header(p) {
  if (p.length < 64 || p.readUInt32BE(0) !== 0xfe534d42) return null;
  return { command: p.readUInt16LE(12), status: p.readUInt32LE(8), credits: p.readUInt16LE(14), flags: p.readUInt32LE(16),
    messageId: p.readBigUInt64LE(24), sessionId: p.readBigUInt64LE(40) };
}

function parseContexts(p, off, count) {
  const out = [];
  for (let i = 0; i < count && off + 8 <= p.length; i++) {
    const type = p.readUInt16LE(off); const len = p.readUInt16LE(off + 2);
    const data = p.subarray(off + 8, off + 8 + len);
    const c = { type };
    try {
      if (type === CTX.PREAUTH) {
        const n = data.readUInt16LE(0);
        c.hashes = Array.from({ length: n }, (_, k) => data.readUInt16LE(4 + k * 2)).map((h) => HASHES[h] || `0x${h.toString(16)}`);
      } else if (type === CTX.ENCRYPTION) {
        const n = data.readUInt16LE(0);
        c.ciphers = Array.from({ length: n }, (_, k) => data.readUInt16LE(2 + k * 2));
      } else if (type === CTX.SIGNING) {
        const n = data.readUInt16LE(0);
        c.algorithms = Array.from({ length: n }, (_, k) => data.readUInt16LE(2 + k * 2));
      } else if (type === CTX.COMPRESSION) {
        const n = data.readUInt16LE(0);
        c.flags = data.readUInt32LE(4);
        c.algorithms = Array.from({ length: n }, (_, k) => data.readUInt16LE(8 + k * 2));
      } else if (type === CTX.TRANSPORT) {
        c.flags = data.readUInt32LE(0);
      } else if (type === CTX.RDMA) {
        const n = data.readUInt16LE(0);
        c.transforms = Array.from({ length: n }, (_, k) => data.readUInt16LE(8 + k * 2));
      } else c.raw = data.toString('hex');
    } catch { c.malformed = true; }
    out.push(c);
    off += 8 + len; off += pad8(off);
  }
  return out;
}

function parseSmb2NegotiateResponse(p) {
  const h = parseSmb2Header(p);
  if (!h) return { error: 'not an SMB2 response' };
  if (h.command !== 0) return { error: `unexpected SMB2 command ${h.command}` };
  if (h.status !== 0) return { error: statusName(h.status), status: h.status, smb: true };
  const b = p.subarray(64);
  if (b.length < 64 || b.readUInt16LE(0) !== 65) return { error: 'bad negotiate response size' };
  const sm = b.readUInt16LE(2);
  const dialect = b.readUInt16LE(4);
  const caps = b.readUInt32LE(24);
  const r = {
    dialect, dialectName: DIALECT_NAME[dialect] || `0x${dialect.toString(16)}`,
    signingEnabled: !!(sm & 1), signingRequired: !!(sm & 2),
    serverGuid: guid(b.subarray(8, 24)), capabilities: flagNames(caps, CAPS2), capabilityBits: caps,
    maxTransactSize: b.readUInt32LE(28), maxReadSize: b.readUInt32LE(32), maxWriteSize: b.readUInt32LE(36),
    systemTime: filetime(b.readBigUInt64LE(40)), serverStartTime: filetime(b.readBigUInt64LE(48)), credits: h.credits,
  };
  const sbOff = b.readUInt16LE(56); const sbLen = b.readUInt16LE(58);
  r.securityBlob = sbLen && sbOff + sbLen <= p.length ? p.subarray(sbOff, sbOff + sbLen) : Buffer.alloc(0);
  if (dialect === 0x0311) r.contexts = parseContexts(p, b.readUInt32LE(60), b.readUInt16LE(6));
  return r;
}

function smb2SessionSetup(blob, dialect, messageId = 1) {
  const fixed = Buffer.alloc(24);
  fixed.writeUInt16LE(25, 0);
  fixed[3] = 1; // signing enabled
  fixed.writeUInt16LE(64 + 24, 12);
  fixed.writeUInt16LE(blob.length, 14);
  return Buffer.concat([smb2Header(1, messageId, { creditCharge: dialect === 0x0202 ? 0 : 1 }), fixed, blob]);
}

// ---------------- SPNEGO / NTLMSSP ----------------
function derWalk(buf, cb, depth = 0) {
  let off = 0;
  while (off + 2 <= buf.length && depth < 12) {
    const tag = buf[off]; let len = buf[off + 1]; let hl = 2;
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n < 1 || n > 3 || off + 2 + n > buf.length) return;
      len = buf.readUIntBE(off + 2, n); hl = 2 + n;
    }
    const val = buf.subarray(off + hl, off + hl + len);
    if (val.length < len) return;
    cb(tag, val);
    if (tag & 0x20) derWalk(val, cb, depth + 1);
    off += hl + len;
  }
}
function decodeOid(v) {
  if (!v.length) return '';
  const parts = [Math.floor(v[0] / 40), v[0] % 40];
  let n = 0;
  for (let i = 1; i < v.length; i++) { n = n * 128 + (v[i] & 0x7f); if (!(v[i] & 0x80)) { parts.push(n); n = 0; } }
  return parts.join('.');
}
/** Pulls the mechanism list (and negHints principal) out of a SPNEGO NegTokenInit. */
function parseSpnego(blob) {
  const oids = []; let hint = null;
  derWalk(blob, (tag, val) => {
    if (tag === 0x06) oids.push(decodeOid(val));
    if (tag === 0x1b && !hint) hint = val.toString('latin1');
  });
  const mechs = oids.filter((o) => o !== '1.3.6.1.5.5.2');
  const r = { mechs: [...new Set(mechs.map((o) => OIDS[o] || o))], mechOids: mechs };
  if (hint && hint !== 'not_defined_in_RFC4178@please_ignore') r.hint = hint;
  return r;
}
const NTLMSSP_OID = Buffer.from('060a2b06010401823702020a', 'hex');
function ntlmNegotiate() {
  const m = Buffer.alloc(40);
  m.write('NTLMSSP\0', 0, 'latin1');
  m.writeUInt32LE(1, 8);
  // flags: UNICODE 0x1, REQUEST_TARGET 0x4, SIGN 0x10, NTLM 0x200, ALWAYS_SIGN 0x8000, EXTENDED_SESSIONSECURITY 0x80000,
  // TARGET_INFO 0x800000, VERSION 0x2000000, 128 0x20000000, KEY_EXCH 0x40000000, 56 0x80000000
  m.writeUInt32LE((0x1 | 0x4 | 0x10 | 0x200 | 0x8000 | 0x80000 | 0x800000 | 0x2000000 | 0x20000000 | 0x40000000 | 0x80000000) >>> 0, 12);
  m.writeUInt32LE(40, 20); m.writeUInt32LE(40, 28); // empty domain / workstation fields
  Buffer.from([10, 0, 0x61, 0x4a, 0, 0, 0, 15]).copy(m, 32); // version 10.0.19041, NTLM rev 15
  return m;
}
/** SPNEGO NegTokenInit { mechTypes [NTLMSSP], mechToken NTLMSSP NEGOTIATE } */
function spnegoInitNtlm() {
  const tlv = (tag, ...parts) => {
    const v = Buffer.concat(parts); const l = v.length;
    const len = l < 0x80 ? Buffer.from([l]) : l < 0x100 ? Buffer.from([0x81, l]) : Buffer.from([0x82, l >> 8, l & 0xff]);
    return Buffer.concat([Buffer.from([tag]), len, v]);
  };
  const mechTypes = tlv(0xa0, tlv(0x30, NTLMSSP_OID));
  const mechToken = tlv(0xa2, tlv(0x04, ntlmNegotiate()));
  return tlv(0x60, Buffer.from('06062b0601050502', 'hex'), tlv(0xa0, tlv(0x30, mechTypes, mechToken)));
}
function parseNtlmChallenge(blob) {
  const i = blob.indexOf(Buffer.from('NTLMSSP\0', 'latin1'));
  if (i < 0) return null;
  const m = blob.subarray(i);
  if (m.length < 48 || m.readUInt32LE(8) !== 2) return null;
  const flags = m.readUInt32LE(20);
  const field = (o) => { const len = m.readUInt16LE(o); const off = m.readUInt32LE(o + 4); return m.subarray(off, off + len); };
  const r = { flags: `0x${flags.toString(16)}` };
  const tn = field(12);
  if (tn.length) r.targetName = flags & 1 ? tn.toString('utf16le') : tn.toString('latin1');
  const ti = field(40);
  for (let o = 0; o + 4 <= ti.length;) {
    const id = ti.readUInt16LE(o); const len = ti.readUInt16LE(o + 2);
    const v = ti.subarray(o + 4, o + 4 + len);
    if (id === 0) break;
    if (NTLM_AV[id]) r[NTLM_AV[id]] = v.toString('utf16le');
    else if (id === 7 && len === 8) r.timestamp = filetime(v.readBigUInt64LE(0));
    o += 4 + len;
  }
  if (flags & 0x2000000 && m.length >= 56) {
    const [maj, min] = [m[48], m[49]]; const build = m.readUInt16LE(50);
    r.osVersion = `${maj}.${min}.${build}`;
    r.os = windowsName(maj, min, build);
  }
  return r;
}
function windowsName(maj, min, build) {
  if (maj === 5 && min === 0) return 'Windows 2000';
  if (maj === 5 && min === 1) return 'Windows XP';
  if (maj === 5 && min === 2) return 'Windows XP x64 / Server 2003';
  if (maj === 6 && min === 0) return 'Windows Vista / Server 2008';
  if (maj === 6 && min === 1) return build ? 'Windows 7 / Server 2008 R2' : 'Windows 7 / Server 2008 R2 (or Samba)';
  if (maj === 6 && min === 2) return 'Windows 8 / Server 2012';
  if (maj === 6 && min === 3) return 'Windows 8.1 / Server 2012 R2';
  if (maj === 10) {
    if (build >= 26100) return 'Windows 11 24H2 / Server 2025';
    if (build >= 22000) return 'Windows 11';
    if (build === 20348) return 'Windows Server 2022';
    if (build === 17763) return 'Windows 10 1809 / Server 2019';
    if (build === 14393) return 'Windows 10 1607 / Server 2016';
    return 'Windows 10 / Server 2016+';
  }
  return null;
}

function guid(b) {
  const h = b.toString('hex');
  const le = (s) => s.match(/../g).reverse().join('');
  return `${le(h.slice(0, 8))}-${le(h.slice(8, 12))}-${le(h.slice(12, 16))}-${h.slice(16, 20)}-${h.slice(20)}`;
}
function filetime(ft) {
  if (!ft) return null;
  const ms = Number(ft / 10000n) - 11644473600000;
  if (ms < 0 || ms > 8.64e15) return null;
  return new Date(ms).toISOString();
}

// ---------------- transport ----------------
const BUSY_WAITS = [150, 300, 600, 1200, 2400]; // ms before asking again when the machine is out of NetBIOS sessions
async function session(target) {
  const port = target.port || 445;
  const open = async () => new IO(await connect(target.ip || target.host, port, target.connectTimeout || 5000,
    target.connectRetries ?? 0, target.stats), target.readTimeout || 8000);
  if (!(port === 139 || target.netbios)) return open();
  // Called names to try: the generic *SMBSERVER, then the machine's own names (servers that only
  // answer to their NetBIOS name refuse *SMBSERVER with "Called name not present").
  // A name that was accepted before is asked first: one connection per session instead of several.
  const names = target.netbiosName ? [target.netbiosName] : ['*SMBSERVER'];
  const addName = (n) => {
    const label = String(n || '').split('.')[0].slice(0, 15).toUpperCase();
    if (label && !/^\d+$/.test(label) && !String(n).includes(':') && !names.includes(label)) names.push(label);
  };
  addName(target.host);
  for (const n of target.names || []) addName(n);
  if (!names.includes('*SMBSERVER')) names.push('*SMBSERVER');
  let askedNode = false;
  let busy = 0;
  let why = '';
  for (let i = 0; i < names.length; i++) {
    const name = names[i];
    const io = await open();
    io.write(nbssSessionRequest(name));
    const r = await io.read(frameComplete);
    const f = r.reason === 'match' && unframe(r.data);
    if (f && f.type === 0x82) { io.netbiosName = target.netbiosName = name; return io; }
    io.close();
    why = !f ? `no NetBIOS session response (${r.reason})` : f.type === 0x83
      ? `negative session response: ${NBSS_ERR[f.payload[0]] || f.payload[0]}` : `NBSS response type 0x${f.type.toString(16)}`;
    if (f && f.type === 0x83 && f.payload[0] === 0x83 && busy < BUSY_WAITS.length) {
      // The name is right, but Windows has no session to spare (it offers few, and 445 is analysed at the
      // same time). It passes; taken as an answer, it would read as "dialect or cipher not supported".
      const wait = BUSY_WAITS[busy++];
      await new Promise((resolve) => setTimeout(resolve, wait * (0.75 + Math.random() / 2)));
      i--; continue;
    }
    if (!f || f.type !== 0x83) break; // only a negative response is worth retrying with another name
    if (i === names.length - 1 && !askedNode) {
      // last resort: ask the machine for its NetBIOS name (node status, UDP 137)
      askedNode = true;
      const nb = await require('../localnames').netbiosName(target.ip || target.host, 1500).catch(() => null);
      if (nb && nb.name) addName(nb.name);
    }
  }
  const e = new Error(why); e.nbss = true; throw e;
}

/** Send one SMB message and read one framed reply. Returns { payload } or { error }. */
async function exchange(io, msg, timeout) {
  io.write(frame(msg));
  const r = await io.read(frameComplete, timeout);
  if (r.reason !== 'match') return { error: r.reason === 'closed' ? 'connection closed by server' : r.reason === 'timeout' ? 'timeout' : (r.error?.code || r.reason), reason: r.reason };
  const f = unframe(r.data);
  if (!f || f.type !== 0) return { error: 'bad session message' };
  return { payload: f.payload };
}

async function negotiate2(target, opts, after) {
  let io;
  try { io = await session(target); } catch (e) { return { error: e.message, connectError: !e.nbss }; }
  try {
    const r = await exchange(io, smb2Negotiate(opts));
    if (r.error) return { error: r.error, reason: r.reason };
    const neg = parseSmb2NegotiateResponse(r.payload);
    if (!neg.error && after) neg.after = await after(io, neg);
    return neg;
  } catch (e) { return { error: e.message }; } finally { io.close(); }
}

async function negotiate1(target) {
  let io;
  try { io = await session(target); } catch (e) { return { error: e.message, connectError: !e.nbss }; }
  try {
    const r = await exchange(io, smb1Negotiate());
    if (r.error) return { supported: false, reason: r.error };
    if (r.payload.length >= 4 && r.payload.readUInt32BE(0) === 0xfe534d42) return { supported: false, reason: 'answered with SMB2' };
    const p = parseSmb1NegotiateResponse(r.payload);
    if (p.error) return { supported: false, reason: p.error };
    return p;
  } catch (e) { return { supported: false, reason: e.message }; } finally { io.close(); }
}

async function ntlmRecon(io, neg) {
  const r = await exchange(io, smb2SessionSetup(spnegoInitNtlm(), neg.dialect));
  if (r.error) return { error: r.error };
  const h = parseSmb2Header(r.payload);
  if (!h || h.command !== 1) return { error: 'unexpected session setup reply' };
  if (h.status !== 0xc0000016) return { error: statusName(h.status) };
  const b = r.payload.subarray(64);
  const off = b.readUInt16LE(4); const len = b.readUInt16LE(6);
  const ch = parseNtlmChallenge(r.payload.subarray(off, off + len));
  return ch || { error: 'no NTLMSSP CHALLENGE in reply' };
}

// ---------------- public API ----------------
async function detect(target) {
  const t = { ...target, readTimeout: Math.min(target.readTimeout || 8000, 3000) };
  const r = await negotiate2(t, {});
  if (!r.error || r.smb) return true;
  if (r.connectError) return false;
  const s1 = await negotiate1(t);
  return !!s1.supported || /SMB2/.test(s1.reason || '');
}

async function analyze(target) {
  const res = { service: 'smb', encrypted: false, protocolList: [], details: {}, findings: [] };
  const d = res.details;
  const add = (severity, category, title, detail) => res.findings.push({ severity, category, title, detail });
  try {
    const port = target.port || 445;
    d.transport = port === 139 || target.netbios ? 'netbios-ssn' : 'direct-tcp';
    d.errors = [];

    // 1. everything we know, all at once: the server's preferred dialect + session recon
    const all = await negotiate2(target, {}, ntlmRecon);
    if (all.connectError) { res.error = all.error; return res; }

    // 2. SMB1
    const s1 = await negotiate1(target);
    d.smb1 = s1;
    if (s1.connectError) { res.error = s1.error; return res; }

    if (all.error && !s1.supported) {
      res.error = `no SMB response: SMB2 ${all.error}; SMB1 ${s1.reason || s1.error}`;
      return res;
    }

    // 3. each SMB2/3 dialect on its own
    const dialects = {};
    const perDialect = {};
    await Promise.all(DIALECTS.map(async ([code, name]) => {
      const r = await negotiate2(target, { dialects: [code] });
      dialects[name] = !r.error && r.dialect === code;
      if (dialects[name]) perDialect[name] = r;
      else if (r.error && r.reason !== 'closed' && !/STATUS_|closed/.test(r.error)) d.errors.push(`dialect ${name}: ${r.error}`);
    }));
    const supported = DIALECTS.map(([, n]) => n).filter((n) => dialects[n]);
    const base = (!all.error && all) || perDialect[supported[supported.length - 1]];

    if (s1.supported) res.protocolList.push('SMB1');
    for (const n of supported) res.protocolList.push(`SMB${n}`);

    const smb2 = d.smb2 = { dialects, maxDialect: supported[supported.length - 1] || null };
    if (base) {
      Object.assign(smb2, {
        preferredDialect: all.error ? null : all.dialectName,
        serverGuid: base.serverGuid, systemTime: base.systemTime, serverStartTime: base.serverStartTime,
        maxTransactSize: base.maxTransactSize, maxReadSize: base.maxReadSize, maxWriteSize: base.maxWriteSize,
        capabilities: base.capabilities,
        signing: { enabled: base.signingEnabled, required: base.signingRequired },
        securityBlob: base.securityBlob.length ? parseSpnego(base.securityBlob) : { mechs: [] },
      });
      // signing mode per dialect (servers normally answer the same for all)
      const req = supported.filter((n) => perDialect[n] && perDialect[n].signingRequired);
      if (req.length && req.length !== supported.length) smb2.signing.requiredDialects = req;
      if (base.after) {
        if (base.after.error) d.errors.push(`NTLM challenge: ${base.after.error}`);
        else d.ntlm = base.after;
      }
    }

    // 4. SMB 3.0 / 3.0.2 encryption capability
    const enc30 = ['3.0', '3.0.2'].filter((n) => perDialect[n] && perDialect[n].capabilityBits & 0x40);
    smb2.smb30Encryption = enc30.length ? { dialects: enc30, cipher: 'AES-128-CCM' } : false;

    // 5. SMB 3.1.1 negotiate contexts, one value at a time
    if (dialects['3.1.1']) {
      // Each probe varies one context; the other mandatory-ish ones are offered in full, because some
      // servers (e.g. Samba restricted to HMAC-SHA256 signing) reject a 3.1.1 negotiate without them.
      const one = ({ enc = [2, 4, 1, 3], sign = [2, 1, 0], comp = null }) => negotiate2(target, { dialects: [0x0311],
        contexts: [ctxPreauth(), ctxEncryption(enc), ctxSigning(sign), ...(comp ? [ctxCompression(comp)] : [])] });
      const ctx = (r, type) => (r.contexts || []).find((c) => c.type === type);
      const s311 = smb2.smb311 = {};
      const pre = perDialect['3.1.1'];
      s311.preauthHashes = ctx(pre, CTX.PREAUTH)?.hashes || [];
      const [cipherRes, signRes, compRes, full] = await Promise.all([
        Promise.all(Object.keys(CIPHERS).map((id) => one({ enc: [+id] }))),
        Promise.all(Object.keys(SIGNING_ALGS).map((id) => one({ sign: [+id] }))),
        Promise.all(Object.keys(COMPRESSION).filter((id) => +id).map((id) => one({ comp: [+id] }))),
        negotiate2(target, { dialects: [0x0311], contexts: [ctxPreauth(), ctxEncryption([1, 3, 2, 4]), ctxSigning([0, 1, 2]),
          ctxCompression([1, 2, 3, 4, 5], 1), ctxNetname(target.host || target.ip || ''), ctxTransport(), ctxRdma()] }),
      ]);
      s311.ciphers = Object.entries(CIPHERS).filter(([id], i) => (ctx(cipherRes[i], CTX.ENCRYPTION)?.ciphers || []).includes(+id)).map(([, n]) => n);
      s311.signingAlgorithms = Object.entries(SIGNING_ALGS).filter(([id], i) => (ctx(signRes[i], CTX.SIGNING)?.algorithms || []).includes(+id)).map(([, n]) => n);
      s311.signingContextSupported = signRes.some((r) => ctx(r, CTX.SIGNING));
      s311.compression = Object.entries(COMPRESSION).filter(([id]) => +id).filter(([id], i) => (ctx(compRes[i], CTX.COMPRESSION)?.algorithms || []).includes(+id)).map(([, n]) => n);
      if (!full.error) {
        const e = ctx(full, CTX.ENCRYPTION); const s = ctx(full, CTX.SIGNING); const c = ctx(full, CTX.COMPRESSION);
        s311.cipherSelected = e && e.ciphers[0] ? CIPHERS[e.ciphers[0]] || e.ciphers[0] : null;
        s311.signingSelected = s ? SIGNING_ALGS[s.algorithms[0]] ?? s.algorithms[0] : null;
        if (c) s311.compressionChained = !!(c.flags & 1);
        const t = ctx(full, CTX.TRANSPORT); if (t) s311.transportLevelSecurity = !!(t.flags & 1);
        const rd = ctx(full, CTX.RDMA); if (rd) s311.rdmaTransforms = rd.transforms.map((x) => RDMA_TRANSFORMS[x] || x);
      } else d.errors.push(`3.1.1 full-context probe: ${full.error}`);
    }

    // ---------------- verdicts ----------------
    const ciphers = [...new Set([...(smb2.smb311?.ciphers || []), ...(smb2.smb30Encryption ? ['AES-128-CCM'] : [])])];
    smb2.encryptionCiphers = ciphers;
    res.encrypted = ciphers.length > 0;

    if (s1.supported) {
      add('high', 'protocol', 'SMBv1 enabled',
        `Server accepts SMB1 (dialect "${s1.dialect}"). SMB1 has no pre-auth integrity, no encryption, weak (MD5) signing and is the vector for EternalBlue/WannaCry-class bugs. Disable SMB1.`);
      const sm = s1.securityMode;
      if (sm && !sm.encryptPasswords) add('critical', 'auth', 'SMB1 plaintext passwords',
        'SMB1 negotiate response does not set NEGOTIATE_ENCRYPT_PASSWORDS: clients send passwords in cleartext over the network.');
      if (sm && !sm.userLevel) add('high', 'auth', 'SMB1 share-level security',
        'Server runs share-level security (per-share passwords, no per-user authentication).');
      if (s1.dialect !== 'NT LM 0.12') add('high', 'protocol', `Legacy LAN Manager dialect selected (${s1.dialect})`,
        'Server picked a pre-NT LM dialect, implying LM-era authentication.');
      if (sm && !sm.signingRequired && !supported.length) add('high', 'config', 'SMB1 signing not required',
        `Signing is ${sm.signingEnabled ? 'enabled but not required' : 'disabled'} on SMB1. Unsigned sessions can be relayed (NTLM relay) or tampered with.`);
    }
    if (supported.length && smb2.signing && !smb2.signing.required) {
      add('medium', 'config', 'SMB signing not required',
        'SMB2/3 SecurityMode has SIGNING_ENABLED but not SIGNING_REQUIRED. An attacker who can intercept or coerce a client authentication can relay NTLM to this server (NTLM relay, e.g. ntlmrelayx) or tamper with unsigned sessions. Set "RequireSecuritySignature"/"server signing = mandatory".'
        + (s1.supported && s1.securityMode && !s1.securityMode.signingEnabled ? ' SMB1 signing is disabled entirely.' : ''));
    }
    if (supported.length && !res.encrypted) {
      add('medium', 'cipher', 'No SMB3 encryption',
        'Server offers no SMB 3.x encryption cipher: file traffic is not encrypted unless it is carried in another protected channel (IPsec, VPN, SMB over QUIC).');
    }
    if (res.encrypted) {
      add('info', 'cipher', 'SMB3 encryption available', `Ciphers: ${ciphers.join(', ')}. Whether encryption is enforced per share/session cannot be seen without authenticating.`);
      if (!ciphers.some((c) => /GCM/.test(c))) add('low', 'cipher', 'Only AES-CCM encryption', 'No AES-GCM cipher offered; GCM is faster and preferred on SMB 3.1.1.');
    }
    if (supported.length && !dialects['3.1.1']) {
      add('low', 'protocol', 'SMB 3.1.1 not supported',
        'Without 3.1.1 there is no pre-authentication integrity (SHA-512) protecting negotiation against downgrade.');
    }
    if ((dialects['2.0.2'] || dialects['2.1']) && (dialects['3.1.1'] || dialects['3.0'])) {
      add('info', 'protocol', 'Legacy SMB2 dialects enabled', `Dialects ${['2.0.2', '2.1'].filter((n) => dialects[n]).join(', ')} accepted; they cannot negotiate encryption.`);
    }
    const comp = smb2.smb311?.compression || [];
    if (comp.length) {
      add('info', 'config', 'SMB 3.1.1 compression enabled',
        `Compression algorithms: ${comp.join(', ')}.${comp.some((c) => /LZNT1|LZ77/.test(c)) ? ' SMB 3.1.1 compression is the code path of SMBGhost (CVE-2020-0796); verify the host is patched (this check does not test for the vulnerability).' : ''}`);
    }
    const sa = smb2.smb311?.signingAlgorithms || [];
    if (smb2.smb311 && sa.length && !sa.includes('AES-GMAC') && !sa.includes('AES-CMAC')) {
      add('info', 'cipher', 'Signing limited to HMAC-SHA256', 'No AES-CMAC/AES-GMAC signing algorithms offered.');
    }
    const mechs = smb2.securityBlob?.mechs || [];
    if (mechs.length) add('info', 'auth', 'Advertised authentication mechanisms', mechs.join(', '));
    if (d.ntlm) {
      const n = d.ntlm;
      add('info', 'auth', 'NTLM target information disclosed',
        [n.netbiosDomain && `domain ${n.netbiosDomain}`, n.netbiosComputer && `computer ${n.netbiosComputer}`, n.dnsComputer && `DNS ${n.dnsComputer}`,
          n.osVersion && `version ${n.osVersion}${n.os ? ` (${n.os})` : ''}`].filter(Boolean).join(', ') || 'anonymous NTLMSSP challenge returned');
    }
  } catch (e) {
    res.error = e.message;
  } finally {
    if (d.errors && !d.errors.length) delete d.errors;
  }
  return res;
}

module.exports = {
  detect, analyze,
  // exported for tests
  smb1Negotiate, parseSmb1NegotiateResponse, smb2Negotiate, parseSmb2NegotiateResponse, parseSmb2Header, smb2SessionSetup,
  spnegoInitNtlm, ntlmNegotiate, parseSpnego, parseNtlmChallenge, nbName, nbssSessionRequest, frame, unframe, frameComplete,
  ctxPreauth, ctxEncryption, ctxSigning, ctxCompression, guid, filetime, CIPHERS, SIGNING_ALGS, COMPRESSION,
};
