'use strict';
// Kerberos KDC encryption-type checks (RFC 4120), hand-built ASN.1 DER over TCP/UDP 88.
//
// Technique: unauthenticated AS-REQs (no pre-authentication data) offering ONE etype at
// a time for a principal that always exists, and reading the KDC's error:
//   KDC_ERR_ETYPE_NOSUPP (14)     -> etype not usable for that principal
//   KDC_ERR_PREAUTH_REQUIRED (25) -> etype usable; e-data METHOD-DATA carries
//                                     PA-ETYPE-INFO2 (etype + salt per key)
//   AS-REP                        -> etype usable AND the principal does not require
//                                     pre-authentication (AS-REP roasting exposure)
// No passwords are ever guessed or sent; only the principal names below are used.
//
// MIT krb5kdc vs Active Directory (why several principals are tried):
//  * MIT looks the client up first: an unknown name gives KDC_ERR_C_PRINCIPAL_UNKNOWN (6)
//    regardless of etype, so the single-component name "krbtgt" is unknown there, but
//    "krbtgt/REALM" always exists. MIT's default krbtgt has no +requires_preauth, so MIT
//    commonly answers that probe with an AS-REP (its key is random, so not crackable,
//    but it is still reported because any AS-REP to an unauthenticated client is).
//    MIT answers 14 when the principal has no key of the offered etype (key set is
//    governed by supported_enctypes / permitted_enctypes in kdc.conf / krb5.conf).
//    An unknown realm also yields 6 (krbtgt/REALM is missing), never WRONG_REALM.
//  * Active Directory: the "krbtgt" account exists but is disabled, so the KDC answers
//    KDC_ERR_CLIENT_REVOKED (18) without revealing etypes; we then fall back to the
//    built-in "Administrator" account (RID 500, preauth required by default), which gives
//    25 with ETYPE-INFO2 or 14. AD always holds an RC4 key (the NT hash) for accounts
//    unless RC4 is disabled by policy (msDS-SupportedEncryptionTypes / "Network security:
//    Configure encryption types allowed for Kerberos"); DES keys exist only for accounts
//    flagged "Use DES". AD may answer KDC_ERR_WRONG_REALM (68) with the right realm in
//    crealm/realm, which we follow. A renamed Administrator gives 6 -> inconclusive.
//  * Results describe what the KDC will use for AS exchanges for that account; service
//    ticket (TGS) etypes depend on each service account and are not covered here.
const dgram = require('dgram');
const net = require('net');
const crypto = require('crypto'); // random nonce only
const { connect, IO } = require('../tls/conn');

const ETYPES = {
  1: 'des-cbc-crc', 2: 'des-cbc-md4', 3: 'des-cbc-md5', 5: 'des3-cbc-md5', 7: 'des3-cbc-sha1',
  16: 'des3-cbc-sha1-kd', 17: 'aes128-cts-hmac-sha1-96', 18: 'aes256-cts-hmac-sha1-96',
  19: 'aes128-cts-hmac-sha256-128', 20: 'aes256-cts-hmac-sha384-192', 23: 'rc4-hmac', 24: 'rc4-hmac-exp',
  25: 'camellia128-cts-cmac', 26: 'camellia256-cts-cmac',
};
const PROBE_ETYPES = [18, 17, 20, 19, 26, 25, 16, 23, 24, 3, 2, 1];
const ERRORS = {
  0: 'KDC_ERR_NONE', 1: 'KDC_ERR_NAME_EXP', 3: 'KDC_ERR_BAD_PVNO', 6: 'KDC_ERR_C_PRINCIPAL_UNKNOWN',
  7: 'KDC_ERR_S_PRINCIPAL_UNKNOWN', 12: 'KDC_ERR_POLICY', 14: 'KDC_ERR_ETYPE_NOSUPP', 18: 'KDC_ERR_CLIENT_REVOKED',
  23: 'KDC_ERR_KEY_EXPIRED', 24: 'KDC_ERR_PREAUTH_FAILED', 25: 'KDC_ERR_PREAUTH_REQUIRED', 37: 'KRB_AP_ERR_SKEW',
  52: 'KRB_ERR_RESPONSE_TOO_BIG', 60: 'KRB_ERR_GENERIC', 68: 'KDC_ERR_WRONG_REALM',
};
const NT = { PRINCIPAL: 1, SRV_INST: 2 };
const PA = { ETYPE_INFO: 11, ETYPE_INFO2: 19, PAC_REQUEST: 128 };

// ---------------- DER encoding ----------------
function derLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const b = [];
  while (n > 0) { b.unshift(n & 0xff); n = Math.floor(n / 256); }
  return Buffer.from([0x80 | b.length, ...b]);
}
const tlv = (tag, content) => Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
const seq = (...items) => tlv(0x30, Buffer.concat(items));
const ctx = (n, content) => tlv(0xa0 | n, content);
const app = (n, content) => tlv(0x60 | n, content);
function int(n) {
  const b = [];
  let v = n;
  // two's complement, minimal length
  do { b.unshift(v & 0xff); v = Math.floor(v / 256); } while (v !== 0 && v !== -1);
  if (n >= 0 && b[0] & 0x80) b.unshift(0);
  if (n < 0 && !(b[0] & 0x80)) b.unshift(0xff);
  return tlv(0x02, Buffer.from(b));
}
const gstr = (s) => tlv(0x1b, Buffer.from(s, 'utf8'));
const octets = (b) => tlv(0x04, b);
const gtime = (d) => tlv(0x18, Buffer.from(`${d.toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`, 'ascii'));
const bits32 = (v) => { const b = Buffer.alloc(5); b.writeUInt32BE(v >>> 0, 1); return tlv(0x03, b); };
const principal = (type, parts) => seq(ctx(0, int(type)), ctx(1, seq(...parts.map(gstr))));

/**
 * AS-REQ without pre-authentication.
 * opts: { realm, cname:[parts], cnameType, etypes:[], nonce, till }
 */
function buildASReq(opts) {
  const realm = opts.realm;
  const body = seq(
    ctx(0, bits32(0x40800010)), // forwardable, renewable, renewable-ok
    ctx(1, principal(opts.cnameType || NT.PRINCIPAL, opts.cname)),
    ctx(2, gstr(realm)),
    ctx(3, principal(NT.SRV_INST, ['krbtgt', realm])),
    ctx(5, gtime(opts.till || new Date(Date.UTC(2037, 8, 13, 2, 48, 5)))),
    ctx(7, int(opts.nonce ?? crypto.randomBytes(4).readUInt32BE() >>> 1)),
    ctx(8, seq(...opts.etypes.map(int))),
  );
  const pacReq = seq(ctx(1, int(PA.PAC_REQUEST)), ctx(2, octets(seq(ctx(0, tlv(0x01, Buffer.from([0xff])))))));
  return app(10, seq(ctx(1, int(5)), ctx(2, int(10)), ctx(3, seq(pacReq)), ctx(4, body)));
}

// ---------------- DER decoding ----------------
/** Decode one TLV at off. Returns { tag, cls, constructed, num, value, end }. */
function decode(buf, off = 0) {
  if (off + 2 > buf.length) throw new Error('DER truncated');
  const tag = buf[off];
  if ((tag & 0x1f) === 0x1f) throw new Error('high tag numbers unsupported');
  let len = buf[off + 1]; let p = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || p + n > buf.length) throw new Error('bad DER length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[p + i];
    p += n;
  }
  if (p + len > buf.length) throw new Error('DER value truncated');
  return { tag, cls: tag >> 6, constructed: !!(tag & 0x20), num: tag & 0x1f, value: buf.subarray(p, p + len), end: p + len };
}
function children(node) {
  const out = []; let off = 0;
  while (off < node.value.length) { const c = decode(node.value, off); out.push(c); off = c.end; }
  return out;
}
/** Context-tagged fields of a SEQUENCE: { n: innerNode } */
function fields(seqNode) {
  const f = {};
  for (const c of children(seqNode)) if (c.cls === 2) f[c.num] = decode(c.value);
  return f;
}
function decInt(node) {
  if (node.tag !== 0x02 || !node.value.length) throw new Error('not an INTEGER');
  const neg = !!(node.value[0] & 0x80);
  let v = 0;
  for (const b of node.value) v = v * 256 + (neg ? b ^ 0xff : b);
  return neg ? -(v + 1) : v;
}
const decStr = (node) => node.value.toString('utf8');
function decTime(node) {
  const s = node.value.toString('ascii');
  const m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(s);
  return m ? new Date(Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6])) : null;
}
function decPrincipal(node) {
  const f = fields(node);
  return { type: f[0] ? decInt(f[0]) : null, parts: f[1] ? children(f[1]).map(decStr) : [] };
}

/** METHOD-DATA (SEQUENCE OF PA-DATA) -> [{type, value}] */
function parseMethodData(buf) {
  const out = [];
  for (const pa of children(decode(buf))) {
    const f = fields(pa);
    if (f[1]) out.push({ type: decInt(f[1]), value: f[2] ? f[2].value : Buffer.alloc(0) });
  }
  return out;
}
/** PA-ETYPE-INFO2 / PA-ETYPE-INFO -> [{etype, name, salt}] */
function parseEtypeInfo(buf, v2 = true) {
  return children(decode(buf)).map((e) => {
    const f = fields(e);
    const etype = decInt(f[0]);
    const r = { etype, name: ETYPES[etype] || `etype-${etype}` };
    if (f[1]) r.salt = v2 ? decStr(f[1]) : f[1].value.toString('utf8');
    if (v2 && f[2]) r.s2kparams = f[2].value.toString('hex');
    return r;
  });
}
function etypeInfoFrom(padata) {
  const out = [];
  for (const pa of padata) {
    try {
      if (pa.type === PA.ETYPE_INFO2) out.push(...parseEtypeInfo(pa.value, true));
      else if (pa.type === PA.ETYPE_INFO && !padata.some((x) => x.type === PA.ETYPE_INFO2)) out.push(...parseEtypeInfo(pa.value, false));
    } catch { /* malformed: ignore */ }
  }
  return out;
}

/** Parse a KDC reply (KRB-ERROR or AS-REP). */
function parseReply(buf) {
  const top = decode(buf);
  if (top.tag === 0x7e) { // [APPLICATION 30] KRB-ERROR
    const f = fields(decode(top.value));
    const r = { type: 'error', code: f[6] ? decInt(f[6]) : null };
    r.name = ERRORS[r.code] || `KRB_ERR_${r.code}`;
    if (f[4]) r.stime = decTime(f[4]);
    if (f[5]) r.susec = decInt(f[5]);
    if (f[7]) r.crealm = decStr(f[7]);
    if (f[9]) r.realm = decStr(f[9]);
    if (f[10]) r.sname = decPrincipal(f[10]).parts.join('/');
    if (f[11]) r.etext = decStr(f[11]);
    r.padata = [];
    if (f[12]) { try { r.padata = parseMethodData(f[12].value); } catch { r.edataRaw = f[12].value.toString('hex').slice(0, 200); } }
    r.etypeInfo = etypeInfoFrom(r.padata);
    return r;
  }
  if (top.tag === 0x6b) { // [APPLICATION 11] AS-REP
    const f = fields(decode(top.value));
    const r = { type: 'as-rep' };
    if (f[3]) r.crealm = decStr(f[3]);
    if (f[4]) r.cname = decPrincipal(f[4]).parts.join('/');
    if (f[6]) { const e = fields(f[6]); r.etype = decInt(e[0]); if (e[1]) r.kvno = decInt(e[1]); }
    r.padata = [];
    if (f[2]) { try { r.padata = children(f[2]).map((pa) => { const g = fields(pa); return { type: decInt(g[1]), value: g[2] ? g[2].value : Buffer.alloc(0) }; }); } catch { /* ignore */ } }
    r.etypeInfo = etypeInfoFrom(r.padata);
    return r;
  }
  throw new Error(`unexpected Kerberos message tag 0x${top.tag.toString(16)}`);
}

// ---------------- transport ----------------
async function exchangeTCP(target, msg) {
  let sock;
  try { sock = await connect(target.ip || target.host, target.port || 88, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats); }
  catch (e) { return { connectError: true, error: e.message }; }
  const io = new IO(sock, target.readTimeout || 8000);
  try {
    const len = Buffer.alloc(4); len.writeUInt32BE(msg.length);
    io.write(Buffer.concat([len, msg]));
    const r = await io.read((b) => b.length >= 4 && (b[0] & 0x80 || b.length >= 4 + b.readUInt32BE(0)));
    if (r.data.length < 4) return { noResponse: true, reason: r.reason };
    const n = r.data.readUInt32BE(0);
    if (n & 0x80000000) return { error: 'reserved length bit set' };
    if (r.data.length < 4 + n) return { error: `short reply (${r.reason})` };
    return { data: r.data.subarray(4, 4 + n) };
  } finally { io.close(); }
}

function exchangeUDP(target, msg) {
  const ip = target.ip || target.host;
  const timeout = Math.min(target.readTimeout || 3000, 5000);
  return new Promise((resolve) => {
    const sock = dgram.createSocket(net.isIPv6(ip) ? 'udp6' : 'udp4');
    let tries = 0; let timer;
    const done = (v) => { clearTimeout(timer); try { sock.close(); } catch { /* ignore */ } resolve(v); };
    sock.on('error', (e) => done({ error: e.message }));
    sock.on('message', (m) => { if (m.length && (m[0] === 0x7e || m[0] === 0x6b)) done({ data: m }); });
    const send = () => {
      tries++;
      sock.send(msg, target.port || 88, ip, (e) => { if (e) done({ error: e.message }); });
      timer = setTimeout(() => (tries < 2 ? send() : done({ noResponse: true, reason: 'timeout' })), timeout);
    };
    send();
  });
}

/** Send an AS-REQ; returns a parsed reply or { error }. Falls back UDP<->TCP as needed. */
async function asExchange(target, state, opts) {
  const msg = buildASReq(opts);
  const t0 = Date.now();
  let r = state.transport === 'udp' ? await exchangeUDP(target, msg) : await exchangeTCP(target, msg);
  if (!r.data && state.transport === 'tcp' && r.connectError && !state.locked) {
    const u = await exchangeUDP(target, msg);
    if (u.data) { state.transport = 'udp'; r = u; }
  }
  if (!r.data) return { error: r.error || r.reason || 'no response', connectError: !!r.connectError };
  let p;
  try { p = parseReply(r.data); } catch (e) { return { error: `unparseable reply: ${e.message}` }; }
  if (p.type === 'error' && p.code === 52 && state.transport === 'udp') { // RESPONSE_TOO_BIG
    state.transport = 'tcp'; state.locked = true;
    return asExchange(target, state, opts);
  }
  p.rtt = Date.now() - t0;
  p.receivedAt = Date.now();
  if (p.stime && !state.timeRef) state.timeRef = p;
  return p;
}

// ---------------- realm handling ----------------
function realmCandidates(target) {
  if (target.realm) return [String(target.realm).toUpperCase()];
  const h = String(target.host || '').replace(/\.$/, '');
  if (!h || net.isIP(h)) return [];
  const labels = h.split('.');
  const out = [];
  // dc1.corp.example.com -> CORP.EXAMPLE.COM, EXAMPLE.COM ; example.com -> EXAMPLE.COM
  for (let i = labels.length > 2 ? 1 : 0; i <= labels.length - 2; i++) out.push(labels.slice(i).join('.').toUpperCase());
  if (!out.length) out.push(h.toUpperCase());
  return out;
}

const PRINCIPALS = (realm) => [
  { cname: ['krbtgt'], cnameType: NT.PRINCIPAL },
  { cname: ['krbtgt', realm], cnameType: NT.SRV_INST },
  { cname: ['Administrator'], cnameType: NT.PRINCIPAL }, // error-code discrimination only
];

/**
 * Find a realm and a principal whose replies discriminate etypes (25 / 14 / AS-REP).
 * Returns { realm, principal, first, tried:[...] }.
 */
async function discover(target, state) {
  const tried = [];
  const queue = realmCandidates(target);
  if (!queue.length) queue.push('WORKGROUP'); // IP only: hope for WRONG_REALM
  const seen = new Set();
  let lastReply = null;
  while (queue.length) {
    const realm = queue.shift();
    if (seen.has(realm)) continue;
    seen.add(realm);
    let realmBad = false;
    for (const p of PRINCIPALS(realm)) {
      const r = await asExchange(target, state, { realm, ...p, etypes: PROBE_ETYPES });
      const name = `${p.cname.join('/')}@${realm}`;
      tried.push({ principal: name, result: r.type === 'as-rep' ? 'AS-REP' : r.name || r.error });
      if (r.error) { if (r.connectError) return { tried, error: r.error }; lastReply = lastReply || r; continue; }
      lastReply = r;
      if (r.type === 'as-rep' || r.code === 25 || r.code === 14) return { realm, principal: p, first: r, tried };
      if (r.code === 68) {
        const ref = r.crealm && r.crealm.toUpperCase() !== realm ? r.crealm : r.realm;
        if (ref && !seen.has(ref.toUpperCase())) queue.unshift(ref.toUpperCase());
        realmBad = true; break;
      }
      // 6 (unknown), 18 (revoked/disabled, e.g. AD krbtgt): try the next principal
    }
    if (realmBad) continue;
  }
  return { tried, lastReply };
}

// ---------------- module contract ----------------
async function detect(target) {
  try {
    const state = { transport: target.transport === 'udp' ? 'udp' : 'tcp' };
    const realm = realmCandidates(target)[0] || 'WORKGROUP';
    const r = await asExchange(target, state, { realm, cname: ['krbtgt'], etypes: PROBE_ETYPES });
    return !r.error;
  } catch { return false; }
}

async function analyze(target) {
  const res = { service: 'kerberos', encrypted: true, protocolList: ['Kerberos5'], details: {}, findings: [] };
  const d = res.details;
  const add = (severity, category, title, detail) => res.findings.push({ severity, category, title, detail });
  try {
    const state = { transport: target.transport === 'udp' ? 'udp' : 'tcp', locked: target.transport === 'udp' };
    const disc = await discover(target, state);
    d.transport = state.transport;
    d.attempts = disc.tried;
    if (!disc.first && !disc.lastReply) { res.error = disc.error || 'no Kerberos reply'; return res; }
    const ref = state.timeRef;
    if (ref) {
      const local = ref.receivedAt - (ref.rtt || 0) / 2;
      d.serverTime = new Date(ref.stime.getTime() + Math.floor((ref.susec || 0) / 1000)).toISOString();
      d.clockSkewSeconds = Math.round((ref.stime.getTime() + (ref.susec || 0) / 1000 - local) / 1000);
      if (Math.abs(d.clockSkewSeconds) > 300) {
        add('low', 'configuration', 'KDC clock differs by more than 5 minutes',
          `KDC time ${d.serverTime}, skew ${d.clockSkewSeconds}s relative to the scanner (Kerberos default tolerance is 300s; check the scanner clock too).`);
      }
    }
    const supported = []; const unsupported = []; const unknown = [];
    d.etypesSupported = supported; d.etypesUnsupported = unsupported; d.etypesUnknown = unknown;
    if (!disc.realm) {
      d.realm = realmCandidates(target)[0] || null;
      d.inconclusive = true;
      for (const e of PROBE_ETYPES) unknown.push({ etype: e, name: ETYPES[e] });
      const codes = disc.tried.map((x) => `${x.principal}: ${x.result}`).join('; ');
      add('info', 'kerberos', 'Kerberos etype check inconclusive',
        `No probe principal gave an etype-dependent answer (${codes}). KDC_ERR_C_PRINCIPAL_UNKNOWN means the principal or realm is unknown; set the realm explicitly to retry.`);
      return res;
    }
    d.realm = disc.realm;
    d.principal = disc.principal.cname.join('/');
    d.etypeInfo2 = disc.first.etypeInfo.length ? disc.first.etypeInfo : undefined;
    const asrep = [];
    if (disc.first.type === 'as-rep') asrep.push(disc.first);

    for (const e of PROBE_ETYPES) {
      const r = await asExchange(target, state, { realm: disc.realm, ...disc.principal, etypes: [e] });
      const entry = { etype: e, name: ETYPES[e] };
      if (r.error) { unknown.push({ ...entry, reason: r.error }); continue; }
      if (r.type === 'as-rep') {
        if (r.etype === e) supported.push({ ...entry, via: 'AS-REP' });
        else unknown.push({ ...entry, reason: `AS-REP used etype ${r.etype}` });
        asrep.push(r);
      } else if (r.code === 25) {
        const info = r.etypeInfo.find((x) => x.etype === e);
        supported.push({ ...entry, via: 'PREAUTH_REQUIRED', ...(info && info.salt != null ? { salt: info.salt } : {}) });
      } else if (r.code === 14) {
        unsupported.push(entry);
      } else {
        unknown.push({ ...entry, reason: r.name });
      }
    }

    const ids = new Set(supported.map((x) => x.etype));
    const names = (list) => list.filter((e) => ids.has(e)).map((e) => ETYPES[e]).join(', ');
    if ([1, 2, 3].some((e) => ids.has(e))) {
      add('critical', 'encryption', 'KDC accepts single-DES Kerberos encryption',
        `${names([1, 2, 3])} accepted for ${d.principal}@${d.realm}. 56-bit DES keys are brute-forceable; disable DES (RFC 6649).`);
    }
    if ([23, 24].some((e) => ids.has(e))) {
      add('high', 'encryption', 'KDC accepts RC4-HMAC Kerberos encryption',
        `${names([23, 24])} accepted for ${d.principal}@${d.realm}. RC4-HMAC keys are unsalted NT hashes (Kerberoasting/AS-REP cracking is fast, pass-the-hash); Microsoft is disabling RC4 by default. Restrict to AES.`);
    }
    if ([5, 7, 16].some((e) => ids.has(e))) {
      add('medium', 'encryption', 'KDC accepts Triple-DES Kerberos encryption',
        `${names([5, 7, 16])} accepted; deprecated by RFC 8429.`);
    }
    if (ids.size && [...ids].every((e) => [17, 18, 19, 20, 25, 26].includes(e))) {
      add('info', 'encryption', 'Only AES/Camellia Kerberos encryption types accepted', `Accepted: ${names([...ids])}.`);
    }
    if (!ids.size) {
      add('info', 'kerberos', 'No etype confirmed', `No single-etype probe was accepted for ${d.principal}@${d.realm}.`);
    }
    const roastable = [...new Set(asrep.map((r) => `${r.cname || d.principal}@${r.crealm || d.realm}`))];
    if (roastable.length) {
      d.asrepPrincipals = roastable;
      add('high', 'authentication', 'AS-REP returned without pre-authentication',
        `The KDC issued an AS-REP to an unauthenticated request for ${roastable.join(', ')}: the reply is encrypted with the principal's long-term key and can be attacked offline (AS-REP roasting). Require pre-authentication.`
        + (d.principal.startsWith('krbtgt') ? ' (krbtgt keys are normally random and not crackable, but the KDC still does not enforce pre-authentication for it.)' : ''));
    }
  } catch (e) { res.error = e.message; }
  return res;
}

module.exports = {
  detect, analyze, buildASReq, parseReply, parseMethodData, parseEtypeInfo, realmCandidates, decode, children, fields,
  decInt, ETYPES, ERRORS, PROBE_ETYPES,
  der: { tlv, seq, ctx, app, int, gstr, octets, gtime, bits32, principal },
};
