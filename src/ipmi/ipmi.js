'use strict';
// IPMI over LAN (RMCP / RMCP+) checks, hand-built per the IPMI v2.0 rev 1.1 spec:
//  * ASF RMCP Presence Ping / Pong
//  * Get Channel Authentication Capabilities (session-less; with and without the
//    IPMI 2.0 extended-data bit)
//  * RMCP+ Open Session Request per cipher suite (0..17): accepted vs rejected.
// Never sends RAKP messages, never sends a username, never guesses credentials.
const crypto = require('crypto'); // random session ids / tags only
const { udpExchange, sleep } = require('../udp');

const AUTH_ALG = { 0: 'RAKP-none', 1: 'RAKP-HMAC-SHA1', 2: 'RAKP-HMAC-MD5', 3: 'RAKP-HMAC-SHA256' };
const INTEG_ALG = { 0: 'none', 1: 'HMAC-SHA1-96', 2: 'HMAC-MD5-128', 3: 'MD5-128', 4: 'HMAC-SHA256-128' };
const CONF_ALG = { 0: 'none', 1: 'AES-CBC-128', 2: 'xRC4-128', 3: 'xRC4-40' };

// IPMI v2.0 Table 22-20, cipher suite IDs -> [auth, integrity, confidentiality]
const CIPHER_SUITES = {
  0: [0, 0, 0], 1: [1, 0, 0], 2: [1, 1, 0], 3: [1, 1, 1], 4: [1, 1, 2], 5: [1, 1, 3],
  6: [2, 0, 0], 7: [2, 2, 0], 8: [2, 2, 1], 9: [2, 2, 2], 10: [2, 2, 3],
  11: [2, 3, 0], 12: [2, 3, 1], 13: [2, 3, 2], 14: [2, 3, 3],
  15: [3, 0, 0], 16: [3, 4, 0], 17: [3, 4, 1],
};

const RMCPP_STATUS = {
  0x00: 'success', 0x01: 'insufficient resources to create a session', 0x02: 'invalid session ID',
  0x03: 'invalid payload type', 0x04: 'invalid authentication algorithm', 0x05: 'invalid integrity algorithm',
  0x06: 'no matching authentication payload', 0x07: 'no matching integrity payload', 0x08: 'inactive session ID',
  0x09: 'invalid role', 0x0a: 'unauthorized role or privilege level requested', 0x0b: 'insufficient resources to create a session at the requested role',
  0x0c: 'invalid name length', 0x0d: 'unauthorized name', 0x0e: 'unauthorized GUID', 0x0f: 'invalid integrity check value',
  0x10: 'invalid confidentiality algorithm', 0x11: 'no cipher suite match with proposed security algorithms', 0x12: 'illegal or unrecognized parameter',
};

const ASF_IANA = 4542; // 0x000011BE
const IANA_NAMES = { 674: 'Dell', 11: 'Hewlett-Packard', 232: 'HPE/Compaq', 47196: 'HPE', 10876: 'Supermicro', 2: 'IBM',
  20301: 'IBM', 19046: 'Lenovo', 343: 'Intel', 7244: 'Quanta', 15370: 'ASRockRack', 2011: 'Huawei', 3902: 'ZTE',
  20974: 'ASPEED / AMI', 4542: 'ASF', 8072: 'Net-SNMP', 42: 'Oracle/Sun', 5771: 'Cisco', 9: 'Cisco', 40092: 'Inspur', 33049: 'Mellanox', 2487: 'Phoenix', 6569: 'Insyde' };

const u32le = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const RMCP_IPMI = Buffer.from([0x06, 0x00, 0xff, 0x07]);
const cks = (bytes) => (0x100 - (bytes.reduce((a, b) => a + b, 0) & 0xff)) & 0xff;

// ---------------- packet builders ----------------
function asfPing(tag) {
  const b = Buffer.from([0x06, 0x00, 0xff, 0x06, 0, 0, 0, 0, 0x80, tag & 0xff, 0x00, 0x00]);
  b.writeUInt32BE(ASF_IANA, 4);
  return b;
}

/** IPMI 1.5 session-less request (auth type NONE, session 0). */
function ipmi15Request(netFn, cmd, data, seq = 1) {
  const hdr1 = [0x20, netFn << 2];
  const body = [0x81, (seq & 0x3f) << 2, cmd, ...data];
  const msg = Buffer.from([...hdr1, cks(hdr1), ...body, cks(body)]);
  return Buffer.concat([RMCP_IPMI, Buffer.from([0x00]), u32le(0), u32le(0), Buffer.from([msg.length]), msg]);
}

/** Get Channel Authentication Capabilities (NetFn App 0x06, cmd 0x38), channel = current (0x0E). */
function getChannelAuthCaps(v2 = true, privilege = 0x04, seq = 1) {
  return ipmi15Request(0x06, 0x38, [(v2 ? 0x80 : 0) | 0x0e, privilege], seq);
}

/** RMCP+ Open Session Request for explicit algorithms. */
function openSessionRequest(tag, consoleSid, [auth, integ, conf], privilege = 0) {
  const alg = (type, a) => Buffer.from([type, 0, 0, 0x08, a, 0, 0, 0]);
  const payload = Buffer.concat([Buffer.from([tag & 0xff, privilege, 0, 0]), u32le(consoleSid),
    alg(0x00, auth), alg(0x01, integ), alg(0x02, conf)]);
  const len = Buffer.alloc(2); len.writeUInt16LE(payload.length);
  return Buffer.concat([RMCP_IPMI, Buffer.from([0x06, 0x10]), u32le(0), u32le(0), len, payload]);
}

// ---------------- parsers ----------------
function parseAsfPong(m) {
  if (m.length < 12 || m[0] !== 0x06 || m[3] !== 0x06 || m[8] !== 0x40) return null;
  const r = { iana: m.readUInt32BE(4), tag: m[9] };
  if (m.length >= 12 + 16 && m[11] >= 16) {
    const d = m.subarray(12);
    r.oemIana = d.readUInt32BE(0); r.oemDefined = d.readUInt32BE(4);
    r.ipmiSupported = !!(d[8] & 0x80); r.asfVersion = d[8] & 0x0f;
    r.securityExtensions = !!(d[9] & 0x80); r.dashSupported = !!(d[9] & 0x20);
  }
  return r;
}

/** Parses an IPMI 1.5 session response and returns { netFn, cmd, seq, cc, data }. */
function parseIpmi15Response(m) {
  if (m.length < 14 || m[0] !== 0x06 || m[3] !== 0x07) return null;
  const authType = m[4] & 0x0f;
  if (authType === 0x06) return null; // RMCP+ format, not 1.5
  let off = 4 + 1 + 4 + 4 + (authType ? 16 : 0);
  const len = m[off]; off += 1;
  const msg = m.subarray(off, off + len);
  if (msg.length < 7) return null;
  return { rqSA: msg[0], netFn: msg[1] >> 2, rsSA: msg[3], seq: msg[4] >> 2, cmd: msg[5], cc: msg[6], data: msg.subarray(7, msg.length - 1) };
}

function parseAuthCaps(d) {
  if (d.length < 8) return null;
  const a = d[1]; const s = d[2]; const e = d[3];
  return {
    channel: d[0],
    v2ExtendedData: !!(a & 0x80),
    authTypes: { none: !!(a & 0x01), md2: !!(a & 0x02), md5: !!(a & 0x04), straightPassword: !!(a & 0x10), oem: !!(a & 0x20) },
    kgNonDefault: !!(s & 0x20),
    perMessageAuth: !(s & 0x10),
    userLevelAuth: !(s & 0x08),
    nonNullUsernames: !!(s & 0x04),
    nullUsernames: !!(s & 0x02),
    anonymousLogin: !!(s & 0x01),
    ipmi20: !!(a & 0x80) && !!(e & 0x02),
    ipmi15: (a & 0x80) ? !!(e & 0x01) : true,
    oemId: d.readUIntLE(4, 3), oemAux: d[7],
  };
}

function parseOpenSessionResponse(m) {
  if (m.length < 16 || m[0] !== 0x06 || m[3] !== 0x07 || (m[4] & 0x0f) !== 0x06 || (m[5] & 0x3f) !== 0x11) return null;
  const len = m.readUInt16LE(14);
  const p = m.subarray(16, 16 + len);
  if (p.length < 2) return null;
  const r = { tag: p[0], status: p[1], statusText: RMCPP_STATUS[p[1]] || `status 0x${p[1].toString(16)}` };
  if (p.length >= 8) r.consoleSid = p.readUInt32LE(4);
  if (p.length >= 36) { // success: tag, status, priv, rsvd, console SID, BMC SID, 3x 8-byte algorithm payloads
    r.privilege = p[2]; r.bmcSid = p.readUInt32LE(8);
    r.algorithms = [p[16], p[24], p[32]].map((x) => x & 0x3f);
  }
  return r;
}

// ---------------- probes ----------------
const port = (target) => target.port || 623;
const uopts = (target, opts) => ({ timeout: opts.timeout || Math.min(target.readTimeout || 2000, 3000), tries: opts.tries || 2 });

async function ping(target, opts = {}) {
  const tag = crypto.randomBytes(1)[0] & 0xfe;
  const r = await udpExchange(target, port(target), asfPing(tag), (m) => { const p = parseAsfPong(m); return p && p.tag === tag; }, uopts(target, opts));
  return r.data ? { pong: parseAsfPong(r.data) } : r;
}

async function authCaps(target, v2, opts = {}) {
  const seq = 1 + (crypto.randomBytes(1)[0] & 0x3e);
  const r = await udpExchange(target, port(target), getChannelAuthCaps(v2, 0x04, seq),
    (m) => { const p = parseIpmi15Response(m); return p && p.cmd === 0x38 && p.seq === seq; }, uopts(target, opts));
  if (!r.data) return r;
  const p = parseIpmi15Response(r.data);
  if (p.cc !== 0) return { cc: p.cc };
  return { caps: parseAuthCaps(p.data) };
}

async function openSession(target, id, opts = {}) {
  const tag = crypto.randomBytes(1)[0];
  const sid = crypto.randomBytes(4).readUInt32LE(0) | 1;
  const r = await udpExchange(target, port(target), openSessionRequest(tag, sid, CIPHER_SUITES[id]),
    (m) => { const p = parseOpenSessionResponse(m); return p && p.tag === tag; }, uopts(target, opts));
  if (!r.data) return r;
  const p = parseOpenSessionResponse(r.data);
  return { response: p, accepted: p.status === 0 };
}

async function detect(target) {
  const [p, c] = await Promise.all([ping(target, { tries: 2 }), authCaps(target, true, { tries: 2 })]);
  return !!(p.pong || c.caps || c.cc !== undefined);
}

const suiteLabel = (id) => { const [a, i, c] = CIPHER_SUITES[id]; return `${AUTH_ALG[a]} / ${INTEG_ALG[i]} / ${CONF_ALG[c]}`; };

async function analyze(target, opts = {}) {
  const findings = [];
  const add = (severity, category, title, detail) => findings.push({ severity, category, title, detail });
  const details = { presencePong: null, authCaps: null, ipmiVersions: [], cipherSuites: [], notes: [] };
  const out = { service: 'ipmi', encrypted: false, protocolList: [], details, findings };
  try {
    const p = await ping(target, opts);
    if (p.closed) { out.error = 'port closed (ICMP port unreachable)'; return out; }
    if (p.pong) details.presencePong = { ...p.pong, oemName: IANA_NAMES[p.pong.oemIana] };

    let c = await authCaps(target, true, opts);
    if (c.closed) { out.error = 'port closed (ICMP port unreachable)'; return out; }
    if (!c.caps && c.cc !== undefined) { details.notes.push(`Get Channel Auth Capabilities with IPMI 2.0 bit: completion code 0x${c.cc.toString(16)}; retried as IPMI 1.5`); }
    if (!c.caps) c = await authCaps(target, false, opts);
    const caps = c.caps;
    if (!caps && !details.presencePong) { out.error = c.timeout ? 'no response (not IPMI, filtered, or BMC LAN disabled)' : (c.error || `completion code 0x${(c.cc || 0).toString(16)}`); return out; }
    if (caps) {
      details.authCaps = { ...caps, oemName: caps.oemId ? IANA_NAMES[caps.oemId] : undefined };
      if (caps.ipmi15) details.ipmiVersions.push('1.5');
      if (caps.ipmi20) details.ipmiVersions.push('2.0');
    }

    // ---- RMCP+ cipher suites (only meaningful if 2.0 is or might be supported) ----
    const tryV2 = !caps || caps.ipmi20 || !caps.v2ExtendedData;
    const ids = (opts.ipmiCipherSuites || Object.keys(CIPHER_SUITES).map(Number)).filter((x) => CIPHER_SUITES[x]);
    if (tryV2) {
      for (const id of ids) {
        const r = await openSession(target, id, opts);
        const [a, i, cf] = CIPHER_SUITES[id];
        const row = { id, authentication: AUTH_ALG[a], integrity: INTEG_ALG[i], confidentiality: CONF_ALG[cf] };
        if (r.response) { row.accepted = r.accepted; row.status = r.response.status; row.statusText = r.response.statusText; }
        else { row.accepted = null; row.status = null; row.statusText = r.closed ? 'port unreachable' : (r.error || 'no response'); }
        details.cipherSuites.push(row);
        if (opts.delay) await sleep(opts.delay);
      }
      if (details.cipherSuites.some((x) => x.accepted !== null) && !details.ipmiVersions.includes('2.0')) details.ipmiVersions.push('2.0');
      if (details.cipherSuites.some((x) => x.accepted)) {
        details.notes.push('Each accepted Open Session Request reserves a BMC session slot until it times out (typically ~60 s); no RAKP messages or usernames were sent.');
      }
      if (details.cipherSuites.some((x) => x.status === 0x01 || x.status === 0x0b)) details.notes.push('BMC reported insufficient session resources for some suites: results for those suites are inconclusive.');
    }
    out.protocolList = details.ipmiVersions.map((v) => `IPMI ${v}`);

    // ---- findings ----
    if (caps) {
      const at = caps.authTypes;
      if (at.none) add('critical', 'authentication', 'IPMI 1.5 authentication type NONE enabled', 'Sessions can be established without any authentication code.');
      if (at.straightPassword) add('critical', 'authentication', 'IPMI 1.5 "straight password" authentication enabled', 'The password is sent in cleartext in every authenticated IPMI 1.5 packet.');
      if (at.md2) add('high', 'authentication', 'IPMI 1.5 MD2 authentication enabled', 'MD2 is obsolete; IPMI 1.5 sessions also have no confidentiality.');
      if (at.md5) add('medium', 'authentication', 'IPMI 1.5 MD5 authentication enabled', 'IPMI 1.5 provides no encryption; the keyed-MD5 auth code allows offline password guessing from captured packets.');
      if (at.oem) add('info', 'authentication', 'IPMI 1.5 OEM proprietary authentication type enabled', '');
      if (caps.ipmi15 && (at.none || at.md2 || at.md5 || at.straightPassword)) add('medium', 'encryption', 'IPMI 1.5 sessions available (no confidentiality)', 'IPMI 1.5 never encrypts traffic; disable IPMI 1.5 on the LAN channel.');
      if (caps.anonymousLogin) add('critical', 'authentication', 'Anonymous login enabled (null username, null password)', 'Anyone on the network can open an IPMI session.');
      if (caps.nullUsernames) add('high', 'authentication', 'Null usernames enabled', 'A null user exists: it can log in with only a password, and RAKP will disclose its password hash without knowing any username.');
      if (caps.nonNullUsernames) add('info', 'authentication', 'Non-null usernames enabled', '');
      if (!caps.perMessageAuth) add('medium', 'integrity', 'Per-message authentication disabled', 'After session setup, IPMI 1.5 packets are not authenticated and can be spoofed or hijacked.');
      if (!caps.userLevelAuth) add('medium', 'integrity', 'User-level authentication disabled', 'User-level commands are accepted without packet authentication.');
      if (caps.ipmi20) add(caps.kgNonDefault ? 'info' : 'low', 'authentication', caps.kgNonDefault ? 'BMC key (KG) is set to a non-default value' : 'BMC key (KG) is the default (all zeros)',
        caps.kgNonDefault ? 'A non-zero KG is required to derive session keys (two-key login).' : 'Session keys depend only on the user password.');
    }
    const acc = details.cipherSuites.filter((x) => x.accepted);
    if (acc.find((x) => x.id === 0)) add('critical', 'authentication', 'IPMI 2.0 cipher suite 0 accepted (authentication bypass)', 'Cipher 0 (RAKP-none / none / none) lets anyone log in as any valid user with any password. Disable cipher suite 0 on all channels.');
    const noInteg = acc.filter((x) => x.id !== 0 && x.integrity === 'none');
    if (noInteg.length) add('medium', 'integrity', `RMCP+ cipher suites without integrity accepted: ${noInteg.map((x) => x.id).join(', ')}`, 'Session packets are not authenticated and can be modified in transit.');
    const noConf = acc.filter((x) => x.id !== 0 && x.confidentiality === 'none');
    if (noConf.length) add('medium', 'encryption', `RMCP+ cipher suites without confidentiality accepted: ${noConf.map((x) => x.id).join(', ')}`, 'Commands and Serial-over-LAN traffic travel in cleartext under these suites.');
    const rc4 = acc.filter((x) => x.confidentiality.startsWith('xRC4'));
    if (rc4.length) add(rc4.some((x) => x.confidentiality === 'xRC4-40') ? 'high' : 'medium', 'encryption', `RMCP+ xRC4 confidentiality accepted: suites ${rc4.map((x) => `${x.id} (${x.confidentiality})`).join(', ')}`, 'RC4 is broken; xRC4-40 is export strength.');
    const md5 = acc.filter((x) => x.authentication === 'RAKP-HMAC-MD5');
    if (md5.length) add('low', 'authentication', `RMCP+ HMAC-MD5 suites accepted: ${md5.map((x) => x.id).join(', ')}`, 'Prefer cipher suite 17 (HMAC-SHA256 / AES-CBC-128).');
    const aes = acc.filter((x) => x.confidentiality === 'AES-CBC-128');
    if (aes.length) add('info', 'encryption', `RMCP+ AES-CBC-128 confidentiality accepted: suites ${aes.map((x) => x.id).join(', ')}`, acc.find((x) => x.id === 17) ? 'Cipher suite 17 available.' : 'Cipher suite 17 (SHA-256) not accepted.');

    out.encrypted = acc.some((x) => x.confidentiality !== 'none');
    if (details.ipmiVersions.includes('2.0')) {
      add('high', 'authentication', 'IPMI 2.0 RAKP discloses password hashes (protocol design flaw)',
        'Anyone who knows or guesses a valid username can obtain a salted HMAC of that user\'s password from RAKP message 2 and crack it offline (CVE-2013-4786). This cannot be fixed by configuration: isolate BMC interfaces on a dedicated management network/VLAN, use long random passwords, and disable unused accounts.');
    }
    if (!out.encrypted && (caps || acc.length)) add('high', 'encryption', 'No encrypted IPMI session available', 'Every accepted mode transmits management traffic in cleartext.');
    if (details.presencePong && !caps && !details.cipherSuites.some((x) => x.accepted !== null)) details.notes.push('RMCP presence pong received but no IPMI responses: ASF-only device or IPMI disabled on LAN.');
  } catch (e) { out.error = e.message; }
  return out;
}

module.exports = { detect, analyze, asfPing, getChannelAuthCaps, openSessionRequest, parseAsfPong, parseIpmi15Response,
  parseAuthCaps, parseOpenSessionResponse, CIPHER_SUITES, AUTH_ALG, INTEG_ALG, CONF_ALG, suiteLabel, cks };
