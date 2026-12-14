'use strict';
// SNMP checks over UDP, hand-built BER:
//  * SNMPv3 USM engine discovery (RFC 3414 s4): noAuthNoPriv GetRequest with an empty
//    engine ID -> Report carries msgAuthoritativeEngineID / engineBoots / engineTime.
//  * SNMPv1 / v2c: by default only a GetRequest with a random community (normally
//    silently dropped -> inconclusive). Community strings are tried only when the user
//    supplies them via opts.snmpCommunities.
const crypto = require('crypto'); // random ids / community only
const { udpExchange, sleep } = require('../udp');

// ---------------- BER ----------------
function berLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const b = []; while (n > 0) { b.unshift(n & 0xff); n = Math.floor(n / 256); }
  return Buffer.from([0x80 | b.length, ...b]);
}
const tlv = (tag, body) => Buffer.concat([Buffer.from([tag]), berLen(body.length), body]);
const seq = (...items) => tlv(0x30, Buffer.concat(items));
const octets = (b) => tlv(0x04, Buffer.isBuffer(b) ? b : Buffer.from(b, 'latin1'));
const nul = () => Buffer.from([0x05, 0x00]);
function int(n) {
  const b = [];
  let v = BigInt(n);
  do { b.unshift(Number(v & 0xffn)); v >>= 8n; } while (!(v === 0n && !(b[0] & 0x80)) && !(v === -1n && (b[0] & 0x80)));
  return tlv(0x02, Buffer.from(b));
}
function oid(str) {
  const p = str.split('.').map(Number);
  const out = [40 * p[0] + p[1]];
  for (const n of p.slice(2)) {
    const enc = [n & 0x7f]; let v = Math.floor(n / 128);
    while (v > 0) { enc.unshift(0x80 | (v & 0x7f)); v = Math.floor(v / 128); }
    out.push(...enc);
  }
  return tlv(0x06, Buffer.from(out));
}

/** Parses one TLV at offset. Returns { tag, len, value, end }. */
function readTLV(buf, off = 0) {
  if (off + 2 > buf.length) throw new Error('BER: truncated');
  const tag = buf[off]; let len = buf[off + 1]; let p = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || p + n > buf.length) throw new Error('BER: bad length');
    len = 0; for (let i = 0; i < n; i++) len = len * 256 + buf[p + i];
    p += n;
  }
  if (p + len > buf.length) throw new Error('BER: truncated value');
  return { tag, len, value: buf.subarray(p, p + len), end: p + len };
}
function children(buf) {
  const out = []; let off = 0;
  while (off < buf.length) { const t = readTLV(buf, off); out.push(t); off = t.end; }
  return out;
}
function decInt(v) {
  if (!v.length) return 0;
  let n = BigInt(v[0] & 0x80 ? -1 : 0);
  for (const b of v) n = (n << 8n) | BigInt(b);
  return Number(BigInt.asIntN(64, n));
}
const decUint = (v) => { let n = 0; for (const b of v) n = n * 256 + b; return n; };
function decOid(v) {
  const out = [Math.floor(v[0] / 40), v[0] % 40]; let n = 0;
  for (const b of v.subarray(1)) { n = n * 128 + (b & 0x7f); if (!(b & 0x80)) { out.push(n); n = 0; } }
  return out.join('.');
}

const PDU = { GET: 0xa0, GETNEXT: 0xa1, RESPONSE: 0xa2, SET: 0xa3, TRAPV1: 0xa4, GETBULK: 0xa5, INFORM: 0xa6, TRAP: 0xa7, REPORT: 0xa8 };
const OIDS = {
  sysDescr: '1.3.6.1.2.1.1.1.0',
  usmStatsUnsupportedSecLevels: '1.3.6.1.6.3.15.1.1.1.0', usmStatsNotInTimeWindows: '1.3.6.1.6.3.15.1.1.2.0',
  usmStatsUnknownUserNames: '1.3.6.1.6.3.15.1.1.3.0', usmStatsUnknownEngineIDs: '1.3.6.1.6.3.15.1.1.4.0',
  usmStatsWrongDigests: '1.3.6.1.6.3.15.1.1.5.0', usmStatsDecryptionErrors: '1.3.6.1.6.3.15.1.1.6.0',
  snmpUnknownSecurityModels: '1.3.6.1.6.3.11.2.1.1.0', snmpInvalidMsgs: '1.3.6.1.6.3.11.2.1.2.0',
  snmpUnknownPDUHandlers: '1.3.6.1.6.3.11.2.1.3.0',
};
const OID_NAMES = Object.fromEntries(Object.entries(OIDS).map(([k, v]) => [v, k]));
const ERRORS = ['noError', 'tooBig', 'noSuchName', 'badValue', 'readOnly', 'genErr', 'noAccess', 'wrongType', 'wrongLength',
  'wrongEncoding', 'wrongValue', 'noCreation', 'inconsistentValue', 'resourceUnavailable', 'commitFailed', 'undoFailed',
  'authorizationError', 'notWritable', 'inconsistentName'];

function pdu(type, reqId, varbindOids) {
  const vbs = seq(...varbindOids.map((o) => seq(oid(o), nul())));
  return tlv(type, Buffer.concat([int(reqId), int(0), int(0), vbs]));
}

/** SNMPv1 (version 0) / v2c (version 1) GetRequest. */
function communityGet(version, community, reqId, oids = [OIDS.sysDescr]) {
  return seq(int(version), octets(community), pdu(PDU.GET, reqId, oids));
}

/** SNMPv3 discovery GetRequest: noAuthNoPriv + reportable, USM with empty engine ID/user. */
function v3Discovery(msgId, reqId) {
  const usm = seq(octets(''), int(0), int(0), octets(''), octets(''), octets(''));
  return seq(int(3),
    seq(int(msgId), int(65507), octets(Buffer.from([0x04])), int(3)),
    octets(usm),
    seq(octets(''), octets(''), pdu(PDU.GET, reqId, [])));
}

function decodeValue(t) {
  switch (t.tag) {
    case 0x02: return decInt(t.value);
    case 0x04: { const s = t.value.toString('utf8'); return /^[\x09\x0a\x0d\x20-\x7e]*$/.test(s) ? s : t.value.toString('hex'); }
    case 0x05: return null;
    case 0x06: return decOid(t.value);
    case 0x40: return [...t.value].join('.');
    case 0x41: case 0x42: case 0x43: case 0x46: return decUint(t.value);
    case 0x80: return 'noSuchObject'; case 0x81: return 'noSuchInstance'; case 0x82: return 'endOfMibView';
    default: return t.value.toString('hex');
  }
}

function parsePDU(t) {
  const [rid, es, ei, vbl] = children(t.value);
  const varbinds = children(vbl.value).map((vb) => { const [o, v] = children(vb.value); const id = decOid(o.value); return { oid: id, name: OID_NAMES[id], type: v.tag, value: decodeValue(v) }; });
  const errorStatus = decInt(es.value);
  return { type: t.tag, requestId: decInt(rid.value), errorStatus, error: ERRORS[errorStatus] || `error ${errorStatus}`, errorIndex: decInt(ei.value), varbinds };
}

/** Parses any SNMP message. v1/v2c: { version, community, pdu }; v3: { version, msgId, flags, engine..., pdu? }. */
function parseMessage(buf) {
  const top = readTLV(buf, 0);
  if (top.tag !== 0x30) throw new Error('not a SEQUENCE');
  const parts = children(top.value);
  const version = decInt(parts[0].value);
  if (version === 0 || version === 1) return { version, community: parts[1].value.toString('latin1'), pdu: parsePDU(parts[2]) };
  if (version !== 3) throw new Error(`unknown SNMP version ${version}`);
  const [mid, , flags, model] = children(parts[1].value);
  const r = { version, msgId: decInt(mid.value), flags: flags.value[0], securityModel: decInt(model.value) };
  if (r.securityModel === 3) {
    const [eid, boots, time, user] = children(readTLV(parts[2].value, 0).value);
    r.engineId = Buffer.from(eid.value); r.engineBoots = decInt(boots.value); r.engineTime = decInt(time.value);
    r.userName = user.value.toString('latin1');
  }
  if (parts[3].tag === 0x30) { // plaintext scopedPDU
    const [ceid, cname, p] = children(parts[3].value);
    r.contextEngineId = Buffer.from(ceid.value); r.contextName = cname.value.toString('latin1');
    r.pdu = parsePDU(p);
  }
  return r;
}

// ---------------- engine ID (RFC 3411 SnmpEngineID) ----------------
const ENTERPRISES = { 2: 'IBM', 9: 'Cisco', 11: 'Hewlett-Packard', 43: '3Com', 171: 'D-Link', 311: 'Microsoft', 674: 'Dell',
  789: 'NetApp', 1916: 'Extreme Networks', 1991: 'Brocade/Foundry', 2011: 'Huawei', 2021: 'UCD-SNMP', 2272: 'Nortel/Avaya',
  2636: 'Juniper', 3375: 'F5', 4526: 'Netgear', 4413: 'Broadcom', 5951: 'Citrix NetScaler', 6527: 'Nokia (Alcatel-Lucent)',
  6486: 'Alcatel-Lucent Enterprise', 6876: 'VMware', 8072: 'Net-SNMP', 12356: 'Fortinet', 14179: 'Cisco (Airespace)',
  14823: 'Aruba', 14988: 'MikroTik', 25461: 'Palo Alto Networks', 25506: 'H3C', 30065: 'Arista', 41112: 'Ubiquiti',
  10002: 'Ubiquiti (Frogfoot)', 2620: 'Check Point', 3224: 'Juniper (NetScreen)', 1588: 'Brocade', 4329: 'Siemens', 3902: 'ZTE',
  9148: 'Acme Packet', 7244: 'Quanta', 10876: 'Supermicro', 11129: 'Google', 2352: 'Ericsson (Redback)', 24681: 'QNAP', 6574: 'Synology',
  4115: 'Hirschmann', 21839: 'Ruckus', 25053: 'Ruckus Wireless', 13858: 'Lexmark', 641: 'Lexmark', 1347: 'Kyocera', 1602: 'Canon', 367: 'Ricoh', 253: 'Xerox', 11: 'HP' };

function decodeEngineId(b) {
  const r = { hex: b.toString('hex') };
  if (b.length < 5) { r.format = 'invalid'; return r; }
  const ent = b.readUInt32BE(0);
  r.enterprise = ent & 0x7fffffff; r.enterpriseName = ENTERPRISES[r.enterprise];
  if (!(ent & 0x80000000)) { r.format = 'legacy (RFC 1910)'; r.data = b.subarray(4).toString('hex'); return r; }
  const fmt = b[4]; const d = b.subarray(5);
  r.formatCode = fmt;
  switch (fmt) {
    case 1: r.format = 'IPv4'; if (d.length >= 4) r.address = [...d.subarray(0, 4)].join('.'); break;
    case 2: r.format = 'IPv6'; if (d.length >= 16) r.address = d.subarray(0, 16).toString('hex').match(/.{4}/g).join(':').replace(/(^|:)0{1,3}/g, '$1'); break;
    case 3: r.format = 'MAC'; if (d.length >= 6) r.mac = [...d.subarray(0, 6)].map((x) => x.toString(16).padStart(2, '0')).join(':'); break;
    case 4: r.format = 'text'; r.text = d.toString('utf8'); break;
    case 5: r.format = 'octets'; r.data = d.toString('hex'); break;
    default:
      if (fmt >= 128) {
        r.format = 'enterprise-specific'; r.data = d.toString('hex');
        // Net-SNMP: format 0x80 + 4 random + 4 time bytes (boot-time seconds, little endian on most builds)
        if (r.enterprise === 8072 && fmt === 0x80 && d.length === 8) r.note = 'Net-SNMP random engine ID';
      } else r.format = `reserved (${fmt})`;
  }
  return r;
}

// ---------------- probes ----------------
const port = (target) => target.port || 161;
const uopts = (target, opts) => ({ timeout: opts.timeout || Math.min(target.readTimeout || 2000, 3000), tries: opts.tries || 2 });
const rand31 = () => crypto.randomBytes(4).readUInt32BE(0) & 0x7fffffff;

async function discoverV3(target, opts = {}) {
  const msgId = rand31(); const reqId = rand31();
  const r = await udpExchange(target, port(target), v3Discovery(msgId, reqId), (m) => { const p = parseMessage(m); return p.version === 3 && p.msgId === msgId; }, uopts(target, opts));
  if (!r.data) return r;
  return { msg: parseMessage(r.data), raw: r.data };
}

async function communityProbe(target, version, community, opts = {}) {
  const reqId = rand31();
  const r = await udpExchange(target, port(target), communityGet(version, community, reqId),
    (m) => { const p = parseMessage(m); return p.version === version || p.version === 3 || (p.pdu && p.pdu.requestId === reqId); }, uopts(target, opts));
  if (!r.data) return r;
  return { msg: parseMessage(r.data) };
}

async function detect(target) {
  const r = await discoverV3(target, { tries: 2 });
  if (r.msg) return true;
  if (r.closed) return false;
  const c = await communityProbe(target, 1, crypto.randomBytes(8).toString('hex'), { tries: 1 });
  return !!c.msg;
}

function fmtUptime(s) {
  const d = Math.floor(s / 86400); const h = Math.floor((s % 86400) / 3600); const m = Math.floor((s % 3600) / 60);
  return `${d}d ${h}h ${m}m`;
}

async function analyze(target, opts = {}) {
  const findings = [];
  const add = (severity, category, title, detail) => findings.push({ severity, category, title, detail });
  const details = { v3: null, v1v2c: { randomCommunity: null, status: 'not tested' }, communities: [], notes: [] };
  const out = { service: 'snmp', encrypted: false, protocolList: [], details, findings };
  try {
    // ---- SNMPv3 discovery ----
    const d = await discoverV3(target, opts);
    if (d.closed) { out.error = 'port closed (ICMP port unreachable)'; return out; }
    if (d.msg) {
      const m = d.msg;
      const v3 = { engineId: m.engineId ? decodeEngineId(m.engineId) : null, engineBoots: m.engineBoots, engineTime: m.engineTime,
        reportOid: null, reportName: null };
      if (m.pdu && m.pdu.varbinds.length) { v3.reportOid = m.pdu.varbinds[0].oid; v3.reportName = m.pdu.varbinds[0].name; v3.reportCounter = m.pdu.varbinds[0].value; }
      if (m.pdu) v3.pduType = m.pdu.type === PDU.REPORT ? 'Report' : `0x${m.pdu.type.toString(16)}`;
      if (typeof m.engineTime === 'number' && m.engineTime > 0) {
        v3.uptimeSeconds = m.engineTime; v3.uptime = fmtUptime(m.engineTime);
        v3.lastBootEstimate = new Date(Date.now() - m.engineTime * 1000).toISOString();
      }
      details.v3 = v3;
      out.protocolList.push('SNMPv3');
      const e = v3.engineId || {};
      add('info', 'snmp', 'SNMPv3 supported (USM)',
        'The auth/priv algorithms configured for SNMPv3 users (e.g. SHA/AES vs MD5/DES or noAuthNoPriv) cannot be learned without a valid username; verify that all users require authPriv with SHA-2 and AES.');
      add('low', 'information-disclosure', 'SNMPv3 engine discovery discloses device details without authentication',
        `Engine ID ${e.hex || '?'}${e.enterpriseName ? ` (${e.enterpriseName})` : ''}${e.mac ? `, MAC ${e.mac}` : ''}${e.address ? `, address ${e.address}` : ''}${v3.uptime ? `, uptime ~${v3.uptime}` : ''}, ${m.engineBoots} reboot(s). This is inherent to RFC 3414 discovery.`);
    }

    // ---- SNMPv1 / v2c with a random community ----
    const randomCommunity = `scan-${crypto.randomBytes(8).toString('hex')}`;
    const rc = { v2c: null, v1: null };
    for (const [ver, key] of [[1, 'v2c'], [0, 'v1']]) {
      const r = await communityProbe(target, ver, randomCommunity, { ...opts, tries: 1 });
      rc[key] = r.msg ? { responded: true, pdu: r.msg.pdu ? { type: r.msg.pdu.type, error: r.msg.pdu.error } : null, version: r.msg.version } : { responded: false };
    }
    details.v1v2c.randomCommunity = rc;
    const randomResponded = rc.v1.responded || rc.v2c.responded;
    if (randomResponded) {
      details.v1v2c.status = 'confirmed (agent answered a random community)';
      add('high', 'authentication', 'SNMP agent answers requests with an arbitrary community string',
        'A random community got a response: the agent speaks v1/v2c and may accept any community. All v1/v2c traffic is cleartext.');
    } else {
      details.v1v2c.status = 'inconclusive';
      details.notes.push('SNMPv1/v2c: agents silently drop requests with an unknown community, so silence does not mean v1/v2c is disabled. Supply community strings (snmpCommunities) to test specific ones.');
    }

    // ---- user-supplied communities ----
    const communities = Array.isArray(opts.snmpCommunities) ? opts.snmpCommunities.filter((c) => typeof c === 'string') : [];
    for (const community of communities) {
      const row = { community, v1: false, v2c: false, sysDescr: null };
      for (const [ver, key] of [[1, 'v2c'], [0, 'v1']]) {
        const r = await communityProbe(target, ver, community, { ...opts, tries: opts.tries || 2 });
        if (r.msg && r.msg.version === ver && r.msg.pdu && r.msg.pdu.type === PDU.RESPONSE) {
          const vb = r.msg.pdu.varbinds[0];
          if (r.msg.pdu.errorStatus === 0 || r.msg.pdu.errorStatus === 2) {
            row[key] = true;
            if (vb && typeof vb.value === 'string' && vb.type === 0x04) row.sysDescr = vb.value;
          }
        }
        if (opts.delay) await sleep(opts.delay);
      }
      details.communities.push(row);
      if (row.v1 || row.v2c) {
        const vers = [row.v1 && 'v1', row.v2c && 'v2c'].filter(Boolean).join('/');
        const def = /^(public|private)$/i.test(community);
        add(def ? 'critical' : 'high', 'authentication', `SNMP${vers} community "${community}" accepted${def ? ' (default community)' : ''}`,
          `Read access with a cleartext community string${row.sysDescr ? `; sysDescr: ${row.sysDescr.slice(0, 120)}` : ''}. Write access was not tested.`);
      }
    }
    const v1 = rc.v1.responded || details.communities.some((c) => c.v1);
    const v2 = rc.v2c.responded || details.communities.some((c) => c.v2c);
    if (v1) out.protocolList.push('SNMPv1');
    if (v2) out.protocolList.push('SNMPv2c');
    if (v1 || v2) add('high', 'encryption', 'SNMPv1/v2c enabled: no encryption, community sent in cleartext', 'Disable v1/v2c and use SNMPv3 with authPriv.');

    if (!d.msg && !v1 && !v2) {
      out.error = d.error || 'no response to SNMPv3 discovery or v1/v2c probes (filtered, not SNMP, or v1/v2c-only with an unknown community)';
      return out;
    }
    out.encrypted = !!d.msg && !v1 && !v2;
    if (d.msg) details.notes.push('SNMPv3 can encrypt (privacy) but whether users are configured for authPriv cannot be determined without credentials.');
  } catch (e) { out.error = e.message; }
  return out;
}

module.exports = { detect, analyze, v3Discovery, communityGet, parseMessage, decodeEngineId, readTLV, children,
  ber: { tlv, seq, octets, int, oid, nul, berLen, decInt, decOid }, OIDS, PDU };
