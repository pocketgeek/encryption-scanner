'use strict';
// L2TP (RFC 2661, UDP 1701) reachable without IPsec. L2TP encrypts nothing itself: a VPN server
// that relies on IPsec should drop these packets when they arrive outside it. Sends the first
// message of a tunnel and, when it is accepted, closes the tunnel again.
const crypto = require('crypto');
const { udpExchange } = require('../udp');

const MSG = { 1: 'SCCRQ', 2: 'SCCRP', 4: 'StopCCN' };
const u16 = (n) => Buffer.from([n >> 8, n & 0xff]);
const avp = (type, value) => Buffer.concat([u16(0x8000 | (6 + value.length)), u16(0), u16(type), value]); // mandatory, IETF
function control(tunnel, ns, nr, avps) {
  const body = Buffer.concat(avps);
  return Buffer.concat([u16(0xc802), u16(12 + body.length), u16(tunnel), u16(0), u16(ns), u16(nr), body]); // control message with length and sequence numbers, version 2
}
const sccrq = (ownId) => control(0, 0, 0, [avp(0, u16(1)), avp(2, Buffer.from([1, 0])), avp(3, Buffer.from([0, 0, 0, 3])), avp(7, Buffer.from('encryption-scanner')), avp(9, u16(ownId)), avp(10, u16(4))]);
const stopccn = (peerId, ownId) => control(peerId, 1, 1, [avp(0, u16(4)), avp(9, u16(ownId)), avp(1, u16(1))]);

/** A control message to our tunnel: { type, hostName, vendor, firmware, tunnelId }, else null. */
function parse(m, ownId) {
  if (m.length < 20 || (m[0] & 0xc8) !== 0xc8 || (m[1] & 0x0f) !== 2 || m.readUInt16BE(2) > m.length || m.readUInt16BE(4) !== ownId) return null;
  const v = {};
  for (let o = 12; o + 6 <= m.readUInt16BE(2);) {
    const len = m.readUInt16BE(o) & 0x3ff;
    if (len < 6 || o + len > m.length) break;
    if (m.readUInt16BE(o + 2) === 0 && !(m[o] & 0x40)) v[m.readUInt16BE(o + 4)] = m.subarray(o + 6, o + len);
    o += len;
  }
  if (!v[0] || v[0].length !== 2 || ![2, 4].includes(v[0].readUInt16BE(0))) return null;
  const text = (b) => (b ? b.toString('latin1').replace(/[^\x20-\x7e]/g, '').slice(0, 64) : null) || null;
  return { type: MSG[v[0].readUInt16BE(0)], hostName: text(v[7]), vendor: text(v[8]), firmware: v[6]?.length === 2 ? `0x${v[6].toString('hex')}` : null, tunnelId: v[9]?.length === 2 ? v[9].readUInt16BE(0) : 0 };
}

async function ask(target) {
  const ownId = crypto.randomInt(1, 65536);
  const r = await udpExchange(target, target.port, sccrq(ownId), (m) => !!parse(m, ownId), { tries: 2,
    followUp: (m) => { const p = parse(m, ownId); return p.type === 'SCCRP' && p.tunnelId ? stopccn(p.tunnelId, ownId) : null; } });
  return r.data ? parse(r.data, ownId) : null;
}

const detect = async (target) => !!(await ask(target));

async function analyze(target) {
  const res = { service: 'l2tp', encrypted: false, protocolList: [], details: {}, findings: [], probes: 1 };
  const r = await ask(target);
  if (!r) { res.error = 'no L2TP answer'; return res; }
  res.protocolList = ['L2TP'];
  res.details = { answer: r.type === 'SCCRP' ? 'tunnel accepted' : 'tunnel refused', hostName: r.hostName, vendor: r.vendor, firmware: r.firmware };
  res.findings.push(r.type === 'SCCRP'
    ? { severity: 'high', category: 'plaintext', title: 'L2TP tunnels accepted without IPsec', detail: 'L2TP has no encryption of its own. The server took up a tunnel that did not arrive through IPsec, so a misconfigured client sends its login and all its traffic readable. Accept UDP 1701 only inside IPsec, or replace L2TP with IKEv2 or WireGuard.' }
    : { severity: 'medium', category: 'plaintext', title: 'L2TP answers outside IPsec', detail: 'The server refused this tunnel, but it does process L2TP messages that did not arrive through IPsec. Accept UDP 1701 only inside IPsec.' });
  return res;
}

module.exports = { detect, analyze, sccrq, stopccn, parse };
