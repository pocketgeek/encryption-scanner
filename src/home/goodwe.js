'use strict';
// GoodWe inverters (UDP 8899 of their Wi-Fi or LAN module). The protocol has no login and no
// encryption. Each family answers one of three requests for its identification: AA55 (older
// models, and most others too), or Modbus RTU in UDP with the unit number of the family. They only
// read. The answer holds the serial number, which is not kept.
const { udpExchange } = require('../udp');

const clean = (b) => b.toString('latin1').replace(/[^\x20-\x7e]/g, '').trim() || null;
const sum = (b) => b.reduce((a, x) => a + x, 0) & 0xffff;
function crc16(b) {
  let c = 0xffff;
  for (const x of b) { c ^= x; for (let i = 0; i < 8; i++) c = c & 1 ? (c >> 1) ^ 0xa001 : c >> 1; }
  return c;
}
function read(unit, register, count) {
  const b = Buffer.alloc(8); b[0] = unit; b[1] = 3; b.writeUInt16BE(register, 2); b.writeUInt16BE(count, 4); b.writeUInt16LE(crc16(b.subarray(0, 6)), 6);
  return b;
}
const REQUESTS = [Buffer.from('aa55c07f0102000241', 'hex'), read(0xf7, 35000, 33), read(0x7f, 30001, 40)];

/** What an answer says, or null when it is not one: both kinds start with AA55 and end with a checksum. */
function parse(m) {
  if (m.length < 7 || m.readUInt16BE(0) !== 0xaa55) return null;
  if (m.readUInt32BE(2) === 0x7fc00182) { // identification, from the inverter to us
    const end = 7 + m[6]; if (m.length !== end + 2 || sum(m.subarray(0, end)) !== m.readUInt16BE(end)) return null;
    return { protocol: 'GoodWe (AA55)', firmware: clean(m.subarray(7, 12)), model: clean(m.subarray(12, 22)) };
  }
  if (m[2] !== 0xf7 && m[2] !== 0x7f) return null;
  const end = m[3] === 3 ? 5 + m[4] : m[3] === 0x83 ? 5 : 0; // the values, or the number of an error
  if (!end || m.length < end + 2 || crc16(m.subarray(2, end)) !== m.readUInt16LE(end)) return null;
  return { protocol: 'GoodWe (Modbus RTU)', model: m[3] === 3 && end >= 37 ? clean(m.subarray(27, 37)) : null };
}

const ask = async (target, packet, tries) => {
  const { data } = await udpExchange(target, target.port, packet, (m) => !!parse(m), { tries, timeout: Math.min(target.readTimeout || 1500, 1500) });
  return data ? parse(data) : null;
};

const detect = async (target) => !!(await ask(target, REQUESTS, 4)); // one after the other, and the first once more

async function analyze(target) {
  const res = { service: 'goodwe', encrypted: false, protocolList: [], details: {}, findings: [], probes: 0 };
  for (const request of REQUESTS) {
    res.probes++;
    const r = await ask(target, request, 2);
    if (!r) continue;
    if (!res.protocolList.includes(r.protocol)) res.protocolList.push(r.protocol);
    res.details = { model: r.model || null, firmware: res.details.firmware || r.firmware || null };
    if (r.model) break;
  }
  if (!res.protocolList.length) { res.error = 'no GoodWe answer'; return res; }
  res.findings.push({ severity: 'high', category: 'plaintext', title: 'GoodWe inverter takes commands from anyone',
    detail: 'The local protocol has neither encryption nor a login: whoever reaches the port can read the inverter, and change settings such as the operating mode, the feed-in limit and how far the battery is discharged. Keep the inverter on a network of its own, and never forward this port from the internet.' });
  return res;
}

module.exports = { detect, analyze, parse, crc16, sum, REQUESTS };
