'use strict';
// KNXnet/IP (UDP 3671), the network side of KNX building control: the gateway describes itself,
// and says in the answer to an extended search which of its services require KNX IP Secure.
// No tunnel is opened, so nothing is sent to the KNX bus.
const { udpExchange } = require('../udp');

const HERE = [8, 1, 0, 0, 0, 0, 0, 0]; // answer to wherever this comes from
const packet = (type, body) => Buffer.from([6, 0x10, type >> 8, type & 0xff, 0, 6 + body.length, ...body]);
const DESCRIBE = packet(0x0203, HERE);
const SEARCH = packet(0x020b, [...HERE, 6, 0x84, 1, 2, 6, 0]); // asks for: device information, services, secured services
const TUNNELLING = 4; const ROUTING = 5; const SECURITY = 9;

/** The description blocks of an answer, by type; null when it is not that answer. */
function blocks(m, type) {
  if (m.length < 8 || m[0] !== 6 || m[1] !== 0x10 || m.readUInt16BE(2) !== type || m.readUInt16BE(4) !== m.length) return null;
  const out = {};
  for (let o = type === 0x020c ? 6 + m[6] : 6; o + 2 <= m.length && m[o] >= 2; o += m[o]) out[m[o + 1]] = m.subarray(o + 2, o + m[o]);
  return out;
}
const families = (b) => new Set(b ? [...b].filter((_, i) => i % 2 === 0) : []);

async function detect(target) { return !!(await udpExchange(target, target.port, DESCRIBE, (m) => !!blocks(m, 0x0204), { tries: 2 })).data; }

async function analyze(target) {
  const res = { service: 'knx', encrypted: false, protocolList: [], details: {}, findings: [], probes: 2 };
  const d = (await udpExchange(target, target.port, DESCRIBE, (m) => !!blocks(m, 0x0204), { tries: 2 })).data;
  if (!d) { res.error = 'no KNX answer'; return res; }
  const about = blocks(d, 0x0204); const has = families(about[2]);
  const name = about[1]?.length >= 52 ? about[1].subarray(22, 52).toString('latin1').replace(/\0[\s\S]*$/, '').replace(/[^\x20-\x7e]/g, '').trim() : '';
  res.protocolList = ['KNXnet/IP'];
  res.details = { name: name || null, tunnelling: has.has(TUNNELLING) ? 'yes' : 'no', routing: has.has(ROUTING) ? 'yes' : 'no' };
  const ways = [has.has(TUNNELLING) && [TUNNELLING, 'tunnelling'], has.has(ROUTING) && [ROUTING, 'routing']].filter(Boolean);
  let secured = new Set();
  if (has.has(SECURITY)) {
    const s = (await udpExchange(target, target.port, SEARCH, (m) => !!blocks(m, 0x020c), { tries: 2 })).data;
    if (!s) { res.inconclusive = 'The gateway supports KNX IP Secure, but did not say whether it requires it'; return res; }
    secured = families(blocks(s, 0x020c)[6]);
  }
  res.details.secure = !has.has(SECURITY) ? 'not supported' : ways.filter(([id]) => secured.has(id)).map(([, n]) => n).join(', ') || 'supported, not required';
  const unprotected = ways.filter(([id]) => !secured.has(id)).map(([, n]) => n);
  if (ways.length && !unprotected.length) { res.encrypted = true; res.protocolList = ['KNX IP Secure']; return res; }
  res.findings.push({ severity: unprotected.length ? 'high' : 'low', category: 'plaintext', title: unprotected.length ? 'KNX gateway without KNX IP Secure' : 'KNX device reachable',
    detail: unprotected.length ? `${name ? `"${name}" accepts` : 'The gateway accepts'} KNX ${unprotected.join(' and ')} without encryption or a login: anyone who can reach the port can read and control the building's lights, heating, blinds and whatever else is on the bus. Require KNX IP Secure, or keep the gateway on a network of its own, and never forward this port from the internet.`
      : 'It describes itself to anyone, but offers no access to the KNX bus.' });
  return res;
}

module.exports = { detect, analyze, blocks, DESCRIBE, SEARCH };
