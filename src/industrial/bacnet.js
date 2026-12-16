'use strict';
// BACnet/IP (UDP 47808), building control: reads the vendor and model name of the device that
// answers (ReadProperty on the wildcard device object). Nothing is written.
const { udpExchange } = require('../udp');

const request = (property) => Buffer.from([0x81, 0x0a, 0, 0x11, 1, 4, 0, 5, 1, 0x0c, 0x0c, 2, 0x3f, 0xff, 0xff, 0x19, property]);
const isReply = (m) => m.length >= 9 && m[0] === 0x81 && (m[1] === 0x0a || m[1] === 0x0b) && m.readUInt16BE(2) === m.length && m[4] === 1 && [0x30, 0x50, 0x60, 0x70].includes(m[6] & 0xf0); // answer, error, reject, abort

/** The character string in an answer: opening tag 3, application tag 7 with extended length, character set, text. */
function text(m) {
  if ((m[6] & 0xf0) !== 0x30) return null;
  const i = m.indexOf(Buffer.from([0x3e, 0x75]));
  return i < 0 || i + 4 > m.length ? null : m.subarray(i + 4, i + 3 + m[i + 2]).toString('utf8').replace(/[^\x20-\x7e]/g, '').trim() || null;
}

const ask = async (target, property) => (await udpExchange(target, target.port, request(property), isReply, { tries: 2 })).data || null;
const detect = async (target) => !!(await ask(target, 0x4b)); // object identifier

async function analyze(target) {
  const res = { service: 'bacnet', encrypted: false, protocolList: [], details: {}, findings: [], probes: 2 };
  const vendor = await ask(target, 0x79);
  if (!vendor) { res.error = 'no BACnet answer'; return res; }
  const model = await ask(target, 0x46);
  res.protocolList = ['BACnet/IP'];
  res.details = { vendor: text(vendor), model: model && text(model) };
  res.findings.push({ severity: 'high', category: 'plaintext', title: 'BACnet reachable',
    detail: `${[res.details.vendor, res.details.model].filter(Boolean).join(' ')}${res.details.vendor || res.details.model ? ' answered. ' : ''}BACnet/IP has neither encryption nor a login: anyone who can reach the port can read the building controls and usually change them. Keep it on a separate network, or use BACnet/SC.` });
  return res;
}

module.exports = { detect, analyze, text, isReply };
