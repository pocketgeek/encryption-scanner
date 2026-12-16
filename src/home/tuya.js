'use strict';
// Tuya smart devices, sold under hundreds of brands (TCP 6668). Commands are encrypted with a key
// per device that only the owner's account knows. A status query without it is answered readable
// by protocol 3.1 and with an encrypted refusal by 3.2 and 3.3; devices with 3.4 and later hang
// up, so those cannot be confirmed.
const { exchange, u32s } = require('../exchange');

function crc32(b) { let c = ~0; for (const x of b) { c ^= x; for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1)); } return ~c >>> 0; }
const head = u32s([0x55aa, 1, 0x0a, 8]); // prefix, sequence number, command DP_QUERY, length of what follows
const REQUEST = Buffer.concat([head, u32s([crc32(head), 0xaa55])]);

/** A frame with a valid checksum: { text }, its content after the return code. */
function parse(b) {
  if (b.length < 28 || b.readUInt32BE(0) !== 0x55aa) return null;
  const len = b.readUInt32BE(12); const end = 16 + len;
  if (len < 12 || len > 4096 || b.length < end || b.readUInt32BE(end - 4) !== 0xaa55 || b.readUInt32BE(end - 8) !== crc32(b.subarray(0, end - 8))) return null;
  return { text: b.subarray(20, end - 8).toString('latin1') };
}
const ask = async (target) => parse(await exchange(target, REQUEST, (b) => !!parse(b) || b.length > 8192));
const detect = async (target) => !!(await ask(target));

async function analyze(target) {
  const res = { service: 'tuya', encrypted: false, protocolList: [], details: {}, findings: [], probes: 1 };
  const r = await ask(target);
  if (!r) { res.error = 'no Tuya answer'; return res; }
  if (/^[\x20-\x7e]{4,}$/.test(r.text)) { // readable: JSON, or an error message
    res.protocolList = ['Tuya 3.1'];
    res.findings.push({ severity: 'medium', category: 'plaintext', title: 'Tuya protocol 3.1: status readable',
      detail: 'The device answers queries readable and without its key; only commands are encrypted. Update the firmware in the vendor\'s app, and keep the device on a network of its own.' });
    return res;
  }
  res.encrypted = true; res.protocolList = ['Tuya 3.2/3.3'];
  res.details = { encryption: 'AES-128-ECB with a fixed key per device, instead of TLS' };
  res.findings.push({ severity: 'low', category: 'feature', title: 'Tuya protocol 3.3 or older',
    detail: 'Traffic is encrypted with one fixed key per device, without session keys: whoever learns the key can also read traffic recorded earlier. Protocol 3.4 and later negotiate a key per connection. Update the firmware in the vendor\'s app.' });
  return res;
}

module.exports = { detect, analyze, parse, crc32, REQUEST };
