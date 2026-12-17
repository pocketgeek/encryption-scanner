'use strict';
// SMA Speedwire (UDP 9522): inverters, battery inverters, energy meters and the Sunny Home Manager.
// Two requests, neither with a login: the discovery query of SMA's "Speedwire Device Discovery",
// and the request with which clients ask a known address who it is, in the unencrypted protocol
// 0x6065. Meters only send, and a device with Speedwire encryption may not answer the second.
const { udpExchange } = require('../udp');

const HEAD = '534d4100000402a0'; // "SMA\0", then the tag in front of the group
const DISCOVER = Buffer.from(`${HEAD}ffffffff0000002000000000`, 'hex');
const FOUND = Buffer.from(`${HEAD}00000001000200000001`, 'hex');
const PLAIN = Buffer.from(`${HEAD}00000001`, 'hex');
const US = Buffer.from('7d0073636e65', 'hex'); // our own id and serial number, made up
// 9 words, to any device, from us, no error, packet 1, command 0x200 without parameters, end
const WHO = Buffer.concat([PLAIN, Buffer.from('002600106065' + '09a0' + 'ffffffffffff0000', 'hex'), US, Buffer.from('0000' + '00000000' + '0180' + '00020000' + '00'.repeat(12), 'hex')]);

const isFound = (m) => m.subarray(0, FOUND.length).equals(FOUND);
/** An answer in protocol 0x6065 that is whole and not from us (an echo would be). */
const isPlain = (m) => m.length >= 46 && m.subarray(0, 12).equals(PLAIN) && m.readUInt32BE(14) === 0x00106065 && m.length >= 16 + m.readUInt16BE(12) && !m.subarray(28, 34).equals(US);

const ask = async (target, packet, match, tries) => (await udpExchange(target, target.port, packet, match, { tries, timeout: Math.min(target.readTimeout || 1500, 1500) })).data || null;

const detect = async (target) => !!(await ask(target, [DISCOVER, WHO], (m) => isFound(m) || isPlain(m), 4));

async function analyze(target) {
  const res = { service: 'sma', encrypted: false, protocolList: [], details: {}, findings: [], probes: 2 };
  if (await ask(target, WHO, isPlain, 3)) {
    res.protocolList = ['Speedwire'];
    res.findings.push({ severity: 'high', category: 'plaintext', title: 'SMA device answers Speedwire without encryption',
      detail: 'Reading values and changing settings takes a password, but unencrypted Speedwire sends it in a form that anyone who records the traffic can undo, and everything else readable. Switch on Speedwire encryption (in the Sunny Home Manager or Data Manager, when all devices support it), replace default passwords, keep the device on a network of its own, and never forward this port from the internet.' });
    return res;
  }
  if (!(await ask(target, DISCOVER, isFound, 2))) { res.error = 'no SMA Speedwire answer'; return res; }
  res.encrypted = null; res.protocolList = ['Speedwire (discovery)'];
  res.inconclusive = 'An SMA device, which did not answer an unencrypted request: either Speedwire encryption is on, or it is a meter, which sends its readings to the network unencrypted';
  return res;
}

module.exports = { detect, analyze, DISCOVER, WHO, FOUND };
