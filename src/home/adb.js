'use strict';
// Android debugging over the network (ADB, TCP 5555): Android and Google TVs, Fire TV, streaming
// boxes, phones. Only the greeting is sent. A device that wants a key answers with a challenge,
// which is left unanswered, so nothing shows on its screen; one that greets back is open.
const { exchange } = require('../exchange');

function message(command, arg0, arg1, data) {
  const h = Buffer.alloc(24); h.write(command, 0, 'latin1'); h.writeUInt32LE(arg0, 4); h.writeUInt32LE(arg1, 8); h.writeUInt32LE(data.length, 12);
  h.writeUInt32LE(data.reduce((a, b) => a + b, 0), 16); h.writeUInt32LE((h.readUInt32LE(0) ^ 0xffffffff) >>> 0, 20);
  return Buffer.concat([h, data]);
}
/** The first message: command and data; null when it is none (the last field is the command with its bits flipped). */
function read(b) {
  if (b.length < 24 || ((b.readUInt32LE(0) ^ b.readUInt32LE(20)) >>> 0) !== 0xffffffff) return null;
  return { command: b.toString('latin1', 0, 4), length: b.readUInt32LE(12), data: b.subarray(24) };
}
const HELLO = message('CNXN', 0x01000000, 4096, Buffer.from('host::\0'));

async function ask(target) {
  const b = await exchange(target, HELLO, (d) => d.length >= 24 && (!read(d) || read(d).data.length >= Math.min(read(d).length, 4096)));
  const m = read(b); if (!m || b.subarray(0, HELLO.length).equals(HELLO)) return null; // an echo is no answer
  return { CNXN: { state: 'open', model: (m.data.toString('latin1').match(/ro\.product\.model=([^;\0]*)/) || [])[1]?.replace(/[^\x20-\x7e]/g, '').slice(0, 60) || null }, AUTH: { state: 'key' }, STLS: { state: 'tls' } }[m.command] || null;
}

const detect = async (target) => !!(await ask(target));

async function analyze(target) {
  const res = { service: 'adb', encrypted: false, protocolList: [], details: {}, findings: [], probes: 1 };
  const r = await ask(target);
  if (!r) { res.error = 'no ADB answer'; return res; }
  if (r.state === 'tls') { res.encrypted = true; res.protocolList = ['ADB (TLS)']; res.details = { login: 'paired computers only' }; return res; }
  res.protocolList = ['ADB'];
  res.details = { login: r.state === 'open' ? 'none' : 'a key accepted on the screen', ...(r.model && { model: r.model }) };
  res.findings.push(r.state === 'open'
    ? { severity: 'critical', category: 'authentication', title: 'Android debugging (ADB) open without a key',
      detail: 'Anyone who can reach the port has a shell on the device: they can install apps, read its files and watch its screen. Worms look for this port. Switch off "ADB debugging" or "Network debugging" in the developer options.' }
    : { severity: 'medium', category: 'plaintext', title: 'Android debugging (ADB) reachable on the network',
      detail: 'A new computer has to be accepted on the screen, but then it has full control, and nothing is encrypted. Switch off "ADB debugging" or "Network debugging" in the developer options when it is not used.' });
  return res;
}

module.exports = { detect, analyze, message, read, HELLO };
