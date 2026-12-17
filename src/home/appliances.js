'use strict';
// Appliances and TVs with a protocol of their own. Each is asked one thing that shows what it is,
// in the way the maker's app looks for it: nothing is switched, paired or logged in to.
//   TCP: Smarter coffee machines and kettles (2081), Sony TVs with "Simple IP control" (20060)
//   UDP: JURA coffee machines (51515), Xiaomi miIO (54321: vacuums, purifiers, cookers, kettles),
//        Midea (6445: air conditioners under many brands), Gree (7000: the same)
const crypto = require('crypto');
const { udpExchange } = require('../udp');
const { exchange } = require('../exchange');

const clean = (v) => (typeof v === 'string' ? v.replace(/[^\x20-\x7e]/g, '').trim().slice(0, 60) : '') || null;
const ask = async (target, packet, is) => (await udpExchange(target, target.port, packet, is, { tries: 2 })).data || null;

/** Key that every Gree unit uses until a client has asked it for its own, which it gives to anyone. */
const GREE_KEY = 'a3K8Bx%2r8Y7#xDh';
function greeInfo(m) {
  let j; try { j = JSON.parse(m.toString('utf8')); } catch { return null; }
  if (j?.t !== 'pack' || typeof j.pack !== 'string') return null;
  try {
    const d = crypto.createDecipheriv('aes-128-ecb', GREE_KEY, null);
    const p = JSON.parse(Buffer.concat([d.update(Buffer.from(j.pack, 'base64')), d.final()]).toString('utf8'));
    return p.t === 'dev' ? { brand: clean(p.brand), version: clean(p.ver) } : null;
  } catch { return null; }
}

const MIIO_HELLO = Buffer.from(`21310020${'ff'.repeat(28)}`, 'hex');
const MIDEA_HELLO = Buffer.from(`5a5a011148009200${'00'.repeat(32)}7f75bd6b3e4f8b762e849c6e578d6590036e9d4342a50f1f569eb8ec918e92e5`, 'hex');
const JURA_SCAN = Buffer.from('0010a5f3000000000000000000000000', 'hex');

const KETTLE = { 1: 'iKettle 2.0', 2: 'Smarter Coffee' };
const open = (severity, title, detail) => ({ severity, category: 'authentication', title, detail });
const apart = 'Keep it on a network of its own.';

const APPLIANCES = {
  smarter: { label: 'Smarter', async ask(target) { // device info: 0x64, answered by 0x65, kind, version; 0x7e ends each message
    const d = await exchange(target, Buffer.from([0x64, 0x7e]), (b) => b.length >= 4 && /\x65[\x01\x02][^]\x7e/.test(b.toString('latin1')));
    const m = d.toString('latin1').match(/\x65([\x01\x02])([^])\x7e/);
    if (!m) return null;
    const model = KETTLE[m[1].charCodeAt(0)];
    return { protocol: 'Smarter', details: { model, firmware: String(m[2].charCodeAt(0)) }, findings: [open('high', `Anyone can switch on the ${model}`,
      'The protocol has neither encryption nor a login: anyone who can reach this appliance can make it heat, also with nobody there or no water in it. Unplug it when it is not used, and keep it on a network of its own.')] };
  } },
  bravia: { label: 'Sony Simple IP control', async ask(target) { // asks for the power state (E: enquiry); the answer (A) has the same 24-byte form
    const d = await exchange(target, '*SEPOWR################\n', (b) => b.length >= 24);
    return /^\*SAPOWR[\dFN]{16}\n/.test(d.toString('latin1')) ? { protocol: 'Sony Simple IP control', details: {}, findings: [open('medium', 'Sony TV takes commands from anyone',
      `"Simple IP control" has neither encryption nor a login: anyone who can reach the port can use it as a remote control. Switch it off in the TV's network settings if nothing uses it. ${apart}`)] } : null;
  } },
  jura: { label: 'JURA coffee machine', async ask(target) { // the answer also holds its name and serial number: not kept
    const d = await ask(target, JURA_SCAN, (m) => m.length >= 110 && (m.readUInt16BE(2) & 0xfff) === 0x5f3 && m.readUInt16BE(0) >= 110);
    return d && { protocol: 'JURA', details: { model: clean(d.toString('latin1', 52, 68)), firmware: clean(d.toString('latin1', 4, 20)) }, findings: [{ severity: 'medium', category: 'plaintext', title: 'JURA coffee machine without real encryption',
      detail: `Its commands are only scrambled, in a way that is publicly known, so the PIN and the key of a paired phone can be read on the network. A new phone has to be accepted on the machine. It also gives its name and serial number to anyone. ${apart}` }] };
  } },
  miio: { label: 'Xiaomi miIO', async ask(target) { // hello: 32 bytes; where later packets have a checksum, a device that is not set up puts its token
    const d = await ask(target, MIIO_HELLO, (m) => m.length === 32 && m.readUInt32BE(0) === 0x21310020 && !m.equals(MIIO_HELLO));
    if (!d) return null;
    const shown = !/^(00|ff)+$/.test(d.toString('hex', 16));
    return { protocol: 'miIO (AES)', encrypted: true, details: { encryption: 'AES-128-CBC, with a token that is also the login', token: shown ? 'given to anyone' : 'kept' }, findings: shown ? [open('high', 'Xiaomi device gives its token to anyone',
      `The token is the key to everything the device can do, and it sends it to whoever asks. Devices do this until they are set up, and old firmware keeps doing it. Finish the setup in the app, update the firmware, and scan again. ${apart}`)] : [] };
  } },
  midea: { label: 'Midea', async ask(target) {
    const generation = (m) => (m.length > 60 && m.readUInt16BE(0) === 0x5a5a && m.readUInt16LE(4) === m.length ? 2
      : m.length > 68 && m.readUInt16BE(0) === 0x8370 && m.readUInt16BE(8) === 0x5a5a ? 3 : /^<\?xml|^<msg/.test(m.toString('latin1', 0, 8)) && /<device\b/.test(m.toString('latin1')) ? 1 : 0);
    const d = await ask(target, MIDEA_HELLO, (m) => !m.equals(MIDEA_HELLO) && generation(m) > 0);
    if (!d) return null;
    const v = generation(d);
    if (v === 3) return { protocol: 'Midea 3 (AES)', encrypted: true, details: { protocol: '3', encryption: 'AES, with a key of its own from the maker\'s cloud' }, findings: [] };
    return { protocol: `Midea ${v}`, details: { protocol: String(v) }, findings: [open('medium', 'Midea appliance takes commands from anyone',
      `Midea makes air conditioners and other appliances for many brands. This one has the old protocol (${v}), whose key is the same in all of them and publicly known: anyone who can reach it can control it. ${apart}`)] };
  } },
  gree: { label: 'Gree air conditioner', async ask(target) {
    const d = await ask(target, Buffer.from('{"t":"scan"}'), (m) => !!greeInfo(m));
    return d && { protocol: 'Gree', details: greeInfo(d), findings: [open('medium', 'Gree air conditioner takes commands from anyone',
      `Gree makes air conditioners for many brands. Its commands are encrypted, but the unit gives the key to anyone who asks, protected only by one that is the same in all units and publicly known. ${apart}`)] };
  } },
};

function moduleOf(name) {
  const { label, ask: question } = APPLIANCES[name];
  return {
    detect: async (target) => !!(await question(target)),
    async analyze(target) {
      const res = { service: name, encrypted: false, protocolList: [], details: {}, findings: [], probes: 1 };
      const r = await question(target);
      if (!r) { res.error = `no ${label} answer`; return res; }
      return { ...res, encrypted: !!r.encrypted, protocolList: [r.protocol], details: r.details, findings: r.findings };
    },
  };
}

module.exports = { moduleOf, MIIO_HELLO, MIDEA_HELLO, JURA_SCAN, GREE_KEY };
