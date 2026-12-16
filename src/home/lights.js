'use strict';
// Smart lights with a local protocol that has neither encryption nor a login: LIFX (UDP 56700),
// WiZ (UDP 38899) and Yeelight (TCP 55443, when "LAN control" is switched on). Each is asked one
// question that reads its state; nothing is switched.
const { udpExchange } = require('../udp');
const { exchange } = require('../exchange');

const clean = (v) => (typeof v === 'string' ? v.replace(/[^\x20-\x7e]/g, '').slice(0, 60) : null);
const json = (b) => { try { const j = JSON.parse(b.toString('utf8')); return j && typeof j === 'object' ? j : null; } catch { return null; } };

const SOURCE = 0x656e6373;
/** LIFX header: size, protocol 1024 for all devices at the address, source, target, sequence, packet type. */
function lifxPacket(type) {
  const b = Buffer.alloc(36);
  b.writeUInt16LE(36, 0); b.writeUInt16LE(0x3400, 2); b.writeUInt32LE(SOURCE, 4); b[22] = 1; b.writeUInt16LE(type, 32);
  return b;
}
const lifxReply = (type) => (m) => m.length >= 41 && m.readUInt16LE(0) === m.length && (m.readUInt16LE(2) & 0xfff) === 1024 && m.readUInt16LE(32) === type;

const LIGHTS = {
  lifx: { label: 'LIFX', async ask(target) { // GetService, answered by StateService
    const r = await udpExchange(target, target.port, lifxPacket(2), lifxReply(3), { tries: 2 });
    return r.data ? {} : null;
  } },
  wiz: { label: 'WiZ', async ask(target) {
    const is = (m) => { const j = json(m); return j?.method === 'getSystemConfig' && !!(j.result || j.error); };
    const r = await udpExchange(target, target.port, Buffer.from('{"method":"getSystemConfig","params":{}}'), is, { tries: 2 });
    const c = r.data && (json(r.data).result || {});
    return c && { model: clean(c.moduleName), firmware: clean(c.fwVersion) };
  } },
  yeelight: { label: 'Yeelight', async ask(target) {
    const d = await exchange(target, '{"id":1,"method":"get_prop","params":["power"]}\r\n', (b) => b.includes('\r\n'));
    const j = json(Buffer.from(d.toString('utf8').split('\r\n')[0]));
    return j && j.id === 1 && (Array.isArray(j.result) || j.error) ? {} : null;
  } },
};

function moduleOf(name) {
  const { label, ask } = LIGHTS[name];
  return {
    detect: async (target) => !!(await ask(target)),
    async analyze(target) {
      const res = { service: name, encrypted: false, protocolList: [], details: {}, findings: [], probes: 1 };
      const r = await ask(target);
      if (!r) { res.error = `no ${label} answer`; return res; }
      res.protocolList = [label]; res.details = r;
      res.findings.push({ severity: 'medium', category: 'plaintext', title: `${label} light takes commands from anyone`,
        detail: `The local protocol has neither encryption nor a login: whoever reaches the port can switch the light and change its settings. ${name === 'yeelight' ? 'Switch "LAN control" off in the app if nothing uses it, or keep' : 'Keep'} the light on a network of its own.` });
      return res;
    },
  };
}

module.exports = { moduleOf, lifxPacket };
