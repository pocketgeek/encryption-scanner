'use strict';
// TP-Link Kasa and Tapo. Older Kasa devices take commands on port 9999 from anyone, "encrypted"
// with a fixed XOR chain that everybody can undo; newer devices use a protocol of their own over
// HTTP, and name it in the answer to a discovery request on UDP 20002. Both requests only read
// what the device is.
const { udpExchange } = require('../udp');
const { exchange, u32s } = require('../exchange');

const QUERY = '{"system":{"get_sysinfo":{}}}';
const DISCOVER = Buffer.from('020000010000000000000000463cb5d3', 'hex');
function scramble(text) { let key = 171; return Buffer.from([...Buffer.from(text)].map((c) => (key ^= c))); }
function unscramble(b) { let key = 171; return Buffer.from([...b].map((c) => { const p = key ^ c; key = c; return p; })).toString('utf8'); }
const json = (s) => { try { return JSON.parse(s); } catch { return null; } };
const clean = (v) => (typeof v === 'string' ? v.replace(/[^\x20-\x7e]/g, '').slice(0, 60) : null);
const sysinfo = (b) => json(unscramble(b))?.system?.get_sysinfo || null;
const discovery = (b) => { const r = json(b.subarray(16).toString('utf8'))?.result; return r && (r.device_model || r.device_type) ? r : null; };

async function ask(target) {
  if (target.transport === 'udp' && target.port !== 9999) {
    const r = await udpExchange(target, target.port, DISCOVER, (m) => !!discovery(m), { tries: 2 });
    return r.data ? { found: discovery(r.data) } : null;
  }
  if (target.transport === 'udp') {
    const r = await udpExchange(target, target.port, scramble(QUERY), (m) => !!sysinfo(m), { tries: 2 });
    return r.data ? { info: sysinfo(r.data) } : null;
  }
  const d = await exchange(target, Buffer.concat([u32s([QUERY.length]), scramble(QUERY)]), (b) => b.length >= 4 && (b.readUInt32BE(0) > 65536 || b.length >= 4 + b.readUInt32BE(0)));
  const info = d.length > 4 ? sysinfo(d.subarray(4)) : null;
  return info && { info };
}

const detect = async (target) => !!(await ask(target));

async function analyze(target) {
  const res = { service: 'kasa', encrypted: false, protocolList: [], details: {}, findings: [], probes: 1 };
  const r = await ask(target);
  if (!r) { res.error = 'no TP-Link answer'; return res; }
  if (r.found) {
    const s = r.found.mgt_encrypt_schm || {}; const scheme = clean(s.encrypt_type) || clean(r.found.encrypt_info?.sym_schm);
    res.encrypted = !!scheme; res.protocolList = [`TP-Link ${scheme || 'discovery'}`];
    res.details = { model: clean(r.found.device_model), type: clean(r.found.device_type), encryption: scheme, port: Number(s.http_port) || null, https: s.is_support_https === true };
    if (scheme) res.findings.push({ severity: 'low', category: 'feature', title: `TP-Link's own encryption (${scheme}) instead of TLS`,
      detail: 'The device encrypts its local control with keys derived from the TP-Link account. It does not prove its identity with a certificate. Use a long account password.' });
    else res.inconclusive = 'The device answered the discovery, but did not say how it encrypts';
    return res;
  }
  const i = r.info;
  res.protocolList = ['Kasa (XOR)'];
  res.details = { model: clean(i.model), type: clean(i.type || i.mic_type), firmware: clean(i.sw_ver) };
  res.findings.push({ severity: 'medium', category: 'plaintext', title: 'Kasa device takes commands from anyone',
    detail: 'The local protocol has no login, and its "encryption" is a fixed XOR that anyone can undo: whoever reaches the port can switch the device and change its settings. Install firmware that uses the newer protocol if there is any, and keep the device on a network of its own.' });
  if ([i.latitude_i, i.longitude_i, i.latitude, i.longitude].some((x) => Number(x))) res.findings.push({ severity: 'medium', category: 'authentication', title: 'Kasa device tells its location',
    detail: 'The coordinates stored in the device, usually those of the home, are part of what it tells anyone who asks (they are not kept in this report).' });
  return res;
}

module.exports = { detect, analyze, scramble, unscramble };
