'use strict';
// OPC UA binary (TCP 4840): opens a channel and asks for the server's endpoints, which every
// server tells before a login: the security policies and modes it offers, and the logins.
const { dialog } = require('../exchange');

const POLICY = 'http://opcfoundation.org/UA/SecurityPolicy#';
const MODES = { 1: 'None', 2: 'Sign', 3: 'SignAndEncrypt' };
const LOGINS = ['anonymous', 'username', 'certificate', 'token'];
const WEAK = { Basic128Rsa15: 'SHA-1 and RSA PKCS#1 v1.5', Basic256: 'SHA-1' };

// ---- encoding ----
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const str = (s) => (s == null ? u32(0xffffffff) : Buffer.concat([u32(Buffer.byteLength(s)), Buffer.from(s)]));
const node = (id) => Buffer.from([1, 0, id & 0xff, id >> 8]);
const frame = (type, ...parts) => { const body = Buffer.concat(parts); return Buffer.concat([Buffer.from(type, 'latin1'), u32(8 + body.length), body]); };
const requestHeader = (handle) => Buffer.concat([Buffer.from([0, 0]), Buffer.alloc(8), u32(handle), u32(0), str(null), u32(10000), Buffer.from([0, 0, 0])]); // no session token, no additional header

// ---- decoding ----
class Reader {
  constructor(b) { this.b = b; this.o = 0; }
  take(n) { if (n < 0 || this.o + n > this.b.length) throw new Error('truncated'); this.o += n; return this.b.subarray(this.o - n, this.o); }
  u8() { return this.take(1)[0]; }
  u32() { return this.take(4).readUInt32LE(0); }
  i32() { return this.take(4).readInt32LE(0); }
  bytes() { const n = this.i32(); return n < 0 ? null : this.take(n); }
  str() { const b = this.bytes(); return b && b.toString('utf8'); }
  list(fn) { const n = this.i32(); if (n > 1000) throw new Error('too long'); const out = []; for (let i = 0; i < n; i++) out.push(fn()); return out; }
  node() { const t = this.u8(); if (t === 0) return this.u8(); if (t === 1) { this.u8(); return this.take(2).readUInt16LE(0); } throw new Error('node id'); }
  text() { const m = this.u8(); if (m & 1) this.str(); return m & 2 ? this.str() : null; }
  header() { this.take(12); const result = this.u32(); if (this.u8()) throw new Error('diagnostics'); this.list(() => this.str()); this.node(); this.u8(); return result; } // a response header; returns the service result
}
function endpoint(r) {
  const e = { url: r.str() };
  r.str(); r.str(); e.application = r.text(); r.u32(); r.str(); r.str(); r.list(() => r.str()); r.bytes(); // application description, certificate
  const mode = r.u32(); e.mode = MODES[mode] || String(mode); e.policy = (r.str() || '').split('#').pop() || 'None';
  e.logins = r.list(() => { r.str(); const t = r.u32(); r.str(); r.str(); r.str(); return LOGINS[t] || String(t); });
  r.str(); r.u8();
  return e;
}

/** { endpoints: [{ url, application, mode, policy, logins }] }; endpoints is null when the server speaks OPC UA but did not list them. Null when it does not. */
async function ask(target) {
  const host = (target.ip || target.host).includes(':') ? `[${target.ip || target.host}]` : target.hostIsName ? target.host : target.ip || target.host;
  const url = `opc.tcp://${host}:${target.port}`;
  return dialog(target, async (io) => {
    let rest = Buffer.alloc(0);
    const chunk = async (request) => { // one message chunk
      if (request) io.write(request);
      const whole = (b) => { const d = Buffer.concat([rest, b]); return d.length >= 8 && d.length >= d.readUInt32LE(4); };
      if (!whole(Buffer.alloc(0))) rest = Buffer.concat([rest, (await io.read(whole, Math.min(4000, target.readTimeout || 6000))).data]);
      if (!whole(Buffer.alloc(0)) || rest.readUInt32LE(4) < 8) return null;
      const c = rest.subarray(0, rest.readUInt32LE(4)); rest = rest.subarray(c.length);
      return { type: c.toString('latin1', 0, 3), last: c[3] !== 0x43, body: c.subarray(8) };
    };
    const hello = await chunk(frame('HELF', u32(0), u32(65536), u32(65536), u32(1 << 20), u32(0), str(url)));
    if (!hello || !(hello.type === 'ACK' && hello.body.length >= 20) && !(hello.type === 'ERR' && hello.body.length >= 8 && hello.body.readUInt32LE(0) >= 0x80000000)) return null;
    if (hello.type === 'ERR') return { endpoints: null };
    try {
      const opened = await chunk(frame('OPNF', u32(0), str(`${POLICY}None`), str(null), str(null), u32(1), u32(1), node(446), requestHeader(1), u32(0), u32(0), u32(1), str(null), u32(60000)));
      if (opened?.type !== 'OPN') return { endpoints: null };
      let r = new Reader(opened.body);
      r.u32(); r.str(); r.bytes(); r.bytes(); r.u32(); r.u32(); // channel, policy, certificates, sequence
      if (r.node() !== 449 || r.header() >= 0x80000000) return { endpoints: null };
      r.u32(); const channel = r.u32(); const token = r.u32();
      let body = Buffer.alloc(0);
      let c = await chunk(frame('MSGF', u32(channel), u32(token), u32(2), u32(2), node(428), requestHeader(2), str(url), u32(0), u32(0)));
      for (;;) {
        if (c?.type !== 'MSG' || c.body.length < 16 || body.length > 1 << 20) return { endpoints: null };
        body = Buffer.concat([body, c.body.subarray(16)]);
        if (c.last) break;
        c = await chunk(null);
      }
      io.write(frame('CLOF', u32(channel), u32(token), u32(3), u32(3), node(452), requestHeader(3)));
      r = new Reader(body);
      if (r.node() !== 431 || r.header() >= 0x80000000) return { endpoints: null };
      return { endpoints: r.list(() => endpoint(r)) };
    } catch { return { endpoints: null }; }
  });
}

const detect = async (target) => !!(await ask(target));

async function analyze(target) {
  const res = { service: 'opcua', encrypted: false, protocolList: [], details: {}, findings: [], probes: 1 };
  const r = await ask(target);
  if (!r) { res.error = 'no OPC UA answer'; return res; }
  res.protocolList = ['OPC UA'];
  if (!r.endpoints?.length) { res.inconclusive = 'OPC UA answered, but did not list its endpoints, so its security could not be seen'; return res; }
  const eps = r.endpoints;
  res.details = { application: eps[0].application, endpoints: eps.map((e) => ({ security: e.mode === 'None' ? 'None' : `${e.policy}, ${e.mode}`, logins: [...new Set(e.logins)].join(', ') || 'none listed' })) };
  res.encrypted = eps.some((e) => e.mode === 'SignAndEncrypt');
  const none = eps.filter((e) => e.mode === 'None' || e.policy === 'None');
  const add = (severity, title, detail) => res.findings.push({ severity, category: 'protocol', title, detail });
  if (none.length) {
    const anonymous = none.some((e) => e.logins.includes('anonymous'));
    add('high', `OPC UA offers connections without security${anonymous ? ', also without a login' : ''}`, `With the security policy "None", data and commands are neither encrypted nor protected against changes on the way. ${anonymous ? 'The server takes anonymous clients on it. ' : ''}Switch the policy off.`);
  } else if (eps.some((e) => e.logins.includes('anonymous'))) add('medium', 'OPC UA offers anonymous access', 'Clients need no login. What they may do depends on the server\'s access rules.');
  if (eps.some((e) => e.mode === 'Sign')) add('low', 'OPC UA offers signed but unencrypted connections', 'With the mode "Sign" the data is readable on the network. Allow "SignAndEncrypt" only.');
  const weak = [...new Set(eps.map((e) => e.policy))].filter((p) => WEAK[p]);
  if (weak.length) add('medium', `Deprecated OPC UA security ${weak.length > 1 ? 'policies' : 'policy'}: ${weak.join(', ')}`, `${weak.map((p) => `${p} relies on ${WEAK[p]}`).join('; ')}. The OPC Foundation has withdrawn them. Use Basic256Sha256 or the Aes policies.`);
  return res;
}

module.exports = { detect, analyze, Reader, endpoint };
