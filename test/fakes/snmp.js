'use strict';
// Fake SNMP agent for offline tests (own minimal BER code, independent of src/snmp).
// cfg: { v3: true, engineId: Buffer, boots: 7, time: 3600, communities: { public: 'ro' },
//        v1: true, v2c: true, anyCommunity: false, sysDescr: 'Linux fake 6.0' }
const dgram = require('dgram');

const len = (n) => (n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]));
const T = (tag, ...b) => { const v = Buffer.concat(b); return Buffer.concat([Buffer.from([tag]), len(v.length), v]); };
const INT = (n) => { const b = Buffer.alloc(4); b.writeInt32BE(n); let i = 0; while (i < 3 && ((b[i] === 0 && !(b[i + 1] & 0x80)) || (b[i] === 0xff && (b[i + 1] & 0x80)))) i++; return T(0x02, b.subarray(i)); };
const OCT = (s) => T(0x04, Buffer.isBuffer(s) ? s : Buffer.from(s));
// pre-encoded OIDs
const OID_UNKNOWN_ENGINE = Buffer.from('060a2b060106030f01010400', 'hex');
const OID_SYSDESCR = Buffer.from('06082b06010201010100', 'hex');

function parse(buf, off = 0) {
  const tag = buf[off]; let l = buf[off + 1]; let p = off + 2;
  if (l & 0x80) { const n = l & 0x7f; l = 0; for (let i = 0; i < n; i++) l = l * 256 + buf[p + i]; p += n; }
  if (p + l > buf.length) throw new Error('truncated');
  return { tag, v: buf.subarray(p, p + l), end: p + l, raw: buf.subarray(off, p + l) };
}
const kids = (b) => { const o = []; let i = 0; while (i < b.length) { const t = parse(b, i); o.push(t); i = t.end; } return o; };
const num = (v) => { let n = v[0] & 0x80 ? -1 : 0; for (const x of v) n = n * 256 + x; return n; };

function createAgent(cfg = {}, type = 'udp4') {
  const engineId = cfg.engineId || Buffer.from('80001f8880' + 'a1b2c3d4e5f60708', 'hex');
  const sock = dgram.createSocket(type);
  sock.log = [];
  sock.on('message', (m, rinfo) => {
    try {
      const top = parse(m); if (top.tag !== 0x30 || top.end !== m.length) throw new Error('bad top');
      const parts = kids(top.v); const ver = num(parts[0].v);
      if (ver === 3) {
        if (cfg.v3 === false) return;
        const [mid, maxs, flags, model] = kids(parts[1].v);
        if (num(model.v) !== 3 || flags.v.length !== 1 || num(maxs.v) < 484) throw new Error('bad header');
        const usm = kids(parse(parts[2].v).v);
        if (usm.length !== 6) throw new Error('bad usm');
        const [, , pdu] = kids(parts[3].v);
        const reqId = kids(pdu.v)[0];
        sock.log.push(`v3 flags=${flags.v[0]} eid=${usm[0].v.toString('hex')}`);
        if (usm[0].v.length && usm[0].v.equals(engineId)) return; // would need a user; drop
        if (!(flags.v[0] & 0x04)) return; // not reportable
        const usmOut = T(0x30, OCT(engineId), INT(cfg.boots ?? 7), INT(cfg.time ?? 3600), OCT(''), OCT(''), OCT(''));
        const vb = T(0x30, T(0x30, OID_UNKNOWN_ENGINE, T(0x41, Buffer.from([0x05]))));
        const report = T(0xa8, reqId.raw, INT(0), INT(0), vb);
        const out = T(0x30, INT(3), T(0x30, mid.raw, INT(65507), OCT(Buffer.from([0])), INT(3)), OCT(usmOut), T(0x30, OCT(engineId), OCT(''), report));
        sock.send(out, rinfo.port, rinfo.address);
        return;
      }
      if (ver !== 0 && ver !== 1) return;
      const community = parts[1].v.toString('latin1'); const pdu = parts[2];
      sock.log.push(`v${ver === 0 ? '1' : '2c'} ${community}`);
      if ((ver === 0 && cfg.v1 === false) || (ver === 1 && cfg.v2c === false)) return;
      const known = cfg.communities && cfg.communities[community];
      if (!known && !cfg.anyCommunity) return; // RFC 3584: unknown community -> silently dropped
      if (pdu.tag !== 0xa0) return;
      const [rid, , , vbl] = kids(pdu.v);
      const vb = kids(vbl.v)[0]; const o = kids(vb.v)[0];
      const val = o.raw.equals(OID_SYSDESCR) ? OCT(cfg.sysDescr || 'Linux fake 6.0') : (ver === 1 ? Buffer.from([0x81, 0]) : null);
      const pduOut = val ? T(0xa2, rid.raw, INT(0), INT(0), T(0x30, T(0x30, o.raw, val))) : T(0xa2, rid.raw, INT(2), INT(1), vbl.raw);
      sock.send(T(0x30, INT(ver), OCT(community), pduOut), rinfo.port, rinfo.address);
    } catch (e) { sock.log.push(`bad: ${e.message}`); }
  });
  return sock;
}

module.exports = { createAgent };

if (require.main === module) {
  const cfg = JSON.parse(process.argv[2] || '{}');
  const s = createAgent(cfg);
  s.bind(cfg.port || 1161, '127.0.0.1', () => console.log(`fake SNMP agent on udp ${s.address().port}`));
}
