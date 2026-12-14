'use strict';
// Fake BMC (IPMI v2.0 LAN interface) for offline tests. Strictly validates framing and
// checksums; answers ASF ping, Get Channel Auth Capabilities and RMCP+ Open Session.
// cfg: { pong: true, oemIana: 674, authTypes: 0x14 (bitmask), status: 0x04 (byte 3), ext: 0x03,
//        v2bit: true (understands the IPMI 2.0 extended-data bit; false -> CC 0xCC),
//        suites: [3, 17] accepted cipher suite ids, kgNonDefault: false }
const dgram = require('dgram');

const SUITES = { 0: [0, 0, 0], 1: [1, 0, 0], 2: [1, 1, 0], 3: [1, 1, 1], 4: [1, 1, 2], 5: [1, 1, 3], 6: [2, 0, 0],
  7: [2, 2, 0], 8: [2, 2, 1], 9: [2, 2, 2], 10: [2, 2, 3], 11: [2, 3, 0], 12: [2, 3, 1], 13: [2, 3, 2], 14: [2, 3, 3],
  15: [3, 0, 0], 16: [3, 4, 0], 17: [3, 4, 1] };
const sum = (b) => b.reduce((a, x) => a + x, 0) & 0xff;

function createBMC(cfg = {}, type = 'udp4') {
  const sock = dgram.createSocket(type);
  sock.log = [];
  sock.on('message', (m, rinfo) => {
    const reply = (b) => sock.send(b, rinfo.port, rinfo.address);
    if (m.length < 4 || m[0] !== 0x06 || m[2] !== 0xff) { sock.log.push('bad rmcp'); return; }
    if (m[3] === 0x06) { // ASF
      if (m.length < 12 || m.readUInt32BE(4) !== 4542 || m[8] !== 0x80) { sock.log.push('bad asf'); return; }
      sock.log.push('ping');
      if (cfg.pong === false) return;
      const d = Buffer.alloc(16); d.writeUInt32BE(cfg.oemIana || 0, 0); d[8] = 0x81; d[9] = 0x80;
      reply(Buffer.concat([Buffer.from([6, 0, 0xff, 6, 0, 0, 0x11, 0xbe, 0x40, m[9], 0, 16]), d]));
      return;
    }
    if (m[3] !== 0x07) return;
    const at = m[4];
    if (at === 0x00) { // IPMI 1.5 session-less
      if (m.readUInt32LE(5) !== 0 || m.readUInt32LE(9) !== 0) { sock.log.push('bad session'); return; }
      const len = m[13]; const msg = m.subarray(14, 14 + len);
      if (msg.length !== len || len < 7) { sock.log.push('bad len'); return; }
      if (sum(msg.subarray(0, 3)) !== 0 || sum(msg.subarray(3)) !== 0) { sock.log.push('bad checksum'); return; }
      const netFn = msg[1] >> 2; const cmd = msg[5]; const seqLun = msg[4];
      if (netFn !== 0x06 || cmd !== 0x38 || len !== 9) { sock.log.push(`unsupported ${netFn}/${cmd}`); return; }
      const chan = msg[6]; const priv = msg[7];
      sock.log.push(`authcaps v2=${!!(chan & 0x80)} priv=${priv}`);
      let cc = 0; let data = [];
      if ((chan & 0x80) && cfg.v2bit === false) cc = 0xcc;
      else {
        const v2 = !!(chan & 0x80);
        const a = (cfg.authTypes ?? 0x14) | (v2 && (cfg.ext ?? 3) & 2 ? 0x80 : 0);
        const st = (cfg.status ?? 0x04) | (cfg.kgNonDefault ? 0x20 : 0);
        data = [0x01, a, st, v2 ? (cfg.ext ?? 3) : 0, 0xa2, 0x02, 0x00, 0x00];
      }
      const h = [0x81, 0x07 << 2]; const body = [0x20, seqLun, 0x38, cc, ...data];
      const out = Buffer.from([...h, (0x100 - sum(h)) & 0xff, ...body, (0x100 - sum(body)) & 0xff]);
      reply(Buffer.concat([Buffer.from([6, 0, 0xff, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, out.length]), out]));
      return;
    }
    if (at === 0x06) { // RMCP+
      const pt = m[5] & 0x3f;
      if (pt !== 0x10 || m.readUInt32LE(6) !== 0 || m.readUInt32LE(10) !== 0) { sock.log.push('bad rmcp+'); return; }
      const len = m.readUInt16LE(14); const p = m.subarray(16, 16 + len);
      if (len !== 32 || p.length !== 32) { sock.log.push('bad open len'); return; }
      const okAlg = (o, type) => p[o] === type && p[o + 3] === 8;
      const tag = p[0]; const csid = p.readUInt32LE(4);
      let status = 0;
      if (!okAlg(8, 0) || !okAlg(16, 1) || !okAlg(24, 2)) status = 0x12;
      const prop = [p[12], p[20], p[28]];
      const match = Object.entries(SUITES).find(([id, s]) => (cfg.suites || []).includes(+id) && s.every((x, i) => x === prop[i]));
      if (!status && !match) status = 0x11;
      if (status && cfg.badStatus) status = cfg.badStatus;
      sock.log.push(`open ${prop.join(',')} -> ${status}`);
      const pay = status ? Buffer.alloc(8) : Buffer.alloc(36);
      pay[0] = tag; pay[1] = status; pay.writeUInt32LE(csid, 4);
      if (!status) {
        pay[2] = 4; pay.writeUInt32LE(0x1000 + sock.log.length, 8);
        [0, 1, 2].forEach((t, i) => { pay[12 + 8 * i] = t; pay[15 + 8 * i] = 8; pay[16 + 8 * i] = prop[i]; });
      }
      const l = Buffer.alloc(2); l.writeUInt16LE(pay.length);
      reply(Buffer.concat([Buffer.from([6, 0, 0xff, 7, 0x06, 0x11, 0, 0, 0, 0, 0, 0, 0, 0]), l, pay]));
    }
  });
  return sock;
}

module.exports = { createBMC };

if (require.main === module) {
  const cfg = JSON.parse(process.argv[2] || '{}');
  const s = createBMC(cfg);
  s.bind(cfg.port || 6230, '127.0.0.1', () => console.log(`fake BMC on udp ${s.address().port}`));
}
