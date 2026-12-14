'use strict';
// Fake RFB server for offline tests. Follows RFC 6143 + Tight + VeNCrypt 0.2 framing.
// cfg: { version: '003.008', types: [..] (3.7+), type33: n (3.3), reason: 'text' (refuse),
//        tight: { tunnels: [{code,vendor,name}], auth: [{code,vendor,name}] },
//        vencrypt: { version: [0,2], subtypes: [..] }, tlsBackend: port (relay to TLS server) }
const net = require('net');

const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
const cap = (c) => { const b = Buffer.alloc(16); b.writeUInt32BE(c.code); b.write((c.vendor || 'STDV').padEnd(4).slice(0, 4), 4, 'latin1'); b.write((c.name || '').padEnd(8).slice(0, 8), 8, 'latin1'); return b; };

function createServer(cfg) {
  const log = [];
  const server = net.createServer((sock) => {
    let buf = Buffer.alloc(0); let waiting = null;
    const pump = () => { if (waiting && buf.length >= waiting.n) { const w = waiting; waiting = null; const d = buf.subarray(0, w.n); buf = buf.subarray(w.n); w.res(d); } };
    const onData = (d) => { buf = Buffer.concat([buf, d]); pump(); };
    sock.on('data', onData);
    sock.on('error', () => {});
    sock.on('close', () => { if (waiting) waiting.res(null); });
    const take = (n) => new Promise((res) => { waiting = { n, res }; pump(); });
    const relay = () => {
      sock.removeListener('data', onData);
      const up = net.connect(cfg.tlsBackend, '127.0.0.1');
      up.on('error', () => sock.destroy()); sock.on('close', () => up.destroy());
      if (buf.length) up.write(buf);
      sock.pipe(up); up.pipe(sock);
      log.push('relay');
    };
    (async () => {
      sock.write(`RFB ${cfg.version || '003.008'}\n`);
      const cv = await take(12); if (!cv) return;
      const m = /^RFB 003\.00([378])\n$/.exec(cv.toString('latin1'));
      if (!m) { sock.destroy(); return; }
      const minor = +m[1]; log.push(`client ${minor}`);
      if (cfg.reason) {
        const r = Buffer.from(cfg.reason);
        sock.end(Buffer.concat([minor === 3 ? u32(0) : Buffer.from([0]), u32(r.length), r])); return;
      }
      if (minor === 3) {
        const t = cfg.type33 ?? (cfg.types || [2])[0];
        sock.write(u32(t));
        if (t === 2) sock.write(Buffer.alloc(16, 0xaa));
        return;
      }
      const types = cfg.types || [2];
      sock.write(Buffer.concat([Buffer.from([types.length]), Buffer.from(types)]));
      const ch = await take(1); if (!ch) return;
      const t = ch[0]; log.push(`type ${t}`);
      if (!types.includes(t)) { sock.destroy(); return; }
      if (t === 1) { if (minor === 8) sock.write(u32(0)); return; }
      if (t === 2) { sock.write(Buffer.alloc(16, 0xaa)); return; }
      if (t === 18) { relay(); return; }
      if (t === 16) {
        const tun = (cfg.tight && cfg.tight.tunnels) || [];
        sock.write(Buffer.concat([u32(tun.length), ...tun.map(cap)]));
        if (tun.length) { const c = await take(4); if (!c) return; log.push(`tunnel ${c.readUInt32BE(0)}`); }
        const auth = (cfg.tight && cfg.tight.auth) || [];
        sock.write(Buffer.concat([u32(auth.length), ...auth.map(cap)]));
        return;
      }
      if (t === 19) {
        const ver = (cfg.vencrypt && cfg.vencrypt.version) || [0, 2];
        sock.write(Buffer.from(ver));
        const v = await take(2); if (!v) return;
        log.push(`vencrypt ${v[0]}.${v[1]}`);
        if (v[0] !== 0 || v[1] > ver[1] || v[1] < 1) { sock.end(Buffer.from([1])); return; }
        sock.write(Buffer.from([0]));
        const subs = (cfg.vencrypt && cfg.vencrypt.subtypes) || [261];
        if (v[1] === 2) sock.write(Buffer.concat([Buffer.from([subs.length]), ...subs.map(u32)]));
        else sock.write(Buffer.concat([Buffer.from([subs.length]), Buffer.from(subs.map((s) => s - 256))]));
        const c = await take(v[1] === 2 ? 4 : 1); if (!c) return;
        const sub = v[1] === 2 ? c.readUInt32BE(0) : c[0] + 256;
        log.push(`subtype ${sub}`);
        if (!subs.includes(sub)) { sock.end(Buffer.from([0])); return; }
        sock.write(Buffer.from([1]));
        if (sub >= 257) relay();
      }
    })().catch(() => sock.destroy());
  });
  server.log = log;
  return server;
}

module.exports = { createServer };

if (require.main === module) {
  const cfg = JSON.parse(process.argv[2] || '{}');
  const s = createServer(cfg);
  s.listen(cfg.port || 5900, '127.0.0.1', () => console.log(`fake RFB on ${s.address().port}`));
}
