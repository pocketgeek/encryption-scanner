'use strict';
// Loopback QUIC server for tests. Answers unknown versions with Version Negotiation; `mode` says what a
// QUIC v1 Initial gets: 'silent' (nothing, as when a tunnel's MTU is too small or a firewall filters QUIC), 'refuse' (CONNECTION_CLOSE
// with the TLS alert handshake_failure) or 'hello' (the ServerHello of RFC 9001 A.3, nothing after it).
const dgram = require('dgram');
const q = require('../../src/quic/quic');

const SERVER_HELLO = Buffer.from('02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304', 'hex');
const CLOSE = Buffer.concat([Buffer.from([0x1c]), q.encVarint(0x100 + 40), q.encVarint(0), q.encVarint(0)]); // CRYPTO_ERROR + alert 40

async function createServer(mode, versions = [1, 0xff00001d]) {
  const s = dgram.createSocket('udp4');
  s.on('message', (m, r) => {
    const p = q.splitPackets(m)[0];
    if (!p || m.length < 1200) return;
    const version = m.readUInt32BE(1);
    if (!versions.includes(version)) {
      s.send(Buffer.concat([Buffer.from([0xaa]), Buffer.alloc(4), Buffer.from([p.scid.length]), p.scid, Buffer.from([p.dcid.length]), p.dcid,
        ...versions.map((v) => { const b = Buffer.alloc(4); b.writeUInt32BE(v); return b; })]), r.port, r.address);
    } else if (version === 1 && p.type === 'initial' && mode !== 'silent') {
      s.send(q.buildLongPacket({ type: 'initial', dcid: p.scid, scid: Buffer.from('f067a5502a4262b5', 'hex'), pn: 0,
        payload: mode === 'hello' ? SERVER_HELLO : CLOSE, keys: q.initialKeys(p.dcid).server, minSize: 1200 }), r.port, r.address);
    }
  });
  await new Promise((resolve) => s.bind(0, '127.0.0.1', resolve));
  return s;
}

module.exports = { createServer };
