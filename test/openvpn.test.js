'use strict';
// Offline tests for src/openvpn/openvpn.js against in-process fake OpenVPN servers (127.0.0.1 only).
// Run: node test/openvpn.test.js
const assert = require('assert');
const dgram = require('dgram');
const net = require('net');
const crypto = require('crypto');
const o = require('../src/openvpn/openvpn');
const { IO, interpret } = require('../src/tls/conn');
const { buildClientHello } = require('../src/tls/hello');

let failed = 0;
const tests = [];
const t = (name, fn) => tests.push([name, fn]);

function serverFlight() {
  const body = Buffer.concat([Buffer.from([3, 3]), crypto.randomBytes(32), Buffer.from([0, 0xc0, 0x2f, 0])]);
  const sh = Buffer.concat([Buffer.from([2, 0, 0, body.length]), body]);
  const done = Buffer.from([14, 0, 0, 0]);
  const hs = Buffer.concat([sh, done]);
  return Buffer.concat([Buffer.from([22, 3, 3, hs.length >> 8, hs.length & 0xff]), hs]);
}

/**
 * Fake OpenVPN server core: answers hard reset, reassembles client TLS bytes, and once a
 * full ClientHello record arrives replies with a ServerHello flight split over 3 packets.
 * mode.dropFirstPid1: drop the first copy of client pid 1 (forces a retransmit).
 * mode.shuffle: send the 3 response packets out of order plus a duplicate.
 * mode.silent: never answer (tls-auth behaviour).
 */
function fakeCore(send, mode = {}) {
  const sid = crypto.randomBytes(8);
  let clientSid = null; let recvNext = 1; const got = new Map(); let tls = Buffer.alloc(0);
  let replied = false; const seen = { acksFromClient: new Set(), pid1Copies: 0 };
  return { seen, onPacket(buf) {
    if (mode.silent) return;
    const p = o.parsePacket(buf);
    if (!p) return;
    if (p.op === o.OP.CONTROL_HARD_RESET_CLIENT_V2) {
      clientSid = Buffer.from(p.sid);
      send(o.buildPacket({ op: o.OP.CONTROL_HARD_RESET_SERVER_V2, sid, acks: [0], remoteSid: clientSid, pid: 0 }));
      return;
    }
    if (!clientSid || !p.sid.equals(clientSid)) return;
    p.acks.forEach((a) => seen.acksFromClient.add(a));
    if (p.op !== o.OP.CONTROL_V1) return;
    if (p.pid === 1 && mode.dropFirstPid1 && seen.pid1Copies++ === 0) return;
    send(o.buildPacket({ op: o.OP.ACK_V1, sid, acks: [p.pid], remoteSid: clientSid }));
    got.set(p.pid, p.payload);
    while (got.has(recvNext)) { tls = Buffer.concat([tls, got.get(recvNext)]); got.delete(recvNext++); }
    if (!replied && tls.length >= 5 && tls.length >= 5 + tls.readUInt16BE(3)) {
      replied = true;
      seen.clientHello = tls;
      const f = serverFlight(); const a = Math.floor(f.length / 3);
      const parts = [f.subarray(0, a), f.subarray(a, 2 * a), f.subarray(2 * a)];
      let pk = parts.map((pl, i) => o.buildPacket({ op: o.OP.CONTROL_V1, sid, pid: i + 1, payload: pl }));
      if (mode.shuffle) pk = [pk[2], pk[0], pk[0], pk[1]];
      pk.forEach(send);
    }
  } };
}

function udpFake(mode) {
  return new Promise((resolve) => {
    const s = dgram.createSocket('udp4');
    let core;
    s.on('message', (m, rinfo) => {
      if (!core) core = fakeCore((b) => s.send(b, rinfo.port, rinfo.address), mode);
      core.onPacket(m);
    });
    s.bind(0, '127.0.0.1', () => resolve({ port: s.address().port, close: () => s.close(), core: () => core }));
  });
}
function tcpFake(mode) {
  return new Promise((resolve) => {
    let core;
    const srv = net.createServer((c) => {
      let buf = Buffer.alloc(0);
      core = fakeCore((b) => c.write(Buffer.concat([Buffer.from([b.length >> 8, b.length & 0xff]), b])), mode);
      c.on('data', (d) => {
        buf = Buffer.concat([buf, d]);
        while (buf.length >= 2 && buf.length >= 2 + buf.readUInt16BE(0)) {
          const n = buf.readUInt16BE(0); core.onPacket(buf.subarray(2, 2 + n)); buf = buf.subarray(2 + n);
        }
      });
      c.on('error', () => {});
      if (mode && mode.silent) c.on('data', () => c.destroy());
    });
    srv.listen(0, '127.0.0.1', () => resolve({ port: srv.address().port, close: () => srv.close(), core: () => core }));
  });
}

async function helloThrough(sock) {
  const io = new IO(sock, 4000);
  // a large ClientHello (> 1 control packet) to exercise chunking and the send window
  io.write(buildClientHello({ version: 0x0303, ciphers: Array.from({ length: 2000 }, (_, i) => 0x0a00 + i) }).record);
  const r = await io.read((b) => interpret(b).done);
  io.close();
  return interpret(r.data);
}

t('packet build/parse roundtrip', () => {
  const sid = crypto.randomBytes(8); const rs = crypto.randomBytes(8);
  const b = o.buildPacket({ op: o.OP.CONTROL_V1, keyId: 2, sid, acks: [5, 6], remoteSid: rs, pid: 9, payload: Buffer.from('hi') });
  assert.equal(b[0], (4 << 3) | 2);
  const p = o.parsePacket(b);
  assert.equal(p.op, 4); assert.equal(p.keyId, 2); assert(p.sid.equals(sid)); assert.deepEqual(p.acks, [5, 6]);
  assert(p.remoteSid.equals(rs)); assert.equal(p.pid, 9); assert.equal(p.payload.toString(), 'hi');
  const a = o.parsePacket(o.buildPacket({ op: o.OP.ACK_V1, sid, acks: [1], remoteSid: rs }));
  assert.equal(a.pid, null); assert.equal(a.payload.length, 0);
  assert.equal(o.parsePacket(Buffer.from([0x38, 1, 2])), null);
});
t('hard reset v2 is 14 bytes, opcode 7', () => {
  const r = o.buildReset(crypto.randomBytes(8));
  assert.equal(r.length, 14); assert.equal(r[0] >> 3, 7); assert.equal(r[9], 0); assert.equal(r.readUInt32BE(10), 0);
  assert.equal(o.buildReset(crypto.randomBytes(8), 3)[0] >> 3, 10);
});
t('UDP: wrapUdp + IO + ServerHello with loss, reordering, duplicates', async () => {
  const f = await udpFake({ dropFirstPid1: true, shuffle: true });
  try {
    const ch = await o.wrapUdp({ host: '127.0.0.1', port: f.port, transport: 'udp', readTimeout: 3000 }, { rto: 200 });
    const r = await helloThrough(ch);
    assert(r.serverHello, 'no ServerHello'); assert.equal(r.serverHello.cipher, 0xc02f);
    assert(f.core().seen.pid1Copies >= 2, 'expected a retransmit');
    assert(f.core().seen.acksFromClient.has(0), 'server reset not acked');
    assert(ch.stats.retransmits >= 1);
  } finally { f.close(); }
});
t('TCP: wrap + IO + ServerHello (2-byte framing)', async () => {
  const f = await tcpFake({ shuffle: true });
  try {
    const sock = await require('../src/tls/conn').connect('127.0.0.1', f.port, 2000);
    const ch = await o.wrap(sock, { readTimeout: 3000 });
    const r = await helloThrough(ch);
    assert(r.serverHello); assert(f.core().seen.clientHello.length > 4000);
    await new Promise((res) => setTimeout(res, 100));
    assert([1, 2, 3].every((x) => f.core().seen.acksFromClient.has(x)), 'server packets not acked');
  } finally { f.close(); }
});
t('analyze: open control channel -> medium finding, tls true', async () => {
  const f = await udpFake({});
  try {
    const r = await o.analyze({ host: '127.0.0.1', port: f.port, transport: 'udp', readTimeout: 1500 });
    assert.equal(r.encrypted, true); assert.deepEqual(r.protocolList, ['OpenVPN']);
    assert.equal(r.details.controlChannelAuth, 'none'); assert(r.findings.some((x) => x.severity === 'medium'));
  } finally { f.close(); }
});
t('analyze: silent UDP (tls-auth like) -> open|filtered, info only', async () => {
  const f = await udpFake({ silent: true });
  try {
    const r = await o.analyze({ host: '127.0.0.1', port: f.port, transport: 'udp', readTimeout: 900 });
    assert.equal(r.details.state, 'open|filtered'); assert.equal(r.encrypted, null);
    assert(r.findings.every((x) => x.severity === 'info'));
    assert.equal(await o.detect({ host: '127.0.0.1', port: f.port, transport: 'udp', readTimeout: 600 }), false);
  } finally { f.close(); }
});
t('analyze: TCP peer closes on reset -> inconclusive', async () => {
  const f = await tcpFake({ silent: true });
  try {
    const r = await o.analyze({ host: '127.0.0.1', port: f.port, transport: 'tcp', readTimeout: 900 });
    assert.equal(r.details.hardResetV2, 'closed-by-peer'); assert.equal(r.encrypted, null);
  } finally { f.close(); }
});
t('analyze: closed UDP port (ICMP unreachable) -> closed', async () => {
  const s = dgram.createSocket('udp4');
  const port = await new Promise((res) => s.bind(0, '127.0.0.1', () => res(s.address().port)));
  s.close();
  const r = await o.analyze({ host: '127.0.0.1', port, transport: 'udp', readTimeout: 900 });
  assert.equal(r.details.state, 'closed');
  assert.equal(await o.detect({ host: '127.0.0.1', port, transport: 'udp', readTimeout: 500 }), false);
});

(async () => {
  for (const [name, fn] of tests) {
    try { await fn(); console.log(`ok - ${name}`); } catch (e) { failed++; console.log(`not ok - ${name}\n  ${e.stack}`); }
  }
  process.exit(failed ? 1 : 0);
})();
