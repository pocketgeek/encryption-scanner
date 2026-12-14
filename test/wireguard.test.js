'use strict';
// Offline tests for src/wireguard/wireguard.js. Vectors below were computed independently with
// Python hashlib.blake2s + pyca/cryptography (X25519, ChaCha20-Poly1305) from the WireGuard
// whitepaper construction (section 5.4.2), using fixed keys. Run: node test/wireguard.test.js
const assert = require('assert');
const dgram = require('dgram');
const crypto = require('crypto');
const wg = require('../src/wireguard/wireguard');

let failed = 0;
const tests = [];
const t = (name, fn) => tests.push([name, fn]);
const hex = (b) => Buffer.from(b).toString('hex');

const VEC = {
  responderPub: 'a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209', // X25519(priv = 0x01 * 32)
  packet: '01000000443322115dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef221f1f5b7b3fdae8d1855d0c746a81d11e1b6bf4e46a142c120afa1bb28112d1a2053183af575274f778f3250872f547f306e9ee1eda8bb45e344a40dc510a4e622e26910187dc943faddd2a1bc7c30cd4096ba949c6acea3dc9a255d600000000000000000000000000000000',
};

t('BLAKE2s matches node blake2s256 (lengths 0..200)', () => {
  for (let n = 0; n <= 200; n++) {
    const d = crypto.randomBytes(n);
    assert.equal(hex(wg.blake2s(d)), crypto.createHash('blake2s256').update(d).digest('hex'), `len ${n}`);
  }
});
t('BLAKE2s RFC 7693 "abc" and keyed KATs', () => {
  assert.equal(hex(wg.blake2s(Buffer.from('abc'))), '508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982');
  const key = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
  assert.equal(hex(wg.blake2s(Buffer.alloc(0), 32, key)), '48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49');
  assert.equal(hex(wg.blake2s(Buffer.from('abc'.repeat(50)), 16, key)), '2e7cdf7d01c74fd0d073d110f7b4ad12');
  assert.equal(hex(wg.blake2s(Buffer.alloc(0), 16, Buffer.from('kkkkkkk'))), 'cee0f43b52c69e9141cd33d701374e2a');
  assert.equal(hex(wg.blake2s(Buffer.from(Array.from({ length: 65 }, (_, i) => i)))), '1b53ee94aaf34e4b159d48de352c7f0661d0a40edff95a0b1639b4090e974472');
});
t('handshake initiation matches independent vector (incl. MAC1)', () => {
  const r = wg.privFromRaw(Buffer.alloc(32, 1));
  assert.equal(hex(r.pub), VEC.responderPub);
  const init = wg.buildInitiation({
    responderPub: r.pub, staticPriv: Buffer.alloc(32, 2), ephemeral: wg.privFromRaw(Buffer.alloc(32, 3)),
    timestamp: Buffer.from('400000006a5e3c0012345678', 'hex'), senderIndex: 0x11223344,
  });
  assert.equal(init.packet.length, 148);
  assert.equal(hex(init.packet), VEC.packet);
});
t('random-key initiation is well formed', () => {
  const init = wg.buildInitiation({});
  assert.equal(init.packet.length, 148); assert.equal(init.packet[0], 1);
  assert(init.packet.subarray(132).equals(Buffer.alloc(16)));
  assert(wg.computeMac1(Buffer.alloc(32, 9), init.packet.subarray(0, 116)).length === 16);
});

/** Fake responder: validates MAC1 with its own key, opens the Noise message, answers with a cookie reply. */
function responder(mode = {}) {
  const me = wg.privFromRaw(crypto.randomBytes(32));
  const seen = { valid: 0, invalid: 0, timestamps: [] };
  return new Promise((resolve) => {
    const s = dgram.createSocket('udp4');
    s.on('message', (m, ri) => {
      if (m.length !== 148 || m[0] !== 1) return;
      if (!wg.computeMac1(me.pub, m.subarray(0, 116)).equals(m.subarray(116, 132))) { seen.invalid++; return; }
      // responder side of Noise IK message 1
      let C = wg.HASH(wg.CONSTRUCTION); let H = wg.HASH(C, wg.IDENTIFIER); H = wg.HASH(H, me.pub);
      const e = m.subarray(8, 40); [C] = wg.KDF(1, C, e); H = wg.HASH(H, e);
      let k; [C, k] = wg.KDF(2, C, wg.DH(me.priv, e));
      const encS = m.subarray(40, 88); const spub = wg.aeadOpen(k, 0, encS, H); H = wg.HASH(H, encS);
      [C, k] = wg.KDF(2, C, wg.DH(me.priv, spub));
      seen.timestamps.push(wg.aeadOpen(k, 0, m.subarray(88, 116), H));
      seen.valid++;
      if (mode.silent) return;
      const reply = Buffer.alloc(64); reply[0] = 3; m.copy(reply, 4, 4, 8); crypto.randomBytes(56).copy(reply, 8);
      s.send(reply, ri.port, ri.address);
    });
    s.bind(0, '127.0.0.1', () => resolve({ port: s.address().port, pub: me.pub.toString('base64'), seen, close: () => s.close() }));
  });
}
const target = (port) => ({ host: '127.0.0.1', port, transport: 'udp', readTimeout: 800 });

t('responded: cookie reply with correct key -> confirmed, Noise message opens', async () => {
  const f = await responder();
  try {
    const r = await wg.analyze(target(f.port), { wireguardPublicKey: f.pub });
    assert.equal(r.details.state, 'responded'); assert.deepEqual(r.protocolList, ['WireGuard']); assert.equal(r.encrypted, true);
    assert.equal(f.seen.valid, 1); assert.equal(f.seen.timestamps[0].length, 12);
    assert(r.findings.every((x) => x.severity === 'info'));
    assert.equal(await wg.detect(target(f.port), { wireguardPublicKey: f.pub }), true);
  } finally { f.close(); }
});
t('no key: MAC1 fails at responder -> open|filtered, unconfirmed', async () => {
  const f = await responder();
  try {
    const r = await wg.analyze(target(f.port), {});
    assert.equal(r.details.state, 'open|filtered'); assert.deepEqual(r.protocolList, []); assert.equal(r.encrypted, null);
    assert.equal(f.seen.valid, 0); assert(f.seen.invalid >= 1);
    assert(r.findings.length === 1 && r.findings[0].severity === 'info');
  } finally { f.close(); }
});
t('silent responder with right key -> open|filtered', async () => {
  const f = await responder({ silent: true });
  try {
    const r = await wg.analyze(target(f.port), { wireguardPublicKey: f.pub });
    assert.equal(r.details.state, 'open|filtered'); assert.equal(f.seen.valid, 2); // initial + one retry
  } finally { f.close(); }
});
t('closed port (ICMP unreachable) -> closed', async () => {
  const s = dgram.createSocket('udp4');
  const port = await new Promise((res) => s.bind(0, '127.0.0.1', () => res(s.address().port)));
  s.close();
  const r = await wg.analyze(target(port), {});
  assert.equal(r.details.state, 'closed'); assert.equal(r.encrypted, null);
});
t('bad public key option is reported, never throws', async () => {
  const s = dgram.createSocket('udp4');
  const port = await new Promise((res) => s.bind(0, '127.0.0.1', () => res(s.address().port)));
  s.close();
  const r = await wg.analyze(target(port), { wireguardPublicKey: 'not-a-key' });
  assert(r.details.keyError);
});

(async () => {
  for (const [name, fn] of tests) {
    try { await fn(); console.log(`ok - ${name}`); } catch (e) { failed++; console.log(`not ok - ${name}\n  ${e.stack}`); }
  }
  process.exit(failed ? 1 : 0);
})();
