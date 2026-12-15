'use strict';
// Offline tests for src/quic/quic.js: RFC 9001 Appendix A and RFC 9369 Appendix A test
// vectors (initial secrets, keys, protected client/server Initial, Retry, ChaCha20 short
// header), wire helpers, and a loopback Version Negotiation responder.
const assert = require('assert');
const dgram = require('dgram');
const q = require('../src/quic/quic');

const h = (s) => Buffer.from(s.replace(/\s+/g, ''), 'hex');
const DCID = h('8394c8f03e515708');
// RFC 9001 A.2: CRYPTO frame carrying the client's ClientHello
const CLIENT_CRYPTO = h(`060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c000004130113
02010000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d0017001800100007000504616c706e00050005010000
0000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b0003020304000d0010000e040305
0306030203080408050806002d00020101001c00024001003900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901
100f088394c8f03e51570806048000ffff`);
// RFC 9001 A.2: the complete protected client Initial (1200 bytes)
const CLIENT_INITIAL = h(`c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f3991c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df621230c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c2084dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f89937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c7468449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663ac69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe5896425c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ffef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009ddc324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450efc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03adea2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e72404790a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f440591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca06948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f0940054da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd46840647e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241e221af44860018ab0856972e194cd934`);
// RFC 9001 A.3: server Initial (ACK + CRYPTO(ServerHello))
const SERVER_PAYLOAD = h(`02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304`);
const SERVER_INITIAL = h(`cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee`);
const RETRY_V1 = h('ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba');
const RETRY_V2 = h('cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d955543665dcc7b6');
const SERVER_INITIAL_V2 = h(`dc6b3343cf0008f067a5502a4262b5004075d92faaf16f05d8a4398c47089698baeea26b91eb761d9b89237bbf87263017915358230035f7fd3945d88965cf17f9af6e16886c61bfc703106fbaf3cb4cfa52382dd16a393e42757507698075b2c984c707f0a0812d8cd5a6881eaf21ceda98f4bd23f6fe1a3e2c43edd9ce7ca84bed8521e2e140`);
const CLIENT_INITIAL_V2_PREFIX = 'd76b3343cf088394c8f03e5157080000449ea0c95e82ffe67b6abcdb4298b485dd04de806071bf03dceebfa162e75d6c96058bdbfb127cdfcbf903388e99ad049f9a3dd4425ae4d0992cfff18ecf0fdb5a842d09747052f17ac2053d21f57c5d';

let failed = 0;
const tests = [];
const t = (name, fn) => tests.push([name, fn]);

t('RFC 9001 A.1: initial secrets and keys', () => {
  const k = q.initialKeys(DCID);
  assert.equal(k.initialSecret.toString('hex'), '7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44');
  assert.equal(k.serverSecret.toString('hex'), '3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b');
  assert.equal(k.client.key.toString('hex'), '1f369613dd76d5467730efcbe3b1a22d');
  assert.equal(k.client.iv.toString('hex'), 'fa044b2f42a3fd3b46fb255c');
  assert.equal(k.client.hp.toString('hex'), '9f50449e04a0e810283a1e9933adedd2');
  assert.equal(k.server.key.toString('hex'), 'cf3a5331653c364c88f0f379b6067e37');
  assert.equal(k.server.iv.toString('hex'), '0ac1493ca1905853b0bba03e');
  assert.equal(k.server.hp.toString('hex'), 'c206b8d9b9f0f37644430b490eeaa314');
});

t('RFC 9001 A.2: protected client Initial (byte-exact) and header-protection mask', () => {
  const k = q.initialKeys(DCID);
  assert.equal(q.hpMask(k.client, h('d1b1c98dd7689fb8ec11d242b123dc9b')).toString('hex'), '437b9aec36');
  const pkt = q.buildLongPacket({ type: 'initial', dcid: DCID, scid: Buffer.alloc(0), token: Buffer.alloc(0), pn: 2, payload: CLIENT_CRYPTO, keys: k.client, minSize: 1200 });
  assert.equal(pkt.length, 1200);
  assert.equal(pkt.toString('hex'), CLIENT_INITIAL.toString('hex'));
  const p = q.splitPackets(CLIENT_INITIAL);
  assert.equal(p.length, 1); assert.equal(p[0].type, 'initial');
  const o = q.openPacket(p[0], k.client);
  assert.equal(o.pn, 2); assert.ok(o.payload.subarray(0, CLIENT_CRYPTO.length).equals(CLIENT_CRYPTO));
  const f = q.parseFrames(o.payload);
  assert.equal(f.crypto.length, 1); assert.equal(f.crypto[0].offset, 0); assert.equal(f.crypto[0].data.length, 241);
});

t('RFC 9001 A.3: server Initial decrypts to ServerHello', () => {
  const k = q.initialKeys(DCID);
  const p = q.splitPackets(SERVER_INITIAL)[0];
  assert.equal(p.scid.toString('hex'), 'f067a5502a4262b5');
  const o = q.openPacket(p, k.server);
  assert.equal(o.pn, 1);
  assert.ok(o.payload.equals(SERVER_PAYLOAD));
  assert.equal(o.header.toString('hex'), 'c1000000010008f067a5502a4262b50040750001');
  const sh = q.parseFrames(o.payload).crypto[0].data;
  assert.equal(sh[0], 2); assert.equal(sh.length, 90);
  // and re-protecting the plaintext reproduces the vector
  const re = q.buildLongPacket({ type: 'initial', dcid: Buffer.alloc(0), scid: p.scid, token: Buffer.alloc(0), pn: 1, pnLen: 2, payload: SERVER_PAYLOAD, keys: k.server });
  assert.equal(re.toString('hex'), SERVER_INITIAL.toString('hex'));
});

t('RFC 9001 A.4: Retry integrity tag', () => {
  const p = q.splitPackets(RETRY_V1)[0];
  assert.equal(p.type, 'retry'); assert.equal(p.token.toString(), 'token');
  assert.equal(q.retryTag(RETRY_V1.subarray(0, RETRY_V1.length - 16), DCID).toString('hex'), p.tag.toString('hex'));
});

t('RFC 9001 A.5: ChaCha20-Poly1305 short header packet', () => {
  const secret = h('9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b');
  const k = q.packetKeys(secret, 0x1303);
  assert.equal(k.key.toString('hex'), 'c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8');
  assert.equal(k.iv.toString('hex'), 'e0459b3474bdd0e44a41c144');
  assert.equal(k.hp.toString('hex'), '25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4');
  assert.equal(q.expandLabel('sha256', secret, 'quic ku', Buffer.alloc(0), 32).toString('hex'), '1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9');
  assert.equal(q.hpMask(k, h('5e5cd55c41f69080575d7999c25a5bfb')).toString('hex'), 'aefefe7d03');
  const o = q.openPacket({ raw: h('4cfe4189655e5cd55c41f69080575d7999c25a5bfb'), pnOffset: 1 }, k, 654360563);
  assert.equal(o.pn, 654360564); assert.equal(o.payload.toString('hex'), '01');
  assert.equal(o.header.toString('hex'), '4200bff4');
});

t('RFC 9369 A: QUIC v2 keys, client/server Initial, Retry', () => {
  const k = q.initialKeys(DCID, q.QV2);
  assert.equal(k.client.key.toString('hex'), '8b1a0bc121284290a29e0971b5cd045d');
  assert.equal(k.client.iv.toString('hex'), '91f73e2351d8fa91660e909f');
  assert.equal(k.client.hp.toString('hex'), '45b95e15235d6f45a6b19cbcb0294ba9');
  assert.equal(k.server.key.toString('hex'), '82db637861d55e1d011f19ea71d5d2a7');
  assert.equal(k.server.iv.toString('hex'), 'dd13c276499c0249d3310652');
  assert.equal(k.server.hp.toString('hex'), 'edf6d05c83121201b436e16877593c3a');
  const pkt = q.buildLongPacket({ version: q.QV2, type: 'initial', dcid: DCID, scid: Buffer.alloc(0), token: Buffer.alloc(0), pn: 2, payload: CLIENT_CRYPTO, keys: k.client, minSize: 1200 });
  assert.ok(pkt.toString('hex').startsWith(CLIENT_INITIAL_V2_PREFIX));
  const sp = q.splitPackets(SERVER_INITIAL_V2)[0];
  assert.equal(sp.type, 'initial');
  assert.ok(q.openPacket(sp, k.server).payload.equals(SERVER_PAYLOAD));
  const rp = q.splitPackets(RETRY_V2)[0];
  assert.equal(rp.type, 'retry');
  assert.equal(q.retryTag(RETRY_V2.subarray(0, RETRY_V2.length - 16), DCID, q.QV2).toString('hex'), rp.tag.toString('hex'));
});

t('varints, ACK frames, transport parameters, version names', () => {
  for (const [v, hx] of [[37, '25'], [15293, '7bbd'], [494878333, '9d7f3e7d'], [151288809941952652, 'c2197c5eff14e88c']]) {
    if (v < 2 ** 53) assert.equal(q.encVarint(v).toString('hex'), hx);
    const [d, o] = q.readVarint(h(hx), 0);
    assert.equal(o, hx.length / 2); if (v < 2 ** 53) assert.equal(d, v);
  }
  const ack = q.ackFrame(new Set([0, 1, 2, 5, 6, 9]));
  assert.equal(ack.toString('hex'), '020900020001010102');
  assert.doesNotThrow(() => q.parseFrames(Buffer.concat([ack, Buffer.alloc(3)])));
  const close = q.parseFrames(h('1c41280006626164206f6b'));
  assert.equal(close.close.tlsAlert, 'handshake_failure'); assert.equal(close.close.reason, 'bad ok');
  const tp = q.decodeTransportParams(q.encodeTransportParams(h('0102030405060708')));
  assert.equal(tp.initial_source_connection_id, '0102030405060708');
  assert.equal(tp.max_idle_timeout, 10000); assert.equal(tp.initial_max_streams_bidi, 16);
  assert.deepEqual([1, 0x6b3343cf, 0xff00001d, 0x51303436, 0x1a2a3a4a].map(q.versionName), ['QUICv1', 'QUICv2', 'draft-29', 'Q046', 'grease-0x1a2a3a4a']);
});

t('ClientHello for QUIC: transport parameters, ALPN, no session id', () => {
  const scid = h('aabbccddeeff0011');
  const ch = q.buildQuicClientHello({ sni: 'example.com', ciphers: [0x1301], groups: [29], shares: [{ group: 29, key: Buffer.alloc(32, 1) }], alpn: ['h3'], scid });
  assert.equal(ch[0], 1); assert.equal(ch.readUIntBE(1, 3), ch.length - 4);
  const b = ch.subarray(4);
  assert.equal(b[34], 0, 'legacy_session_id must be empty');
  let o = 35; o += 2 + b.readUInt16BE(o); o += 1 + b[o];
  const end = o + 2 + b.readUInt16BE(o); o += 2;
  const exts = new Map();
  while (o < end) { exts.set(b.readUInt16BE(o), b.subarray(o + 4, o + 4 + b.readUInt16BE(o + 2))); o += 4 + b.readUInt16BE(o + 2); }
  assert.equal(o, end);
  assert.ok(exts.has(0x39) && exts.has(16) && exts.has(43) && exts.has(51));
  assert.equal(exts.get(16).toString('hex'), '0003026833');
  assert.equal(q.decodeTransportParams(exts.get(0x39)).initial_source_connection_id, scid.toString('hex'));
});

t('coalesced packets split by Length', () => {
  const k = q.initialKeys(DCID);
  const a = q.buildLongPacket({ type: 'initial', dcid: DCID, scid: Buffer.alloc(8, 1), token: Buffer.alloc(0), pn: 0, payload: Buffer.from([1]), keys: k.server });
  const b = q.buildLongPacket({ type: 'handshake', dcid: DCID, scid: Buffer.alloc(8, 1), pn: 0, payload: Buffer.from([1, 0, 0]), keys: k.server });
  const ps = q.splitPackets(Buffer.concat([a, b, Buffer.from([0x40, 1, 2])]));
  assert.deepEqual(ps.map((p) => p.type || p.form), ['initial', 'handshake', 'short']);
  assert.equal(q.openPacket(ps[1], k.server).payload.toString('hex'), '010000');
});

async function vnResponder(type, versions) {
  const s = dgram.createSocket(type);
  s.on('message', (m, r) => {
    const p = q.splitPackets(m)[0];
    if (!p || m.length < 1200) return;
    const out = Buffer.concat([Buffer.from([0x80 | 0x2a]), Buffer.alloc(4), Buffer.from([p.scid.length]), p.scid, Buffer.from([p.dcid.length]), p.dcid,
      ...versions.map((v) => { const b = Buffer.alloc(4); b.writeUInt32BE(v); return b; })]);
    s.send(out, r.port, r.address);
  });
  await new Promise((r) => s.bind(0, type === 'udp6' ? '::1' : '127.0.0.1', r));
  return s;
}

t('Version Negotiation probe (IPv4 and IPv6 loopback)', async () => {
  for (const type of ['udp4', 'udp6']) {
    let s;
    try { s = await vnResponder(type, [0x6b3343cf, 1, 0xff00001d, 0x3a4a5a6a]); } catch (e) { if (type === 'udp6') continue; throw e; }
    const ip = type === 'udp6' ? '::1' : '127.0.0.1';
    try {
      const target = { host: ip, ip, port: s.address().port, readTimeout: 300 };
      const vn = await q.versionNegotiation(target, { timeout: 300 });
      assert.deepEqual(vn.versions.map(q.versionName), ['QUICv2', 'QUICv1', 'draft-29']);
      assert.equal(vn.greased, 1); assert.equal(vn.scidEcho, true);
      assert.equal(await q.detect(target), true);
      const r = await q.analyze(target, { timeout: 200, enumerate: false });
      assert.equal(r.encrypted, true);
      assert.deepEqual(r.details.versionNegotiation.versions, ['QUICv2', 'QUICv1', 'draft-29']);
      assert.ok(r.protocolList.includes('QUICv1') && r.protocolList.includes('QUICv2') && r.protocolList.includes('draft-29'));
      assert.ok(r.findings.some((f) => f.title === 'Pre-standard QUIC versions offered'));
    } finally { s.close(); }
  }
});

t('a server that never answers or refuses the handshake is inconclusive; one ServerHello is enough to rate it', async () => {
  const { createServer } = require('./fakes/quic');
  const run = async (...a) => { const s = await createServer(...a); try { return await q.analyze({ host: '127.0.0.1', ip: '127.0.0.1', port: s.address().port, readTimeout: 200 }, { timeout: 200, enumerate: false }); } finally { s.close(); } };
  const note = (r) => r.findings.find((f) => /^QUIC not analysed/.test(f.title));
  const silent = await run('silent');
  assert.equal(silent.encrypted, true); assert.deepEqual(silent.protocolList, ['QUICv1', 'draft-29']);
  assert.equal(silent.inconclusive, 'No answer to the QUIC handshake'); assert.match(note(silent).detail, /too small an MTU .*firewall filters QUIC/);
  const refused = await run('refuse');
  assert.match(refused.inconclusive, /refused the QUIC handshake: .*handshake_failure/); assert.doesNotMatch(note(refused).detail, /MTU|firewall/);
  const drafts = await run('silent', [0xff00001d]);
  assert.equal(drafts.inconclusive, 'No handshake tried: the server offers only draft-29');
  const hello = await run('hello');
  assert.equal(hello.details.handshake.cipher.name, 'TLS_AES_128_GCM_SHA256'); assert.equal(hello.details.handshake.completed, false);
  assert.equal(hello.inconclusive, undefined); assert(!note(hello));
});

t('closed port is reported as closed', async () => {
  const s = dgram.createSocket('udp4');
  await new Promise((r) => s.bind(0, '127.0.0.1', r));
  const port = s.address().port; s.close();
  const target = { host: '127.0.0.1', ip: '127.0.0.1', port, readTimeout: 200 };
  assert.equal(await q.detect(target), false);
  const r = await q.analyze(target, { timeout: 200 });
  assert.equal(r.encrypted, false); assert.ok(/closed|no QUIC/.test(r.error), r.error);
});

(async () => {
  for (const [name, fn] of tests) {
    try { await fn(); console.log(`ok - ${name}`); } catch (e) { failed++; console.log(`not ok - ${name}\n  ${e.stack}`); }
  }
  if (failed) { console.log(`${failed} test(s) failed`); process.exit(1); }
})();
