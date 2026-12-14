'use strict';
// Offline tests for src/mssql/mssql.js against an in-process fake SQL Server (MS-TDS
// PRELOGIN negotiation table) whose TLS-in-TDS phase is relayed to a local TLS backend.
// Run: node test/mssql.test.js
const assert = require('assert');
const net = require('net');
const tls = require('tls'); // test backend only; the scanner itself never uses node:tls
const m = require('../src/mssql/mssql');
const { buildClientHello } = require('../src/tls/hello');
const { splitRecords, splitHandshake, parseServerHello } = require('../src/tls/parser');
const { IO } = require('../src/tls/conn');

// Throwaway self-signed P-256 test certificate (CN=fake-sql.test), not used anywhere else.
const KEY = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFKtqHuxgR3SswPAe
1w+Ku5L/XTUg3dQMm/1DzvI4nEWhRANCAASUrhROZMNmoqeu+339AJF8Qu8An5Fn
jxok7CFPXbPWKkeIOjG3l8aB1HbYlemIFZuXU4RMTqfj1OnAvnp5BLfV
-----END PRIVATE KEY-----`;
const CERT = `-----BEGIN CERTIFICATE-----
MIIBZjCCAQygAwIBAgIUUjnk/5Te1WFWq2CbbBPzQCqclBAwCgYIKoZIzj0EAwIw
GDEWMBQGA1UEAwwNZmFrZS1zcWwudGVzdDAgFw0yNjEyMTQxOTA0MzRaGA8yMTI2
MTEyMDE5MDQzNFowGDEWMBQGA1UEAwwNZmFrZS1zcWwudGVzdDBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABJSuFE5kw2aip677ff0AkXxC7wCfkWePGiTsIU9ds9Yq
R4g6MbeXxoHUdtiV6YgVm5dThExOp+PU6cC+enkEt9WjMjAwMB0GA1UdDgQWBBRh
k3Wl5oeAr+NZ2fbS5rZNZtP8SzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMC
A0gAMEUCIBjenSSNrwUFM56b17oog4Qadq1vHWkgakyZZqEqY1azAiEAgUWxqVaE
qA8hpIy4Ei+DSoesY7NNShj6hlLleKhPRlk=
-----END CERTIFICATE-----`;

const HDR = 8;
const pkt = (type, payload) => { const h = Buffer.alloc(HDR); h[0] = type; h[1] = 1; h.writeUInt16BE(payload.length + HDR, 2); h[6] = 1; return Buffer.concat([h, payload]); };
function preloginReply(enc, major = 16) {
  const opts = [[0, Buffer.from([major, 0, 0x10, 0x5f, 0x06, 0x00])], [1, Buffer.from([enc])], [2, Buffer.from([0])], [3, Buffer.alloc(0)], [4, Buffer.from([0])]];
  let off = opts.length * 5 + 1; const t = []; const d = [];
  for (const [k, v] of opts) { const e = Buffer.alloc(5); e[0] = k; e.writeUInt16BE(off, 1); e.writeUInt16BE(v.length, 3); t.push(e); d.push(v); off += v.length; }
  return pkt(4, Buffer.concat([...t, Buffer.from([0xff]), ...d]));
}
const listen = (srv) => new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv.address().port)));

/** mode: off | on | notsup | strict | dual ; tlsPort: TLS backend */
function fakeSQL(mode, tlsPort, major) {
  const SERVER = { off: 0, on: 1, notsup: 2, dual: 0 }[mode];
  const negotiate = (client) => {
    if (SERVER === 2) return 2;
    if (client === 2) return SERVER === 1 ? 3 : 2;
    if (client === 0) return SERVER === 1 ? 3 : 0;
    return 1;
  };
  const conns = new Set();
  const srv = net.createServer((c) => {
    conns.add(c); c.on('close', () => conns.delete(c)); c.on('error', () => {});
    let buf = Buffer.alloc(0); let state = 'start'; let up = null;
    const relay = (raw) => {
      up = net.connect(tlsPort, '127.0.0.1');
      up.on('error', () => c.destroy()); up.on('close', () => c.destroy());
      up.on('data', (d) => c.write(raw ? d : pkt(0x12, d)));
      c.on('close', () => up.destroy());
    };
    c.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      if (state === 'start') {
        if (buf[0] === 0x16) {
          if (mode !== 'strict' && mode !== 'dual') return c.destroy();
          state = 'raw'; relay(true);
        } else {
          if (mode === 'strict') return c.destroy();
          if (buf.length < HDR || buf.length < buf.readUInt16BE(2)) return;
          const len = buf.readUInt16BE(2); const p = buf.subarray(HDR, len);
          let client = null;
          for (let i = 0; p[i] !== 0xff; i += 5) if (p[i] === 1) client = p[p.readUInt16BE(i + 1)];
          const enc = negotiate(client);
          buf = buf.subarray(len);
          c.write(preloginReply(enc, major));
          if (enc === 2 || (client === 2 && enc === 3)) { state = 'plain'; return; }
          state = 'tls'; relay(false);
        }
      }
      if (state === 'raw') { up.write(buf); buf = Buffer.alloc(0); }
      while (state === 'tls' && buf.length >= HDR && buf.length >= buf.readUInt16BE(2)) {
        const len = buf.readUInt16BE(2);
        if (buf[0] !== 0x12) { c.destroy(); return; }
        up.write(buf.subarray(HDR, len)); buf = buf.subarray(len);
      }
    });
  });
  srv.killAll = () => { for (const c of conns) c.destroy(); };
  return srv;
}

const serverHelloOf = (buf) => {
  let hs = Buffer.alloc(0);
  for (const r of splitRecords(buf).records) if (r.type === 22) hs = Buffer.concat([hs, r.payload]);
  const msg = splitHandshake(hs).msgs.find((x) => x.type === 2);
  return msg ? parseServerHello(msg.body) : null;
};

let failed = 0;
const results = [];
async function t(name, fn) {
  try { await fn(); console.log(`ok - ${name}`); results.push(true); }
  catch (e) { failed++; console.log(`not ok - ${name}\n  ${e.stack}`); }
}

(async () => {
  const backend = tls.createServer({ key: KEY, cert: CERT, minVersion: 'TLSv1.2', ciphers: 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-SHA', ALPNProtocols: ['tds/8.0'] });
  backend.on('tlsClientError', () => {});
  const tlsPort = await listen(backend);
  const plainTLS = tls.createServer({ key: KEY, cert: CERT }); plainTLS.on('tlsClientError', () => {});
  const plainPort = await listen(plainTLS);
  const servers = {};
  for (const mode of ['off', 'on', 'notsup', 'strict', 'dual']) servers[mode] = await listen(fakeSQL(mode, tlsPort));
  const oldSrv = fakeSQL('off', tlsPort, 11);
  servers.old = await listen(oldSrv);
  const target = (port) => ({ host: '127.0.0.1', port, connectTimeout: 2000, readTimeout: 2000, stats: { ok: 0, failed: 0 } });

  await t('PRELOGIN build/parse round trip', async () => {
    const b = m.buildPrelogin(m.ENC.NOT_SUP);
    assert.equal(b[0], 0x12); assert.equal(b.readUInt16BE(2), b.length);
    const p = m.parsePreloginPayload(b.subarray(8));
    assert.equal(p.encryption, 2); assert.equal(p.version.major, 16);
  });
  await t('version mapping', async () => {
    assert.equal(m.productFor(15, 0).product, 'SQL Server 2019');
    assert.equal(m.productFor(16, 0).product, 'SQL Server 2022');
    assert.equal(m.productFor(10, 50).product, 'SQL Server 2008 R2');
    assert.equal(m.productFor(10, 0).product, 'SQL Server 2008');
  });
  await t('TDS packet splitting', async () => {
    const big = Buffer.alloc(9000, 7);
    const { packets, rest } = m.splitTDS(m.tdsPackets(0x12, big));
    assert.equal(rest.length, 0); assert.equal(packets.length, 3);
    assert.deepEqual(packets.map((p) => p.status & 1), [0, 0, 1]);
    assert(Buffer.concat(packets.map((p) => p.payload)).equals(big));
  });
  await t('detect', async () => {
    assert.equal(await m.detect(target(servers.off)), true);
    assert.equal(await m.detect(target(servers.strict)), true);
    assert.equal(await m.detect(target(plainPort)), false); // plain TLS server (no tds/8.0 ALPN) is not MSSQL
  });
  await t('ENCRYPT_OFF server: optional, medium', async () => {
    const r = await m.analyze(target(servers.off));
    assert.equal(r.error, undefined);
    assert.equal(r.details.encryptionMode, 'optional'); assert.equal(r.details.responseToClientOff, 'ENCRYPT_OFF');
    assert.equal(r.details.plaintextClientsAccepted, true);
    assert.equal(r.details.version.product, 'SQL Server 2022');
    assert(r.findings.some((f) => f.severity === 'medium' && f.category === 'encryption'));
    assert.equal(r.tls, true); assert.equal(r.encrypted, true);
  });
  await t('ENCRYPT_ON (forced) server: required', async () => {
    const r = await m.analyze(target(servers.on));
    assert.equal(r.details.encryptionMode, 'required'); assert.equal(r.details.responseToClientNotSup, 'ENCRYPT_REQ');
    assert(!r.findings.some((f) => ['high', 'medium', 'critical'].includes(f.severity)));
    assert.equal(r.tls, true);
  });
  await t('ENCRYPT_NOT_SUP server: high, no TLS', async () => {
    const r = await m.analyze(target(servers.notsup));
    assert.equal(r.details.encryptionMode, 'not_supported');
    assert(r.findings.some((f) => f.severity === 'high')); assert.equal(r.tls, false); assert.equal(r.encrypted, false);
  });
  await t('TDS 8.0 strict server', async () => {
    const r = await m.analyze(target(servers.strict));
    assert.equal(r.details.strict, true); assert.equal(r.details.tds8.alpn, 'tds/8.0'); assert.deepEqual(r.protocolList, ['TDS 8.0']); assert.equal(r.tls, true);
  });
  await t('dual server lists TDS 7.x and 8.0', async () => {
    const r = await m.analyze(target(servers.dual));
    assert.deepEqual(r.protocolList, ['TDS 7.x', 'TDS 8.0']);
  });
  await t('out-of-support version finding', async () => {
    const r = await m.analyze(target(servers.old));
    assert(r.findings.some((f) => f.category === 'version' && f.severity === 'medium' && /2012/.test(f.title)));
  });
  await t('analyze on closed port returns error, does not throw', async () => {
    const s = net.createServer(); const p = await listen(s); await new Promise((r) => s.close(r));
    const r = await m.analyze(target(p)); assert(r.error);
  });

  const rawSock = (port) => new Promise((res, rej) => { const s = net.connect(port, '127.0.0.1', () => res(s)); s.on('error', rej); });
  await t('wrap(): TLS 1.2 ClientHello through TDS gets a ServerHello', async () => {
    const w = await m.wrap(await rawSock(servers.on), { readTimeout: 2000 });
    const io = new IO(w, 2000);
    io.write(buildClientHello({ version: 0x0303, ciphers: [0xc02b, 0xc00a] }).record);
    const r = await io.read((b) => !!serverHelloOf(b));
    io.close();
    assert.equal(r.reason, 'match'); const sh = serverHelloOf(r.data);
    assert.equal(sh.version, 0x0303); assert.equal(sh.cipher, 0xc02b);
  });
  await t('wrap(): rejected cipher yields an alert (cipher enumeration works)', async () => {
    const w = await m.wrap(await rawSock(servers.off), { readTimeout: 2000 });
    const io = new IO(w, 2000);
    io.write(buildClientHello({ version: 0x0303, ciphers: [0x009c] }).record);
    const r = await io.read((b) => splitRecords(b).records.some((x) => x.type === 21));
    io.close();
    assert.equal(r.reason, 'match');
  });
  await t('wrap(): NOT_SUP server throws', async () => {
    const s = await rawSock(servers.notsup);
    await assert.rejects(() => m.wrap(s, { readTimeout: 2000 }), (e) => e.code === 'TDS_NOT_SUP');
    s.destroy();
  });
  await t('wrap(): strict passes the socket through', async () => {
    const s = await rawSock(servers.strict);
    assert.strictEqual(await m.wrap(s, { tdsStrict: true }), s); s.destroy();
  });

  // The project's real probe() path, unmodified: open() -> connect() -> net.connect is
  // intercepted so the socket it gets is wrap()'s adapter (simulates a one-line hook in open()).
  await t('conn.probe() over wrap() enumerates ciphers', async () => {
    const realConnect = net.connect;
    const { EventEmitter } = require('events');
    const hooked = servers.on;
    net.connect = (opts, ...rest) => {
      if (!opts || opts.port !== hooked) return realConnect.call(net, opts, ...rest);
      const shim = new EventEmitter();
      let inner = null;
      shim.setNoDelay = () => shim;
      shim.write = (d) => inner.write(d);
      shim.destroy = () => { if (inner) inner.destroy(); };
      const s = realConnect.call(net, opts);
      s.on('error', (e) => shim.emit('error', e));
      s.once('connect', async () => {
        try {
          inner = await m.wrap(s, { readTimeout: 2000 });
          for (const ev of ['data', 'close', 'error']) inner.on(ev, (...a) => shim.emit(ev, ...a));
          shim.emit('connect');
        } catch (e) { shim.emit('error', e); }
      });
      return shim;
    };
    try {
      // conn.js was loaded with the same `net` module object, so the override applies.
      delete require.cache[require.resolve('../src/tls/conn')];
      const { probe } = require('../src/tls/conn');
      const tg = { ...target(servers.on), service: 'mssql' };
      const accepted = [];
      for (const c of [0xc02b, 0xc00a, 0x009c, 0x002f]) {
        const r = await probe(tg, { version: 0x0303, ciphers: [c] }, { stopAtServerHello: true });
        if (r.serverHello) accepted.push(r.serverHello.cipher);
      }
      assert.deepEqual(accepted, [0xc02b, 0xc00a]);
      const full = await probe(tg, { version: 0x0303, ciphers: [0xc02b] });
      assert(full.certs && full.certs.length >= 1, 'certificate parsed'); assert(full.done);
    } finally { net.connect = realConnect; }
  });

  for (const s of [backend, plainTLS]) s.close();
  console.log(failed ? `${failed} failed` : `all ${results.length} passed`);
  process.exit(failed ? 1 : 0);
})();
