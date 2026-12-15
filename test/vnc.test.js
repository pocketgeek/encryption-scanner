'use strict';
// Offline tests for src/vnc/vnc.js against an in-process fake RFB server (127.0.0.1 only).
// The TLS part relays to `openssl s_server` when the openssl binary is available.
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, execFileSync } = require('child_process');
const vnc = require('../src/vnc/vnc');
const { connect } = require('../src/tls/conn');
const { buildClientHello } = require('../src/tls/hello');
const { splitRecords, splitHandshake, parseServerHello } = require('../src/tls/parser');
const { createServer } = require('./fakes/vnc');

let failed = 0;
const tests = [];
const t = (name, fn) => tests.push([name, fn]);

async function withServer(cfg, fn) {
  const srv = createServer(cfg);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const target = { host: '127.0.0.1', ip: '127.0.0.1', port: srv.address().port, connectTimeout: 2000, readTimeout: 2000, connectRetries: 0, stats: null };
  try { return await fn(target, srv); } finally { srv.close(); }
}
const sev = (r, re) => r.findings.filter((f) => re.test(f.title)).map((f) => f.severity);

t('version parsing and vendor hints', async () => {
  assert.deepEqual(vnc.parseVersion(Buffer.from('RFB 003.889\n')), { major: 3, minor: 889, raw: '003.889' });
  assert.equal(vnc.parseVersion(Buffer.from('SSH-2.0-xx\r\n')), null);
  assert.match(vnc.vendorHint({ major: 3, minor: 889 }), /Apple/);
  assert.match(vnc.vendorHint({ major: 5, minor: 0 }), /RealVNC/);
  assert.equal(vnc.replyVersion({ major: 3, minor: 889 }).str, '003.008');
  assert.equal(vnc.replyVersion({ major: 3, minor: 5 }).str, '003.003');
});

t('detect: RFB yes, other no', async () => {
  await withServer({ types: [2] }, async (tg) => assert.equal(await vnc.detect(tg), true));
  const net = require('net');
  const s = net.createServer((c) => c.end('SSH-2.0-OpenSSH_9\r\n'));
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  try { assert.equal(await vnc.detect({ host: '127.0.0.1', port: s.address().port, connectTimeout: 1000, readTimeout: 1000 }), false); } finally { s.close(); }
});

t('3.8 None + VNC auth', async () => withServer({ types: [1, 2] }, async (tg) => {
  const r = await vnc.analyze(tg);
  assert.deepEqual(r.details.securityTypes.map((x) => x.id), [1, 2]);
  assert.deepEqual(r.protocolList, ['RFB 3.8']);
  assert.equal(r.encrypted, false); assert.equal(r.tls, false);
  assert.deepEqual(sev(r, /without authentication/), ['critical']);
  assert.deepEqual(sev(r, /DES challenge/), ['high']);
}));

t('3.3 server-chosen type, Apple banner treated as 3.8', async () => {
  await withServer({ version: '003.003', type33: 2 }, async (tg) => {
    const r = await vnc.analyze(tg);
    assert.equal(r.details.negotiatedVersion, '003.003'); assert.deepEqual(r.details.securityTypes.map((x) => x.id), [2]);
    assert.deepEqual(sev(r, /RFB 3.3 only/), ['low']);
  });
  await withServer({ version: '003.889', types: [30, 2] }, async (tg) => {
    const r = await vnc.analyze(tg);
    assert.match(r.details.vendorHint, /Apple/); assert.equal(r.details.negotiatedVersion, '003.008');
    assert.equal(r.encrypted, false, 'ARD + VNC auth: cleartext type still offered');
  });
  await withServer({ version: '003.889', types: [30] }, async (tg) => assert.equal((await vnc.analyze(tg)).encrypted, true));
});

t('refusal reason is reported', async () => withServer({ reason: 'Too many security failures' }, async (tg) => {
  const r = await vnc.analyze(tg);
  assert.equal(r.details.failureReason, 'Too many security failures'); assert(!r.error);
  assert.match(r.inconclusive, /Too many security failures$/); assert.equal(r.encrypted, null, 'not known, rather than no');
  assert.deepEqual(r.protocolList, ['RFB 3.8']);
}));

t('Tight capabilities', async () => withServer({ types: [16], tight: { tunnels: [{ code: 0, vendor: 'TGHT', name: 'NOTUNNEL' }], auth: [{ code: 2, vendor: 'STDV', name: 'VNCAUTH_' }, { code: 129, vendor: 'TGHT', name: 'ULGNAUTH' }] } }, async (tg, srv) => {
  const r = await vnc.analyze(tg);
  assert.deepEqual(r.details.tight.auth.map((a) => a.code), [2, 129]);
  assert.equal(r.details.tight.tunnels[0].name, 'NOTUNNEL');
  assert(srv.log.includes('tunnel 0'));
  assert.deepEqual(sev(r, /DES challenge/), ['high']);
}));

t('VeNCrypt subtypes and classification', async () => {
  await withServer({ types: [19], vencrypt: { subtypes: [262, 261, 256] } }, async (tg) => {
    const r = await vnc.analyze(tg);
    assert.equal(r.details.vencrypt.version, '0.2');
    assert.deepEqual(r.details.vencrypt.subtypes.map((x) => x.name), ['X509Plain', 'X509Vnc', 'Plain']);
    assert.deepEqual(sev(r, /Plain offered/), ['critical']);
    assert.equal(r.encrypted, false); assert.equal(r.tls, true);
    assert.equal(r.details.tlsPath.subtype, 261); assert.equal(r.details.tlsPath.anonymous, false);
  });
  await withServer({ types: [19], vencrypt: { subtypes: [258, 259] } }, async (tg) => {
    const r = await vnc.analyze(tg);
    assert.equal(r.encrypted, true);
    assert.deepEqual(sev(r, /anonymous TLS subtypes/), ['medium']);
    assert(r.details.tlsPath.anonymous && r.details.tlsPath.anonCipherSuites.length > 5);
  });
  await withServer({ types: [19], vencrypt: { version: [0, 1], subtypes: [261] } }, async (tg) => {
    const r = await vnc.analyze(tg);
    assert.equal(r.details.vencrypt.version, '0.1'); assert.deepEqual(r.details.vencrypt.subtypes.map((x) => x.id), [261]);
  });
});

t('closed port -> error, no throw', async () => {
  const r = await vnc.analyze({ host: '127.0.0.1', port: 1, connectTimeout: 1000, readTimeout: 1000 });
  assert(r.error); assert.equal(r.service, 'vnc');
});

t('wrap refuses when no TLS type', async () => withServer({ types: [2] }, async (tg) => {
  const sock = await connect(tg.ip, tg.port, 2000);
  await assert.rejects(vnc.wrap(sock, tg), /no TLS security type/);
}));

// ---------- TLS over wrap() via openssl s_server ----------
function haveOpenSSL() { try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); return true; } catch { return false; } }

async function startSServer(args) {
  const port = 20000 + Math.floor(Math.random() * 20000);
  const p = spawn('openssl', ['s_server', '-accept', `127.0.0.1:${port}`, '-quiet', ...args], { stdio: ['pipe', 'ignore', 'pipe'] });
  let err = ''; p.stderr.on('data', (d) => { err += d; });
  for (let i = 0; i < 50; i++) {
    await new Promise((r) => setTimeout(r, 100));
    const ok = await new Promise((r) => { const s = require('net').connect(port, '127.0.0.1'); s.on('connect', () => { s.destroy(); r(true); }); s.on('error', () => r(false)); });
    if (ok) return { p, port };
    if (p.exitCode !== null) throw new Error(`s_server exited: ${err}`);
  }
  p.kill(); throw new Error(`s_server did not start: ${err}`);
}

async function helloOverWrap(cfg, ciphers) {
  return withServer(cfg, async (tg) => {
    const sock = await connect(tg.ip, tg.port, 2000);
    const w = await vnc.wrap(sock, tg);
    const ch = buildClientHello({ version: 0x0303, ciphers, extensions: true });
    w.write(ch.record);
    const data = await new Promise((resolve) => {
      let buf = Buffer.alloc(0);
      const timer = setTimeout(() => resolve(buf), 3000);
      w.on('data', (d) => {
        buf = Buffer.concat([buf, d]);
        const { records } = splitRecords(buf);
        const hs = Buffer.concat(records.filter((r) => r.type === 22).map((r) => r.payload));
        if (splitHandshake(hs).msgs.length || records.some((r) => r.type === 21)) { clearTimeout(timer); resolve(buf); }
      });
    });
    w.destroy();
    const { records } = splitRecords(data);
    assert(records.length, 'no TLS records received');
    assert.equal(records[0].type, 22, `expected handshake, got record type ${records[0].type}`);
    const msg = splitHandshake(records[0].payload).msgs[0];
    assert.equal(msg.type, 2);
    return { sh: parseServerHello(msg.body), via: w.vncTLS };
  });
}

if (haveOpenSSL()) {
  t('wrap(): VeNCrypt X509Vnc -> openssl s_server ServerHello', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vnctest-'));
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', path.join(dir, 'k.pem'),
      '-out', path.join(dir, 'c.pem'), '-days', '1', '-subj', '/CN=fakevnc'], { stdio: 'ignore' });
    const s = await startSServer(['-cert', path.join(dir, 'c.pem'), '-key', path.join(dir, 'k.pem'), '-no_tls1_3']);
    try {
      const r = await helloOverWrap({ types: [2, 19], vencrypt: { subtypes: [258, 261, 262] }, tlsBackend: s.port }, [0xc02b, 0xc02c, 0xc009, 0xc023]);
      assert.equal(r.via.subtype, 261); assert.equal(r.sh.version, 0x0303); assert.equal(r.sh.cipher, 0xc02b);
    } finally { s.p.kill(); fs.rmSync(dir, { recursive: true, force: true }); }
  });
  t('wrap(): anonymous TLS (type 18 and VeNCrypt TLSVnc) -> ADH ServerHello', async () => {
    const s = await startSServer(['-nocert', '-no_tls1_3', '-cipher', 'aNULL:@SECLEVEL=0']);
    try {
      const anon = Object.keys(vnc.ANON_SUITES).map(Number);
      const r1 = await helloOverWrap({ types: [18], tlsBackend: s.port }, anon);
      assert.equal(r1.via.type, 18); assert(vnc.ANON_SUITES[r1.sh.cipher], `cipher ${r1.sh.cipher.toString(16)}`);
      const r2 = await helloOverWrap({ types: [19], vencrypt: { subtypes: [258] }, tlsBackend: s.port }, anon);
      assert.equal(r2.via.subtype, 258); assert(vnc.ANON_SUITES[r2.sh.cipher]);
    } finally { s.p.kill(); }
  });
} else console.log('# openssl not found: skipping TLS relay tests');

(async () => {
  for (const [name, fn] of tests) {
    try { await fn(); console.log(`ok - ${name}`); }
    catch (e) { failed++; console.log(`not ok - ${name}\n  ${e.stack}`); }
  }
  console.log(failed ? `# ${failed} failed` : `# all ${tests.length} passed`);
  process.exit(failed ? 1 : 0);
})();
