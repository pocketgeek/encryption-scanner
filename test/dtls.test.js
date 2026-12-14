'use strict';
// Offline tests for src/dtls/dtls.js: wire format, fragment reassembly, and full scans
// against an in-process scripted DTLS server on 127.0.0.1.
const assert = require('assert');
const dtls = require('../src/dtls/dtls');
const { createDTLS, parseCH } = require('./fakes/dtls');

const CERT = Buffer.from('MIIBczCCARigAwIBAgIUOIyVgpuuPjqujIquodCPEhyk+EMwCgYIKoZIzj0EAwIwFDESMBAGA1UEAwwJZHRscy50ZXN0MB4XDTI2MTIxNDE5MjQyOVoXDTM2MTIxMTE5MjQyOVowFDESMBAGA1UEAwwJZHRscy50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEigICB2PSJAQzoT9gTn156JFfyIsV/SC9tHNU2FIYKHrzMmhXLvVbm+fLe/bIIQni1H1Weya15r6Oh0ocFxYVJKNIMEYwHQYDVR0OBBYEFGzGQjtDagnTTR3xpg0OsMkzGaJNMA8GA1UdEwEB/wQFMAMBAf8wFAYDVR0RBA0wC4IJZHRscy50ZXN0MAoGCCqGSM49BAMCA0kAMEYCIQCA5qd0/1pDVfXz4nSCKC3nlOUfUNqY1/2aVNkxaGwX5gIhAMtvAyJ2aio/Py+udUvh7B2ySQzaGuHGr39ozq/2UeH5', 'base64');

let failed = 0;
const tests = [];
const t = (name, fn) => tests.push([name, fn]);

async function withServer(cfg, fn) {
  const s = createDTLS({ cert: CERT, ...cfg });
  await new Promise((r) => s.bind(0, '127.0.0.1', r));
  const target = { host: '127.0.0.1', ip: '127.0.0.1', port: s.address().port, readTimeout: 300, connectTimeout: 300 };
  try { return await fn(target, s); } finally { s.close(); }
}

t('record and handshake header encoding', () => {
  const r = dtls.record(22, 0xfeff, 1, 0x010203040506, Buffer.from('abcd', 'hex'));
  assert.equal(r.toString('hex'), '16feff0001010203040506' + '0002abcd');
  const h = dtls.hsMessage(1, 5, Buffer.from('0102', 'hex'));
  assert.equal(h.toString('hex'), '01000002' + '0005' + '000000' + '000002' + '0102');
  const recs = dtls.parseRecords(Buffer.concat([r, dtls.record(21, 0xfefd, 0, 7, Buffer.from([2, 40]))]));
  assert.equal(recs.length, 2);
  assert.deepEqual([recs[0].epoch, recs[0].seq, recs[1].type, recs[1].seq], [1, 0x010203040506, 21, 7]);
});

t('DTLS ClientHello: version, cookie, suites, extensions', () => {
  const ch = dtls.buildDtlsClientHello({ version: 0xfefd, ciphers: [0xc02b, 0x002f], cookie: Buffer.from('beef', 'hex'), sni: 'example.com' });
  const p = parseCH(ch);
  assert.equal(p.version, 0xfefd);
  assert.equal(p.cookie.toString('hex'), 'beef');
  assert.deepEqual(p.ciphers, [0xc02b, 0x002f]);
  assert.ok(p.exts.has(0) && p.exts.has(13) && p.exts.has(23) && p.exts.has(0xff01));
  const ch10 = parseCH(dtls.buildDtlsClientHello({ version: 0xfeff, ciphers: [0x002f] }));
  assert.equal(ch10.version, 0xfeff); assert.equal(ch10.cookie.length, 0); assert.ok(!ch10.exts.has(13));
  const ch13 = parseCH(dtls.buildDtlsClientHello({ version: 0xfefc, ciphers: [0x1301], groups: [29], keyShares: [{ group: 29, key: Buffer.alloc(32, 9) }] }));
  assert.equal(ch13.version, 0xfefd);
  assert.equal(ch13.exts.get(43).toString('hex'), '02fefc');
  const extra = dtls.appendExtensions(dtls.buildDtlsClientHello({ version: 0xfefd, ciphers: [0x2f] }), [Buffer.from('002c0004000201ff', 'hex')]);
  assert.equal(parseCH(extra).exts.get(44).toString('hex'), '000201ff');
});

t('fragment reassembly (out of order, overlapping)', () => {
  const body = Buffer.from([...Array(300).keys()].map((i) => i & 0xff));
  const fr = (off, len) => Buffer.concat([Buffer.from([11, 0, 1, 44, 0, 3]), Buffer.from([0, off >> 8, off & 0xff, 0, len >> 8, len & 0xff]), body.subarray(off, off + len)]);
  const ra = new dtls.Reassembler();
  ra.addRecord(fr(200, 100)); assert.equal(ra.complete().length, 0); assert.ok(ra.partial());
  ra.addRecord(Buffer.concat([fr(0, 120), fr(100, 110)]));
  const m = ra.complete();
  assert.equal(m.length, 1); assert.equal(m[0].seq, 3); assert.ok(m[0].body.equals(body)); assert.ok(!ra.partial());
});

t('handshake: cookie round-trip, lost flight retransmit, fragmented certificate', async () => {
  await withServer({ suites: [0xc02b], dropFirstFlight: true, fragment: true }, async (target, s) => {
    const r = await dtls.handshake(target, { version: 0xfefd, ciphers: [0xc02f, 0xc02b], timeout: 300 });
    assert.ok(r.ok, JSON.stringify(r.error || r.alert));
    assert.equal(r.cipher, 0xc02b); assert.ok(r.hvr); assert.equal(r.cookieLen, 8);
    assert.ok(r.done); assert.equal(r.certs.length, 1); assert.ok(r.certs[0].equals(CERT));
    assert.equal(s.stats.dropped, 1); assert.ok(s.stats.hellos >= 3);
  });
});

t('handshake: alert and refused port', async () => {
  await withServer({ suites: [0xc02b] }, async (target) => {
    const r = await dtls.handshake(target, { version: 0xfefd, ciphers: [0x002f], timeout: 300 });
    assert.equal(r.alert, 'handshake_failure'); assert.ok(!r.ok);
  });
  const port = await withServer({ suites: [] }, async (target) => target.port);
  const r = await dtls.handshake({ ip: '127.0.0.1', port }, { version: 0xfefd, ciphers: [0x2f], timeout: 300, tries: 2 });
  assert.ok(r.refused || r.timeout);
});

t('analyze: version detection, enumeration, server preference, findings', async () => {
  const suites = [0xc02b, 0xc00a, 0x0033, 0x002f, 0xc006, 0x000a];
  await withServer({ versions: [0xfefd, 0xfeff], suites, serverPref: true, dhSuites: [0x0033], dhBits: 1024, fragment: true }, async (target) => {
    assert.equal(await dtls.detect(target), true);
    const r = await dtls.analyze({ ...target, host: 'dtls.test', sni: 'dtls.test' }, { timeout: 300 });
    assert.ok(!r.error, r.error);
    assert.equal(r.service, 'dtls'); assert.equal(r.encrypted, true);
    assert.deepEqual(r.protocolList, ['DTLS1.0', 'DTLS1.2']);
    const v12 = r.details.versions['DTLS1.2'];
    assert.deepEqual(v12.ciphers.map((c) => c.id), suites);
    assert.equal(v12.preference, 'server');
    assert.equal(r.details.versions['DTLS1.3'].supported, false);
    assert.equal(v12.ciphers.find((c) => c.id === 0x0033).kxDetail.bits, 1024);
    assert.equal(v12.ciphers.find((c) => c.id === 0xc02b).kxDetail.groupName, 'secp256r1');
    assert.equal(r.details.cookie.helloVerifyRequest, true);
    assert.equal(r.details.features.extendedMasterSecret, true);
    assert.equal(r.details.features.secureRenegotiation, true);
    assert.equal(r.details.cert.chain[0].subject.CN, 'dtls.test');
    assert.equal(r.details.cert.hostMatch, true);
    const titles = r.findings.map((f) => `${f.severity}:${f.title}`);
    assert.ok(titles.includes('medium:DTLS 1.0 supported'), titles);
    assert.ok(titles.includes('critical:NULL (unencrypted) cipher suites'), titles);
    assert.ok(titles.includes('medium:64-bit block ciphers (SWEET32)'), titles);
    assert.ok(titles.includes('medium:DH parameters below 2048 bits (1024)'), titles);
    assert.ok(titles.includes('info:Self-signed certificate'), titles);
    assert.ok(!titles.some((x) => x.includes('No server cipher order')));
  });
});

t('analyze: client preference, no cookie, missing EMS / reneg', async () => {
  await withServer({ versions: [0xfefd], suites: [0xc02f, 0xc030], cookie: false, ems: false, reneg: false }, async (target) => {
    const r = await dtls.analyze(target, { timeout: 300 });
    assert.deepEqual(r.protocolList, ['DTLS1.2']);
    assert.equal(r.details.versions['DTLS1.2'].preference, 'client');
    const titles = r.findings.map((f) => `${f.severity}:${f.title}`);
    assert.ok(titles.includes('low:No server cipher order on DTLS1.2'), titles);
    assert.ok(titles.includes('low:No HelloVerifyRequest cookie'), titles);
    assert.ok(titles.includes('medium:Secure renegotiation not supported'), titles);
    assert.ok(titles.includes('low:Extended Master Secret not supported'), titles);
  });
});

t('DTLS 1.3: HelloRetryRequest cookie, suite enumeration, encrypted records', async () => {
  await withServer({ versions: [0xfefd, 0xfefc], suites: [0xc02b], suites13: [0x1302, 0x1301], hrr13: true }, async (target) => {
    const r = await dtls.handshake(target, { version: 0xfefc, ciphers: [0x1301, 0x1302, 0x1303], timeout: 300 });
    assert.ok(r.ok, r.error || r.alert); assert.ok(r.hrr); assert.equal(r.hrrGroup, 24);
    assert.equal(r.version, 0xfefc); assert.equal(r.cipher, 0x1302); assert.ok(r.encrypted13);
    const a = await dtls.analyze(target, { timeout: 300 });
    assert.deepEqual(a.protocolList, ['DTLS1.2', 'DTLS1.3']);
    const v13 = a.details.versions['DTLS1.3'];
    assert.deepEqual(v13.ciphers.map((c) => c.id).sort(), [0x1301, 0x1302]);
    assert.equal(v13.helloRetryRequest, true); assert.equal(v13.group, 'secp384r1');
    assert.ok(!a.findings.some((f) => f.title === 'DTLS 1.3 not supported'));
  });
});

t('analyze / detect: silent port', async () => {
  await withServer({ silent: true, suites: [] }, async (target) => {
    assert.equal(await dtls.detect({ ...target, readTimeout: 150 }, { timeout: 150 }), false);
    const r = await dtls.analyze(target, { timeout: 150 });
    assert.equal(r.encrypted, false); assert.ok(r.error);
  });
});

(async () => {
  for (const [name, fn] of tests) {
    try { await fn(); console.log(`ok - ${name}`); } catch (e) { failed++; console.log(`not ok - ${name}\n  ${e.stack}`); }
  }
  if (failed) { console.log(`${failed} test(s) failed`); process.exit(1); }
})();
