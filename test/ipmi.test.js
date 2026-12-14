'use strict';
// Offline tests for src/ipmi/ipmi.js against an in-process fake BMC (127.0.0.1 / ::1 only).
const assert = require('assert');
const dgram = require('dgram');
const ipmi = require('../src/ipmi/ipmi');
const { createBMC } = require('./fakes/ipmi');

let failed = 0;
const tests = [];
const t = (name, fn) => tests.push([name, fn]);

async function withBMC(cfg, fn, type = 'udp4') {
  const s = createBMC(cfg, type);
  const host = type === 'udp6' ? '::1' : '127.0.0.1';
  await new Promise((r) => s.bind(0, host, r));
  const target = { host, ip: host, port: s.address().port, readTimeout: 300, connectTimeout: 300 };
  try { return await fn(target, s); } finally { s.close(); }
}
const sev = (r, re) => r.findings.filter((f) => re.test(f.title)).map((f) => f.severity);

t('packet encodings', async () => {
  // Same bytes as nmap's ipmi-version probe (seq 0): RMCP, auth NONE, seq 0, sid 0, len 9, msg
  assert.equal(ipmi.getChannelAuthCaps(true, 4, 0).toString('hex'), '0600ff07000000000000000000092018c88100388e04b5');
  assert.equal(ipmi.asfPing(0).toString('hex'), '0600ff06000011be80000000');
  const o = ipmi.openSessionRequest(0x10, 0xa0a2a3a4, ipmi.CIPHER_SUITES[3]);
  assert.equal(o.length, 16 + 32); assert.equal(o[4], 0x06); assert.equal(o[5], 0x10); assert.equal(o.readUInt16LE(14), 32);
  assert.deepEqual([o[16 + 12], o[16 + 20], o[16 + 28]], [1, 1, 1]);
  assert.equal(Object.keys(ipmi.CIPHER_SUITES).length, 18);
  assert.deepEqual(ipmi.CIPHER_SUITES[17], [3, 4, 1]); assert.deepEqual(ipmi.CIPHER_SUITES[12], [2, 3, 1]);
});

t('parse auth caps bits', async () => {
  const c = ipmi.parseAuthCaps(Buffer.from([1, 0x95, 0x3f, 0x03, 0, 0, 0, 0]));
  assert.deepEqual(c.authTypes, { none: true, md2: false, md5: true, straightPassword: true, oem: false });
  assert(c.anonymousLogin && c.nullUsernames && c.nonNullUsernames && c.kgNonDefault);
  assert.equal(c.perMessageAuth, false); assert.equal(c.userLevelAuth, false); assert(c.ipmi20 && c.ipmi15);
});

t('hardened BMC: suites 3 and 17 only', async () => withBMC({ oemIana: 674, authTypes: 0x04, status: 0x04, suites: [3, 17] }, async (tg, s) => {
  assert.equal(await ipmi.detect(tg), true);
  const r = await ipmi.analyze(tg);
  assert(!r.error, r.error);
  assert.equal(r.details.presencePong.oemName, 'Dell');
  assert.deepEqual(r.protocolList, ['IPMI 1.5', 'IPMI 2.0']);
  assert.deepEqual(r.details.cipherSuites.filter((x) => x.accepted).map((x) => x.id), [3, 17]);
  assert.equal(r.details.cipherSuites.length, 18);
  assert(r.details.cipherSuites.filter((x) => !x.accepted).every((x) => x.status === 0x11));
  assert.equal(r.encrypted, true);
  assert.deepEqual(sev(r, /cipher suite 0/), []);
  assert.deepEqual(sev(r, /RAKP discloses/), ['high']);
  assert.deepEqual(sev(r, /MD5 authentication enabled/), ['medium']);
  assert(!s.log.some((l) => /^bad/.test(l)), s.log.join('\n'));
}));

t('insecure BMC: cipher 0, none/straight auth, anonymous', async () => withBMC({ authTypes: 0x11, status: 0x1b, suites: [0, 1, 2, 5] }, async (tg) => {
  const r = await ipmi.analyze(tg);
  assert.deepEqual(sev(r, /cipher suite 0 accepted/), ['critical']);
  assert.deepEqual(sev(r, /type NONE/), ['critical']);
  assert.deepEqual(sev(r, /straight password/), ['critical']);
  assert.deepEqual(sev(r, /Anonymous login/), ['critical']);
  assert.deepEqual(sev(r, /Null usernames/), ['high']);
  assert.deepEqual(sev(r, /Per-message/), ['medium']);
  assert.deepEqual(sev(r, /xRC4/), ['high']);
  assert.equal(r.encrypted, true, 'xRC4-40 is still confidentiality');
}));

t('no confidentiality suites -> not encrypted', async () => withBMC({ suites: [1, 2] }, async (tg) => {
  const r = await ipmi.analyze(tg, { ipmiCipherSuites: [0, 1, 2, 3, 17] });
  assert.equal(r.encrypted, false); assert.equal(r.details.cipherSuites.length, 5);
  assert.deepEqual(sev(r, /No encrypted IPMI/), ['high']);
}));

t('BMC rejecting the IPMI 2.0 bit falls back to 1.5 caps', async () => withBMC({ v2bit: false, suites: [] }, async (tg, s) => {
  const r = await ipmi.analyze(tg, { ipmiCipherSuites: [3] });
  assert(r.details.authCaps); assert(s.log.includes('authcaps v2=false priv=4'));
  assert(r.details.notes.some((n) => /0xcc/.test(n)));
}));

t('IPv6', async () => withBMC({ suites: [17] }, async (tg) => {
  const r = await ipmi.analyze(tg, { ipmiCipherSuites: [17] });
  assert.equal(r.details.cipherSuites[0].accepted, true);
}, 'udp6'));

t('closed port -> ECONNREFUSED reported as closed', async () => {
  const s = dgram.createSocket('udp4'); await new Promise((r) => s.bind(0, '127.0.0.1', r));
  const port = s.address().port; s.close();
  const r = await ipmi.analyze({ host: '127.0.0.1', port, readTimeout: 300 });
  assert.match(r.error, /closed/);
  assert.equal(await ipmi.detect({ host: '127.0.0.1', port, readTimeout: 300 }), false);
});

t('silent port -> no response error', async () => withBMC({ pong: false, authTypes: 0 }, async (tg, s) => {
  s.removeAllListeners('message');
  const r = await ipmi.analyze(tg);
  assert.match(r.error, /no response/);
}));

(async () => {
  for (const [name, fn] of tests) {
    try { await fn(); console.log(`ok - ${name}`); }
    catch (e) { failed++; console.log(`not ok - ${name}\n  ${e.stack}`); }
  }
  console.log(failed ? `# ${failed} failed` : `# all ${tests.length} passed`);
  process.exit(failed ? 1 : 0);
})();
