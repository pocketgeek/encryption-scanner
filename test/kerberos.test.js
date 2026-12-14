'use strict';
// Offline tests for src/kerberos/kerberos.js against an in-process fake KDC (TCP + UDP)
// implementing RFC 4120 AS-REQ error behaviour with AD- and MIT-like profiles.
// Run: node test/kerberos.test.js
const assert = require('assert');
const net = require('net');
const dgram = require('dgram');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const k = require('../src/kerberos/kerberos');

const { seq, ctx, app, int, gstr, octets, gtime, principal } = k.der;
const REALM = 'CORP.EXAMPLE.COM';
const SKEW = 600; // fake KDC clock runs 10 minutes ahead

// ---- fake KDC ----
const PROFILES = {
  ad: { krbtgt: 'revoked', Administrator: { etypes: [18, 17, 23], preauth: true } },
  adStrong: { krbtgt: 'revoked', Administrator: { etypes: [18, 17], preauth: true } },
  weak: { krbtgt: 'revoked', Administrator: { etypes: [18, 23, 3, 1], preauth: true } },
  mit: { [`krbtgt/${REALM}`]: { etypes: [18, 17, 16], preauth: false } },
  roast: { krbtgt: 'revoked', Administrator: { etypes: [18], preauth: false } },
  unknown: {}, // every principal unknown
};
function krbError(code, realm, { crealm, edata } = {}) {
  const items = [ctx(0, int(5)), ctx(1, int(30)), ctx(4, gtime(new Date(Date.now() + SKEW * 1000))), ctx(5, int(250000)), ctx(6, int(code))];
  if (crealm) items.push(ctx(7, gstr(crealm)));
  items.push(ctx(9, gstr(realm)), ctx(10, principal(2, ['krbtgt', realm])));
  if (edata) items.push(ctx(12, octets(edata)));
  return app(30, seq(...items));
}
function kdcHandle(profileName, msg, log) {
  const top = k.decode(msg);
  assert.equal(top.tag, 0x6a);
  const f = k.fields(k.decode(top.value));
  assert.equal(k.decInt(f[1]), 5); assert.equal(k.decInt(f[2]), 10);
  const b = k.fields(f[4]);
  const realm = b[2].value.toString();
  const cname = k.children(k.fields(b[1])[1]).map((x) => x.value.toString()).join('/');
  const sname = k.children(k.fields(b[3])[1]).map((x) => x.value.toString()).join('/');
  const etypes = k.children(b[8]).map(k.decInt);
  assert.equal(sname, `krbtgt/${realm}`);
  log.push({ realm, cname, etypes });
  if (profileName === 'toobig' && log.udp) return krbError(52, realm);
  const prof = PROFILES[profileName === 'toobig' ? 'ad' : profileName];
  if (realm !== REALM) return profileName === 'mit' ? krbError(6, realm) : krbError(68, realm, { crealm: REALM });
  const acct = prof[cname];
  if (!acct) return krbError(6, realm);
  if (acct === 'revoked') return krbError(18, realm);
  const common = etypes.filter((e) => acct.etypes.includes(e));
  if (!common.length) return krbError(14, realm);
  if (acct.preauth) {
    const info = seq(...common.map((e) => seq(ctx(0, int(e)), ...(e === 23 ? [] : [ctx(1, gstr(`${REALM}${cname}`))]))));
    const md = seq(seq(ctx(1, int(19)), ctx(2, octets(info))), seq(ctx(1, int(2)), ctx(2, octets(Buffer.alloc(0)))));
    return krbError(25, realm, { edata: md });
  }
  const encData = (e) => seq(ctx(0, int(e)), ctx(1, int(2)), ctx(2, octets(crypto.randomBytes(40))));
  const ticket = app(1, seq(ctx(0, int(5)), ctx(1, gstr(realm)), ctx(2, principal(2, ['krbtgt', realm])), ctx(3, encData(18))));
  return app(11, seq(ctx(0, int(5)), ctx(1, int(11)), ctx(3, gstr(realm)), ctx(4, principal(1, cname.split('/'))), ctx(5, ticket), ctx(6, encData(common[0]))));
}
async function fakeKDC(profileName, { tcp = true, udp = true } = {}) {
  const log = [];
  const res = { log, close: () => { if (res.tcp) res.tcp.close(); if (res.udp) res.udp.close(); } };
  if (tcp) {
    res.tcp = net.createServer((c) => {
      let buf = Buffer.alloc(0);
      c.on('error', () => {});
      c.on('data', (d) => {
        buf = Buffer.concat([buf, d]);
        if (buf.length < 4 || buf.length < 4 + buf.readUInt32BE(0)) return;
        log.udp = false;
        const out = kdcHandle(profileName, buf.subarray(4, 4 + buf.readUInt32BE(0)), log);
        const len = Buffer.alloc(4); len.writeUInt32BE(out.length);
        c.end(Buffer.concat([len, out]));
      });
    });
    await new Promise((r) => res.tcp.listen(0, '127.0.0.1', r));
    res.port = res.tcp.address().port;
  }
  if (udp) {
    res.udp = dgram.createSocket('udp4');
    res.udp.on('message', (m, rinfo) => { log.udp = true; res.udp.send(kdcHandle(profileName, m, log), rinfo.port, rinfo.address); });
    await new Promise((r) => res.udp.bind(res.port || 0, '127.0.0.1', r));
    res.port = res.port || res.udp.address().port;
  }
  return res;
}

let failed = 0; let passed = 0;
async function t(name, fn) {
  try { await fn(); passed++; console.log(`ok - ${name}`); }
  catch (e) { failed++; console.log(`not ok - ${name}\n  ${e.stack}`); }
}
const target = (port, extra = {}) => ({ host: 'dc1.corp.example.com', ip: '127.0.0.1', port, connectTimeout: 1500, readTimeout: 1500, stats: { ok: 0, failed: 0 }, ...extra });
const ids = (list) => list.map((x) => x.etype).sort((a, b) => a - b);

(async () => {
  await t('realm derivation', async () => {
    assert.deepEqual(k.realmCandidates({ host: 'dc1.corp.example.com' }), ['CORP.EXAMPLE.COM', 'EXAMPLE.COM']);
    assert.deepEqual(k.realmCandidates({ host: 'example.com' }), ['EXAMPLE.COM']);
    assert.deepEqual(k.realmCandidates({ host: '192.0.2.1' }), []);
    assert.deepEqual(k.realmCandidates({ host: 'x', realm: 'ad.local' }), ['AD.LOCAL']);
  });
  await t('DER INTEGER round trip', async () => {
    for (const n of [0, 1, 127, 128, 255, 256, 65535, -1, -128, -129, 2 ** 31 - 1, -(2 ** 31)]) assert.equal(k.decInt(k.decode(int(n))), n);
  });
  await t('AS-REQ structure', async () => {
    const m = k.buildASReq({ realm: REALM, cname: ['krbtgt'], etypes: [18, 23], nonce: 42 });
    const top = k.decode(m); assert.equal(top.tag, 0x6a); assert.equal(top.end, m.length);
    const body = k.fields(k.fields(k.decode(top.value))[4]);
    assert.equal(body[2].value.toString(), REALM); assert.equal(k.decInt(body[7]), 42);
    assert.deepEqual(k.children(body[8]).map(k.decInt), [18, 23]);
    assert.equal(body[5].value.toString(), '20370913024805Z');
  });
  await t('AS-REQ parses with openssl asn1parse (skipped if openssl absent)', async () => {
    let ok = true;
    try {
      const der = k.buildASReq({ realm: REALM, cname: ['krbtgt', REALM], cnameType: 2, etypes: k.PROBE_ETYPES });
      const out = execFileSync('openssl', ['asn1parse', '-inform', 'DER'], { input: der, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
      assert(/appl \[ 10 \]/.test(out) && /GENERALIZEDTIME/.test(out) && !/error/i.test(out));
    } catch (e) { if (e.code === 'ENOENT') ok = false; else throw e; }
    if (!ok) console.log('# openssl not found, skipped');
  });

  await t('AD-like KDC: Administrator fallback, RC4 high, salts, skew', async () => {
    const kdc = await fakeKDC('ad');
    try {
      assert.equal(await k.detect(target(kdc.port)), true);
      const r = await k.analyze(target(kdc.port));
      assert.equal(r.error, undefined);
      assert.equal(r.details.realm, REALM); assert.equal(r.details.principal, 'Administrator');
      assert.deepEqual(ids(r.details.etypesSupported), [17, 18, 23]);
      assert(ids(r.details.etypesUnsupported).includes(1));
      assert.equal(r.details.etypesSupported.find((x) => x.etype === 18).salt, `${REALM}Administrator`);
      assert(Math.abs(r.details.clockSkewSeconds - SKEW) <= 2, `skew ${r.details.clockSkewSeconds}`);
      assert(r.findings.some((f) => f.severity === 'high' && /RC4/.test(f.title)));
      assert(r.findings.some((f) => f.severity === 'low' && /clock/i.test(f.title)));
      assert(!r.findings.some((f) => f.severity === 'critical'));
      assert(!r.details.asrepPrincipals);
      assert.deepEqual(r.protocolList, ['Kerberos5']); assert.equal(r.encrypted, true);
      assert(kdc.log.every((x) => ['krbtgt', 'Administrator', `krbtgt/${REALM}`].includes(x.cname)), 'only fixed principals used');
    } finally { kdc.close(); }
  });
  await t('AES-only KDC: no weak findings', async () => {
    const kdc = await fakeKDC('adStrong');
    try {
      const r = await k.analyze(target(kdc.port));
      assert.deepEqual(ids(r.details.etypesSupported), [17, 18]);
      assert(!r.findings.some((f) => ['critical', 'high', 'medium'].includes(f.severity)));
      assert(r.findings.some((f) => /Only AES/.test(f.title)));
    } finally { kdc.close(); }
  });
  await t('DES accepted is critical (UDP transport)', async () => {
    const kdc = await fakeKDC('weak', { tcp: false });
    try {
      const r = await k.analyze(target(kdc.port, { transport: 'udp' }));
      assert.equal(r.details.transport, 'udp');
      assert.deepEqual(ids(r.details.etypesSupported), [1, 3, 18, 23]);
      assert(r.findings.some((f) => f.severity === 'critical' && /DES/.test(f.title)));
    } finally { kdc.close(); }
  });
  await t('MIT-like KDC: krbtgt/REALM, AS-REP flagged high, 3DES medium', async () => {
    const kdc = await fakeKDC('mit');
    try {
      const r = await k.analyze(target(kdc.port));
      assert.equal(r.details.principal, `krbtgt/${REALM}`);
      assert.deepEqual(ids(r.details.etypesSupported), [16, 17, 18]);
      assert.deepEqual(r.details.asrepPrincipals, [`krbtgt/${REALM}@${REALM}`]);
      assert(r.findings.some((f) => f.severity === 'high' && /AS-REP/.test(f.title)));
      assert(r.findings.some((f) => f.severity === 'medium' && /Triple-DES/.test(f.title)));
    } finally { kdc.close(); }
  });
  await t('AS-REP roastable Administrator', async () => {
    const kdc = await fakeKDC('roast');
    try {
      const r = await k.analyze(target(kdc.port));
      assert.deepEqual(r.details.asrepPrincipals, [`Administrator@${REALM}`]);
      assert(r.findings.some((f) => f.severity === 'high' && /Administrator/.test(f.detail)));
    } finally { kdc.close(); }
  });
  await t('WRONG_REALM referral is followed', async () => {
    const kdc = await fakeKDC('ad');
    try {
      const r = await k.analyze(target(kdc.port, { host: 'dc1.other.example.org' }));
      assert.equal(r.details.realm, REALM);
      assert.equal(r.details.attempts[0].result, 'KDC_ERR_WRONG_REALM');
    } finally { kdc.close(); }
  });
  await t('IP-only target uses WRONG_REALM to learn realm', async () => {
    const kdc = await fakeKDC('ad');
    try { const r = await k.analyze(target(kdc.port, { host: '127.0.0.1' })); assert.equal(r.details.realm, REALM); }
    finally { kdc.close(); }
  });
  await t('all principals unknown -> inconclusive', async () => {
    const kdc = await fakeKDC('unknown');
    try {
      const r = await k.analyze(target(kdc.port));
      assert.equal(r.details.inconclusive, true); assert.equal(r.details.etypesUnknown.length, k.PROBE_ETYPES.length);
      assert(r.findings.some((f) => /inconclusive/.test(f.title)));
    } finally { kdc.close(); }
  });
  await t('UDP RESPONSE_TOO_BIG switches to TCP', async () => {
    const kdc = await fakeKDC('toobig');
    try {
      const r = await k.analyze(target(kdc.port, { transport: 'udp' }));
      assert.equal(r.details.transport, 'tcp'); assert.deepEqual(ids(r.details.etypesSupported), [17, 18, 23]);
    } finally { kdc.close(); }
  });
  await t('TCP refused falls back to UDP', async () => {
    const kdc = await fakeKDC('ad', { tcp: false });
    try { const r = await k.analyze(target(kdc.port)); assert.equal(r.details.transport, 'udp'); assert.equal(r.details.principal, 'Administrator'); }
    finally { kdc.close(); }
  });
  await t('nothing listening: error, no throw; detect false', async () => {
    const s = net.createServer(); await new Promise((r) => s.listen(0, '127.0.0.1', r)); const p = s.address().port; await new Promise((r) => s.close(r));
    const tg = target(p, { readTimeout: 300 });
    assert.equal(await k.detect(tg), false);
    const r = await k.analyze(tg); assert(r.error);
  });

  console.log(failed ? `${failed} failed` : `all ${passed} passed`);
  process.exit(failed ? 1 : 0);
})();
