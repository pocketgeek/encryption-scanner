'use strict';
// Offline tests for src/snmp/snmp.js against an in-process fake agent (127.0.0.1 / ::1 only).
const assert = require('assert');
const dgram = require('dgram');
const snmp = require('../src/snmp/snmp');
const { createAgent } = require('./fakes/snmp');

let failed = 0;
const tests = [];
const t = (name, fn) => tests.push([name, fn]);

async function withAgent(cfg, fn, type = 'udp4') {
  const s = createAgent(cfg, type);
  const host = type === 'udp6' ? '::1' : '127.0.0.1';
  await new Promise((r) => s.bind(0, host, r));
  const target = { host, ip: host, port: s.address().port, readTimeout: 300 };
  try { return await fn(target, s); } finally { s.close(); }
}
const sev = (r, re) => r.findings.filter((f) => re.test(f.title)).map((f) => f.severity);

t('BER round trip and known discovery bytes', async () => {
  const { int, decInt, oid, decOid } = snmp.ber;
  for (const n of [0, 1, 127, 128, 255, 256, 65507, 2147483647, -1, -128, -129]) assert.equal(decInt(snmp.readTLV(int(n)).value), n);
  assert.equal(oid('1.3.6.1.2.1.1.1.0').toString('hex'), '06082b06010201010100');
  assert.equal(decOid(snmp.readTLV(oid('1.3.6.1.4.1.2636.3.1.2')).value), '1.3.6.1.4.1.2636.3.1.2');
  const p = snmp.v3Discovery(0x3039, 0x010932);
  // msgID 12345, maxSize 65507, flags reportable, USM, empty engine/user, empty GetRequest
  assert.equal(p.toString('hex'), '303b020103300f02023039020300ffe3040104020103' + '0410300e0400020100020100040004000400'
    + '301304000400a00d0203010932020100020100' + '3000');
  const m = snmp.parseMessage(p);
  assert.equal(m.version, 3); assert.equal(m.msgId, 12345); assert.equal(m.flags, 4); assert.equal(m.pdu.requestId, 0x010932);
});

t('engine ID decoding', async () => {
  const mac = snmp.decodeEngineId(Buffer.from('800000090300' + '1a2b3c4d5e'.padEnd(10, '0') + '6f', 'hex'));
  assert.equal(mac.enterpriseName, 'Cisco'); assert.equal(mac.format, 'MAC'); assert.equal(mac.mac, '00:1a:2b:3c:4d:5e');
  const ip = snmp.decodeEngineId(Buffer.from('8000063601c0a80101', 'hex'));
  assert.equal(ip.format, 'IPv4'); assert.equal(ip.address, '192.168.1.1');
  const txt = snmp.decodeEngineId(Buffer.concat([Buffer.from('8000a4f704', 'hex'), Buffer.from('router-1')]));
  assert.equal(txt.format, 'text'); assert.equal(txt.text, 'router-1');
  const ns = snmp.decodeEngineId(Buffer.from('80001f888011223344aabbccdd', 'hex'));
  assert.equal(ns.enterpriseName, 'Net-SNMP'); assert.equal(ns.format, 'enterprise-specific');
  assert.equal(snmp.decodeEngineId(Buffer.from('000000090102030405060708', 'hex')).format, 'legacy (RFC 1910)');
});

t('v3 discovery report parsed; v1/v2c inconclusive', async () => withAgent({ engineId: Buffer.from('8000000903001a2b3c4d5e', 'hex'), boots: 12, time: 90061 }, async (tg, s) => {
  assert.equal(await snmp.detect(tg), true);
  const r = await snmp.analyze(tg);
  assert(!r.error, r.error);
  assert.deepEqual(r.protocolList, ['SNMPv3']);
  assert.equal(r.details.v3.engineId.mac, '00:1a:2b:3c:4d:5e'); assert.equal(r.details.v3.engineBoots, 12);
  assert.equal(r.details.v3.uptime, '1d 1h 1m'); assert.equal(r.details.v3.reportName, 'usmStatsUnknownEngineIDs');
  assert.equal(r.details.v1v2c.status, 'inconclusive');
  assert.equal(r.encrypted, true);
  assert(s.log.some((l) => /^v2c scan-/.test(l)), 'random community probe sent');
  assert(!s.log.some((l) => /^bad/.test(l)), s.log.join('\n'));
}));

t('no community guessing unless supplied', async () => withAgent({ communities: { public: 'ro' } }, async (tg, s) => {
  await snmp.analyze(tg);
  assert(!s.log.some((l) => / public$/.test(l)), 'public must not be tried by default');
}));

t('supplied communities: public critical, custom high', async () => withAgent({ communities: { public: 'ro', s3cret: 'ro' }, v1: false, sysDescr: 'Fake Router OS 1.2' }, async (tg) => {
  const r = await snmp.analyze(tg, { snmpCommunities: ['public', 's3cret', 'nope'] });
  const byC = Object.fromEntries(r.details.communities.map((c) => [c.community, c]));
  assert.equal(byC.public.v2c, true); assert.equal(byC.public.v1, false); assert.equal(byC.public.sysDescr, 'Fake Router OS 1.2');
  assert.equal(byC.nope.v2c, false);
  assert.deepEqual(sev(r, /"public"/), ['critical']); assert.deepEqual(sev(r, /"s3cret"/), ['high']);
  assert.deepEqual(r.protocolList, ['SNMPv3', 'SNMPv2c']);
  assert.equal(r.encrypted, false);
}));

t('agent answering any community -> confirmed v1/v2c', async () => withAgent({ v3: false, anyCommunity: true }, async (tg) => {
  const r = await snmp.analyze(tg);
  assert.deepEqual(r.protocolList, ['SNMPv1', 'SNMPv2c']);
  assert.deepEqual(sev(r, /arbitrary community/), ['high']);
  assert.equal(r.encrypted, false);
}));

t('IPv6', async () => withAgent({}, async (tg) => assert.deepEqual((await snmp.analyze(tg)).protocolList, ['SNMPv3']), 'udp6'));

t('closed port and silent agent', async () => {
  const s = dgram.createSocket('udp4'); await new Promise((r) => s.bind(0, '127.0.0.1', r));
  const port = s.address().port; s.close();
  assert.match((await snmp.analyze({ host: '127.0.0.1', port, readTimeout: 300 })).error, /closed/);
  await withAgent({ v3: false }, async (tg) => {
    const r = await snmp.analyze(tg);
    assert.match(r.error, /no response/); assert.equal(await snmp.detect(tg), false);
  });
});

(async () => {
  for (const [name, fn] of tests) {
    try { await fn(); console.log(`ok - ${name}`); }
    catch (e) { failed++; console.log(`not ok - ${name}\n  ${e.stack}`); }
  }
  console.log(failed ? `# ${failed} failed` : `# all ${tests.length} passed`);
  process.exit(failed ? 1 : 0);
})();
