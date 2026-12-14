'use strict';
// Offline tests for src/pptp/pptp.js against an in-process fake PPTP server (RFC 2637).
// Run: node test/pptp.test.js
const assert = require('assert');
const net = require('net');
const p = require('../src/pptp/pptp');

let failed = 0;
const tests = [];
const t = (name, fn) => tests.push([name, fn]);

function sccrp({ result = 1, error = 0, host = 'gw01', vendor = 'Linux', fw = 0x0102, maxCh = 8 } = {}) {
  const b = Buffer.alloc(156);
  b.writeUInt16BE(156, 0); b.writeUInt16BE(1, 2); b.writeUInt32BE(0x1a2b3c4d, 4); b.writeUInt16BE(2, 8);
  b.writeUInt16BE(0x0100, 12); b[14] = result; b[15] = error;
  b.writeUInt32BE(1, 16); b.writeUInt32BE(1, 20); b.writeUInt16BE(maxCh, 24); b.writeUInt16BE(fw, 26);
  b.write(host, 28, 'latin1'); b.write(vendor, 92, 'latin1');
  return b;
}
function stopccrp() {
  const b = Buffer.alloc(16);
  b.writeUInt16BE(16, 0); b.writeUInt16BE(1, 2); b.writeUInt32BE(0x1a2b3c4d, 4); b.writeUInt16BE(4, 8); b[12] = 1;
  return b;
}

function fake(handler) {
  return new Promise((resolve) => {
    const log = [];
    const srv = net.createServer((c) => {
      let buf = Buffer.alloc(0);
      c.on('error', () => {});
      c.on('data', (d) => {
        buf = Buffer.concat([buf, d]);
        while (buf.length >= 2 && buf.length >= buf.readUInt16BE(0)) {
          const n = buf.readUInt16BE(0); const m = buf.subarray(0, n); buf = buf.subarray(n);
          log.push(m); handler(c, m);
          if (n === 0) break;
        }
      });
    });
    srv.listen(0, '127.0.0.1', () => resolve({ port: srv.address().port, log, close: () => srv.close() }));
  });
}
const rfcServer = (opts) => (c, m) => {
  assert.equal(m.readUInt32BE(4), 0x1a2b3c4d);
  const type = m.readUInt16BE(8);
  if (type === 1) { assert.equal(m.length, 156); assert.equal(m.readUInt16BE(12), 0x0100); c.write(sccrp(opts)); }
  if (type === 3) { assert.equal(m.length, 16); c.write(stopccrp()); c.end(); }
};
const target = (port) => ({ host: '127.0.0.1', port, transport: 'tcp', connectTimeout: 2000, readTimeout: 1500 });

t('SCCRQ wire format', () => {
  const b = p.buildSCCRQ();
  assert.equal(b.length, 156); assert.equal(b.readUInt16BE(0), 156); assert.equal(b.readUInt16BE(2), 1);
  assert.equal(b.readUInt32BE(4), 0x1a2b3c4d); assert.equal(b.readUInt16BE(8), 1); assert.equal(b.readUInt16BE(12), 0x0100);
  const s = p.buildStopCCRQ(); assert.equal(s.length, 16); assert.equal(s.readUInt16BE(8), 3); assert.equal(s[12], 1);
});
t('SCCRP parse', () => {
  const m = p.parseMessage(sccrp({ host: 'h', vendor: 'MikroTik', fw: 1 }));
  assert.equal(m.protocolVersion, '1.0'); assert.equal(m.resultCode, 1); assert.equal(m.hostName, 'h'); assert.equal(m.vendor, 'MikroTik');
  assert.deepEqual(m.framing, ['asynchronous']); assert.deepEqual(m.bearer, ['analog']); assert.equal(m.maxChannels, 8);
  assert.equal(p.parseMessage(sccrp().subarray(0, 100)), null);
  assert.throws(() => p.parseMessage(Buffer.from('HTTP/1.1 400 Bad Request\r\n\r\n')));
});
t('analyze: PPTP server -> high finding, details, Stop sent', async () => {
  const f = await fake(rfcServer({ host: 'vpn.example', vendor: 'Microsoft', fw: 0x0e00 }));
  try {
    const r = await p.analyze(target(f.port));
    assert.equal(r.encrypted, true); assert.deepEqual(r.protocolList, ['PPTP']);
    assert.equal(r.details.vendor, 'Microsoft'); assert.equal(r.details.hostName, 'vpn.example'); assert.equal(r.details.firmwareRevision, '0x0e00');
    assert.equal(r.details.stopReply, 'Stop-Control-Connection-Reply');
    assert(r.findings.some((x) => x.severity === 'high' && /MS-CHAPv2/.test(x.detail)));
    assert.deepEqual(f.log.map((m) => m.readUInt16BE(8)), [1, 3]);
    assert.equal(await p.detect(target(f.port)), true);
  } finally { f.close(); }
});
t('analyze: refused control connection still reported', async () => {
  const f = await fake(rfcServer({ result: 4 }));
  try {
    const r = await p.analyze(target(f.port));
    assert.equal(r.details.resultCode, 4); assert.equal(r.details.stopReply, null);
    assert(r.findings.some((x) => x.severity === 'high'));
    assert.deepEqual(f.log.map((m) => m.readUInt16BE(8)), [1]);
  } finally { f.close(); }
});
t('analyze: non-PPTP and closed ports', async () => {
  const srv = net.createServer((c) => { c.on('error', () => {}); c.end('HTTP/1.1 400 Bad Request\r\n\r\n'); });
  await new Promise((res) => srv.listen(0, '127.0.0.1', res));
  const port = srv.address().port;
  try {
    const r = await p.analyze(target(port));
    assert.equal(r.encrypted, null); assert.deepEqual(r.protocolList, []); assert(r.error);
    assert.equal(await p.detect(target(port)), false);
  } finally { srv.close(); }
  await new Promise((res) => setTimeout(res, 50));
  const r2 = await p.analyze(target(port));
  assert.equal(r2.details.state, 'closed');
});

(async () => {
  for (const [name, fn] of tests) {
    try { await fn(); console.log(`ok - ${name}`); } catch (e) { failed++; console.log(`not ok - ${name}\n  ${e.stack}`); }
  }
  process.exit(failed ? 1 : 0);
})();
