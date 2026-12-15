'use strict';
// Offline self-tests (no network). Run: npm test
const assert = require('assert');
const { suiteInfo, ssl2Info, SUITES, LEGACY_SUITE_IDS } = require('../src/tls/ciphers');
const { buildClientHello, buildSSLv2Hello } = require('../src/tls/hello');
const { splitRecords, splitHandshake, parseServerHello } = require('../src/tls/parser');
const { parsePorts, buildTargets } = require('../src/targets');
const { grade } = require('../src/grading');

let n = 0;
const pending = [];
const t = (name, fn) => {
  const r = fn();
  if (r && typeof r.then === 'function') { pending.push(r.then(() => { n++; console.log(`ok - ${name}`); }, (e) => { console.error(`not ok - ${name}\n${e.stack || e}`); process.exitCode = 1; })); return; }
  n++; console.log(`ok - ${name}`);
};

t('cipher registry size', () => assert(SUITES.size > 330, `only ${SUITES.size}`));
t('classify strong', () => {
  const c = suiteInfo(0xc02f);
  assert.equal(c.kx, 'ECDHE'); assert.equal(c.auth, 'RSA'); assert.equal(c.cipher, 'AES');
  assert.equal(c.bits, 128); assert.equal(c.mode, 'GCM'); assert.equal(c.strength, 'strong');
});
t('classify export', () => { const c = suiteInfo(0x0003); assert(c.export); assert.equal(c.strength, 'insecure'); assert.equal(c.bits, 40); });
t('classify 3DES weak', () => { const c = suiteInfo(0x000a); assert.equal(c.strength, 'weak'); assert.equal(c.blockBits, 64); });
t('classify anon', () => assert.equal(suiteInfo(0x0034).auth, 'none'));
t('classify CBC acceptable', () => assert.equal(suiteInfo(0xc013).strength, 'acceptable'));
t('classify TLS1.3', () => { const c = suiteInfo(0x1301); assert(c.tls13); assert.equal(c.strength, 'strong'); });
t('classify SSLv2', () => { const c = ssl2Info(0x0700c0); assert.equal(c.cipher, '3DES'); assert.equal(ssl2Info(0x020080).strength, 'insecure'); });
t('no unknown ciphers in registry', () => {
  const bad = [...SUITES.values()].filter((c) => c.cipher === '?' && !/SHA(256|384)_SHA|NULL/.test(c.name));
  assert.deepEqual(bad.map((c) => c.name), []);
});
t('no TLS1.3 suites in legacy pool', () => assert(!LEGACY_SUITE_IDS.includes(0x1301)));

t('ClientHello structure', () => {
  const h = buildClientHello({ version: 0x0303, ciphers: [0xc02f, 0x002f], sni: 'example.com' });
  const { records } = splitRecords(h.record);
  assert.equal(records.length, 1); assert.equal(records[0].type, 22);
  const { msgs } = splitHandshake(records[0].payload);
  assert.equal(msgs[0].type, 1);
  assert.equal(msgs[0].body.readUInt16BE(0), 0x0303);
  assert(h.handshake.length < 256 || h.handshake.length >= 512, 'padding window avoided');
  assert(h.record.includes(Buffer.from('example.com')));
});
t('SSLv3 hello has no extensions', () => {
  const h = buildClientHello({ version: 0x0300, ciphers: [0x000a] });
  // 4 hdr + 2 ver + 32 rnd + 1 sid + 2+2 ciphers + 1+1 comp = 45
  assert.equal(h.handshake.length, 45);
  assert.equal(h.record.readUInt16BE(1), 0x0300);
});
t('SSLv2 hello header', () => {
  const b = buildSSLv2Hello([0x010080, 0x0700c0]);
  assert(b[0] & 0x80); assert.equal(b[2], 1); assert.equal(b.readUInt16BE(3), 2);
});
t('parse ServerHello', () => {
  const body = Buffer.concat([Buffer.from([3, 3]), Buffer.alloc(32, 7), Buffer.from([0]), Buffer.from([0xc0, 0x2f, 0]),
    Buffer.from([0, 5, 0xff, 0x01, 0, 1, 0])]);
  const sh = parseServerHello(body);
  assert.equal(sh.cipher, 0xc02f); assert.equal(sh.version, 0x0303); assert(sh.extensions.has(0xff01));
});

t('ports', () => {
  const p = parsePorts('443, 8000-8002, 2525/smtp');
  assert.equal(p.length, 5); assert.equal(p.find((x) => x.port === 2525).service, 'smtp');
});
t('targets', () => {
  const ports = parsePorts('443');
  const { hosts, errors } = buildTargets('10.0.0.0/30\n10.0.1.5-7\nexample.com:8443,25/smtp\n[::1]:443\n# comment', '10.0.1.6', ports);
  assert.deepEqual(errors, []);
  const names = hosts.map((h) => h.host);
  assert.deepEqual(names, ['10.0.0.1', '10.0.0.2', '10.0.1.5', '10.0.1.7', 'example.com', '::1']);
  const ex = hosts.find((h) => h.host === 'example.com');
  assert.deepEqual(ex.ports, [{ port: 8443, transport: 'tcp', service: null }, { port: 25, transport: 'tcp', service: 'smtp' }]);
});
t('per-target ports override defaults', () => {
  const def = parsePorts('22, 443');
  const { hosts, errors } = buildTargets('a.example : 80 - 82, 8443\n10.9.9.0/31:25/smtp\nb.example\n10.1.1.1:', '', def);
  assert.deepEqual(hosts.find((h) => h.host === 'a.example').ports.map((p) => p.port), [80, 81, 82, 8443]);
  assert.deepEqual(hosts.find((h) => h.host === 'b.example').ports.map((p) => p.port), [22, 443]);
  assert.deepEqual(hosts.find((h) => h.host === '10.9.9.0').ports, [{ port: 25, transport: 'tcp', service: 'smtp' }]);
  assert.equal(errors.length, 1); assert(/line 4/.test(errors[0]));
});
t('grading', () => {
  const g = grade({ protocols: { SSLv3: { supported: true, ciphers: [{ ...suiteInfo(0x000a) }] }, 'TLS1.2': { supported: true, ciphers: [{ ...suiteInfo(0xc02f) }] } }, features: {} });
  assert.equal(g.grade, 'C');
  assert(g.findings.some((f) => /SSL 3.0/.test(f.title)));
});

const ssh = require('../src/ssh/ssh');
const sshAlg = require('../src/ssh/algorithms');
t('SSH KEXINIT round trip', () => {
  const lists = { kex: ['curve25519-sha256'], hostkey: ['ssh-ed25519'], cipher: ['aes128-ctr'], mac: ['hmac-sha2-256'], compression: ['none'] };
  const pkt = ssh.packet(ssh.kexinitPayload(lists));
  assert.equal((pkt.length) % 8, 0);
  const { payloads } = ssh.splitPackets(pkt);
  const k = ssh.parseKexinit(payloads[0]);
  assert.deepEqual(k.kex, ['curve25519-sha256', 'ext-info-c']); assert.deepEqual(k.cipherS2C, ['aes128-ctr']);
});
t('SSH host key parse (ed25519)', () => {
  const str = (b) => Buffer.concat([Buffer.from([0, 0, 0, b.length]), b]);
  const blob = Buffer.concat([str(Buffer.from('ssh-ed25519')), str(Buffer.alloc(32, 1))]);
  const k = ssh.parseHostKey(blob);
  assert.equal(k.keyType, 'Ed25519'); assert(k.fingerprint.startsWith('SHA256:'));
});
t('SSH ratings', () => {
  assert.equal(sshAlg.rate(sshAlg.CIPHER, 'arcfour').strength, 'insecure');
  assert.equal(sshAlg.rate(sshAlg.HOSTKEY, 'ssh-ed25519-cert-v01@openssh.com').strength, 'strong');
  assert.equal(sshAlg.rate(sshAlg.KEX, 'diffie-hellman-group1-sha1').strength, 'insecure');
});
t('SSH grading: SSH-1 and Terrapin', () => {
  const g = grade({ ssh: { ssh1: true, ssh2: true, banner: 'SSH-1.99-x', hostKeys: [], features: { terrapinVulnerable: true },
    algorithms: { kex: [sshAlg.rate(sshAlg.KEX, 'curve25519-sha256')], hostkey: [], cipher: [], mac: [], compression: [] } } });
  assert.equal(g.grade, 'F'); assert(g.findings.some((f) => /Terrapin/.test(f.title)));
});

const ike = require('../src/ike/ike');
const rdp = require('../src/rdp/rdp');
const { upstreamServers } = require('../src/dns');
t('IKEv2 IKE_SA_INIT structure', () => {
  const spi = Buffer.alloc(8, 7);
  const p = ike.v2Packet(spi, ike.fullSets(), 19);
  assert.equal(p.readUInt32BE(24), p.length); assert.equal(p[17], 0x20); assert.equal(p[18], 34); assert.equal(p[16], 33);
  const parsed = ike.parseV2(p);
  assert.equal(parsed.keGroup, 19);
});
t('IKEv1 Main Mode structure', () => {
  const p = ike.v1Packet(Buffer.alloc(8, 1), 2, [[1, ike.v1SA([[[7, 256], 4, 1, 14]])]]);
  const parsed = ike.parseV1(p);
  assert.equal(parsed.version, 0x10); assert.equal(parsed.selected[1], 7); assert.equal(parsed.selected[14], 256); assert.equal(parsed.selected[4], 14);
});
t('RDP PDUs', () => {
  assert.equal(rdp.connectionRequest(3).toString('hex'), '030000130ee000000000000100080003000000');
  const m = rdp.mcsConnectInitial(0x03, 0);
  assert.equal(m.readUInt16BE(2), m.length);
  const i = m.indexOf(Buffer.from([0x02, 0xc0, 0x0c, 0x00])); assert.equal(m.readUInt32LE(i + 4), 3);
});
t('RDP proprietary key parse', () => {
  const le = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
  const mod = Buffer.alloc(64, 0x11); mod[63] = 0xc0;
  const rsa = Buffer.concat([Buffer.from('RSA1'), le(72), le(512), le(63), le(65537), mod, Buffer.alloc(8)]);
  const blob = Buffer.concat([le(1), le(1), le(1), Buffer.from([6, 0, rsa.length, 0]), rsa]);
  const k = rdp.parseServerCert(blob);
  assert.equal(k.bits, 512); assert.equal(k.type, 'proprietary');
});
t('DNS servers from config', () => assert.deepEqual(upstreamServers('9.9.9.9, 1.1.1.1').servers, ['9.9.9.9', '1.1.1.1']));
// ---- trust, changes, plaintext, probe helpers ----
const fs = require('fs');
const path = require('path');
const { verifyChain } = require('../src/trust');
const der = (n) => fs.readFileSync(path.join(__dirname, 'fixtures', `${n}.der`));
const pemOf = (b) => `-----BEGIN CERTIFICATE-----\n${b.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----`;
t('chain trust: complete chain to an added CA', () => {
  const r = verifyChain([der('leaf'), der('int')], pemOf(der('ca')));
  assert.equal(r.status, 'trusted'); assert.equal(r.extraCA, true); assert.equal(r.path.length, 3);
});
t('chain trust: missing intermediate', () => assert.equal(verifyChain([der('leaf')], pemOf(der('ca'))).status, 'incomplete-chain'));
t('chain trust: unknown root', () => assert.equal(verifyChain([der('leaf'), der('int'), der('ca')], '').status, 'untrusted-root'));
t('chain trust: self-signed', () => assert.equal(verifyChain([der('ca')], '').status, 'self-signed'));
t('chain trust: wrong intermediate does not verify', () => assert.notEqual(verifyChain([der('leaf'), der('ca')], pemOf(der('ca'))).status, 'trusted'));

const { diffScans } = require('../src/changes');
t('change detection: certificate, host key, grade, new weakness, endpoints', () => {
  const cert = (fp) => ({ chain: [{ fingerprintSHA256: fp, subject: { text: 'CN=a' }, issuer: { text: 'CN=ca' }, key: { type: 'EC', bits: 256 }, notAfter: '2030-01-01' }] });
  const prev = { results: [
    { host: 'a', ip: '1.1.1.1', port: 443, grade: 'A', cert: cert('aa'), findings: [] },
    { host: 'a', ip: '1.1.1.1', port: 22, grade: 'A', ssh: { hostKeys: [{ type: 'ssh-ed25519', fingerprint: 'SHA256:x' }] }, findings: [] },
    { host: 'a', ip: '1.1.1.1', port: 25, grade: 'A', findings: [] },
  ] };
  const cur = [
    { host: 'a', ip: '1.1.1.1', port: 443, grade: 'C', cert: cert('bb'), findings: [{ severity: 'high', category: 'cipher', title: 'RC4 offered' }] },
    { host: 'a', ip: '1.1.1.1', port: 22, grade: 'A', ssh: { hostKeys: [{ type: 'ssh-ed25519', fingerprint: 'SHA256:y' }] }, findings: [] },
    { host: 'a', ip: '1.1.1.1', port: 8443, grade: 'A', findings: [] },
  ];
  const ch = diffScans(prev, cur);
  const titles = ch.map((c) => c.title).join('|');
  for (const want of ['Certificate changed', 'SSH host key changed', 'Grade dropped A → C', 'New weakness: RC4 offered', 'New endpoint', 'no longer found']) assert(titles.includes(want), want);
  assert.equal(ch.find((c) => /host key/.test(c.title)).severity, 'high');
  assert(cur[0].changes.length >= 3);
});

const plain = require('../src/plaintext');
t('plaintext identification', () => {
  assert.equal(plain.identify(2323, null, Buffer.from([0xff, 0xfd, 0x18])), 'telnet');
  assert.equal(plain.identify(21, 'ftp', Buffer.from('220 hi\r\n')), 'ftp');
  assert.equal(plain.identify(8080, null, Buffer.alloc(0)), 'http');
  assert.equal(plain.identify(12345, null, Buffer.from('xyz')), null);
  assert.equal(plain.plaintextFindings('telnet')[0].severity, 'critical');
  assert.equal(plain.httpFindings({ status: 301, location: 'https://x/', redirectsToHttps: true })[0].severity, 'info');
  assert.equal(plain.hstsFindings({ status: 200, hsts: null })[0].title, 'No HSTS header');
});

const { formatPorts } = require('../src/targets');
const { applyToTargets, fromBanner } = require('../src/probe');
t('UDP port syntax and formatting', () => {
  const ps = parsePorts('22,80-83,161/udp,500/ike,1194/tcp/openvpn');
  assert.deepEqual(ps.find((p) => p.port === 500), { port: 500, transport: 'udp', service: 'ike' });
  assert.equal(ps.find((p) => p.port === 1194).transport, 'tcp');
  assert.equal(formatPorts(ps), '22,80-83,1194/openvpn,161/udp,500/udp/ike');
});
t('probe results applied to targets', () => {
  const ports = [{ port: 22, transport: 'tcp' }, { port: 443, transport: 'tcp' }, { port: 161, transport: 'udp', service: 'snmp' }];
  let r = applyToTargets('# c\n10.0.0.0/24\nhost.example:80\n', 'host.example', ports, formatPorts);
  assert.equal(r.line, 'host.example:22,443,161/udp/snmp'); assert.equal(r.replaced, 'host.example:80');
  assert.equal(r.text, '# c\n10.0.0.0/24\nhost.example:22,443,161/udp/snmp\n');
  r = applyToTargets('10.0.0.1\n', '2001:db8::1', ports.slice(0, 1), formatPorts);
  assert.equal(r.text, '10.0.0.1\n[2001:db8::1]:22\n');
  assert.equal(fromBanner(Buffer.from('SSH-2.0-OpenSSH_9.9\r\n')).service, 'ssh');
  assert.equal(fromBanner(Buffer.from('* OK IMAP4rev1 ready\r\n')).service, 'imap');
});

t('probe time estimate', () => {
  const { estimateSeconds, Probe } = require('../src/probe');
  assert.equal(estimateSeconds({ udpCount: 65535 }), 804);           // 256 at a time × 1.5 s × 2 tries + second pass
  assert.equal(estimateSeconds({ tcpCount: 65535 }), 492);           // 400 at a time × 1.5 s × 2 tries
  assert.equal(estimateSeconds({ udpCount: 22 }), 5);                // short list: handshakes + payload
  const e = new Probe('t', { host: 'x', tcp: '1-1024', udp: 'all' }, {}).estimate();
  assert.equal(e.tcpCount, 1024); assert.equal(e.udpCount, 65535); assert.equal(e.listsSilentUdp, false);
});

t('PDF writer: valid structure, xref offsets, wrapping, multi-page report', () => {
  const { Doc, wrap } = require('../src/pdf');
  const { reportPDF } = require('../src/report');
  const d = new Doc({ footer: (p, n) => `page ${p} of ${n}` });
  d.heading('Test (with parens) and \\ backslash → arrow');
  for (let i = 0; i < 120; i++) d.paragraph(`Line ${i} café`);
  const buf = d.toBuffer({ title: 'x' });
  const s = buf.toString('latin1');
  assert(s.startsWith('%PDF-1.4') && s.trimEnd().endsWith('%%EOF'));
  const startxref = Number(s.match(/startxref\n(\d+)/)[1]);
  assert.equal(s.slice(startxref, startxref + 4), 'xref');
  const offs = [...s.slice(startxref).matchAll(/^(\d{10}) 00000 n $/gm)].map((m) => Number(m[1]));
  offs.forEach((o, i) => assert.equal(s.slice(o, o + `${i + 1} 0 obj`.length), `${i + 1} 0 obj`));
  assert(Number(s.match(/\/Type \/Pages .*\/Count (\d+)/)[1]) >= 3);
  assert(wrap('a'.repeat(300), 'F1', 9, 100).length > 1);
  const r = reportPDF({ id: 't', status: 'completed', results: [{ host: 'h', port: 443, encrypted: true, grade: 'F', protocolList: ['SSLv3'],
    findings: [{ severity: 'critical', category: 'protocol', title: 'SSL 3.0 supported', detail: 'POODLE' }] }] }, { filters: {} });
  assert(r.toString('latin1').startsWith('%PDF-'));
});

t('PDF report: the findings list is complete, and table cells can carry a severity tag', () => {
  const { Doc } = require('../src/pdf');
  const { reportPDF, findingSummary } = require('../src/report');
  const f = (severity, title, category = 'cipher') => ({ severity, category, title, detail: '' });
  const rows = [];
  // 30 different low findings on one endpoint: more than the 20 the list used to stop at
  rows.push({ host: 'a', port: 443, encrypted: true, grade: 'A-', findings: Array.from({ length: 30 }, (_, i) => f('low', `Finding number ${i + 1}`)) });
  rows.push({ host: 'b', port: 443, encrypted: true, grade: 'F', findings: [f('critical', 'SSL 3.0 supported'), f('medium', 'Weak DH (1024 bits)'), f('info', 'Server software'), f('low', 'Finding number 1')] });
  rows.push({ host: 'c', port: 443, encrypted: true, grade: 'B', findings: [f('high', 'Weak DH (768 bits)'), f('medium', 'Certificate expired (chain #2)', 'certificate')] });
  rows.push({ host: 'd', port: 80, encrypted: false, plaintext: true, grade: 'A', findings: [f('info', 'HTTP redirects to HTTPS', 'plaintext')] });
  const list = findingSummary(rows);
  assert.equal(list.length, 34, 'every finding, not the most common 20');
  assert.deepEqual(list.slice(0, 3), [{ title: 'SSL 3.0 supported', severity: 'critical', endpoints: 1 }, { title: 'Weak DH', severity: 'high', endpoints: 2 },
    { title: 'Certificate expired', severity: 'medium', endpoints: 1 }], 'most severe first; one line per finding, at its worst severity');
  assert.deepEqual(list[3], { title: 'Finding number 1', severity: 'low', endpoints: 2 }, 'then the most frequent');
  assert.deepEqual(list[list.length - 1], { title: 'HTTP redirects to HTTPS', severity: 'info', endpoints: 1 }, 'a note on an unencrypted port is listed');
  assert(!list.some((x) => x.title === 'Server software'), 'other informational notes are not');
  // the report with the long list, and with an endpoint row of 30 tagged findings, is still a valid multi-page PDF
  const pdf = reportPDF({ id: 't', status: 'completed', results: rows }, { filters: {} }).toString('latin1');
  assert(pdf.startsWith('%PDF-') && pdf.trimEnd().endsWith('%%EOF')); assert(Number(pdf.match(/\/Type \/Pages .*\/Count (\d+)/)[1]) >= 2);
  // a tagged line wraps in the room the tag leaves, and only its first line carries the tag
  const d = new Doc();
  const before = d.ops.length; const y0 = d.y;
  d.table([{ title: 'Findings', width: 150 }], [[{ lines: [{ text: 'a finding with a title long enough that it has to wrap onto further lines', tag: { text: 'CRITICAL', bg: '#b3261e', width: 60 } }, { text: 'short', tag: { text: 'LOW', bg: '#6b6b6b', width: 60 } }] }]]);
  const plain = new Doc(); const p0 = plain.y;
  plain.table([{ title: 'Findings', width: 150 }], [[{ lines: [{ text: 'a finding with a title long enough that it has to wrap onto further lines' }, { text: 'short' }] }]]);
  assert(d.y - y0 > plain.y - p0, 'less room for the text, so more lines');
  assert(d.ops.length - before > plain.ops.length, 'the tags are drawn');
  // a table's heading stays with its column titles and first row: near the foot of a page all three move on together
  const tall = [[{ lines: Array.from({ length: 12 }, (_, i) => ({ text: `line ${i}` })) }]];
  const k = new Doc(); k.y = k.bottom - 100; // room for the heading and the titles, not for the 12-line row
  k.table([{ title: 'T', width: 1 }], tall, { heading: 'Kept together' });
  assert.equal(k.pages.length, 2); assert.equal(k.pages[0].length, 0, 'nothing is left behind on the first page');
  const fits = new Doc(); fits.y = fits.bottom - 250;
  fits.table([{ title: 'T', width: 1 }], tall, { heading: 'Fits' });
  assert.equal(fits.pages.length, 1, 'no page break when it all fits');
});

t('PDF report: endpoints are grouped by host, and hosts sorted by name or address', () => {
  const { Doc } = require('../src/pdf');
  const { byHost, reportPDF } = require('../src/report');
  const row = (host, ip, port, over = {}) => ({ host, ip, port, transport: 'tcp', findings: [], ...over });
  const rows = [
    row('10.0.0.10', '10.0.0.10', 443), row('zeta.example', '10.0.0.5', 443), row('10.0.0.2', '10.0.0.2', 22),
    row('10.0.0.5', '10.0.0.5', 443, { found: 'address' }), row('zeta.example', '10.0.0.5', 80), row('zeta.example', '10.0.0.5', 443, { transport: 'udp' }),
    row('10.0.0.7', '10.0.0.7', 8443, { ptr: ['Alpha.example'] }), row('10.0.0.7', '10.0.0.7', 22, { ptr: ['Alpha.example'] }),
    row('multi.example', '10.0.0.30', 443), row('multi.example', '10.0.0.4', 443), row('host10.example', '10.0.0.40', 80), row('host2.example', '10.0.0.41', 80),
  ];
  assert.deepEqual(byHost(rows).map((r) => `${r.host}@${r.ip}:${r.port}${r.transport === 'udp' ? '/udp' : ''}`), [
    '10.0.0.2@10.0.0.2:22', '10.0.0.10@10.0.0.10:443', // no name: by address, in number order, ahead of the names
    '10.0.0.7@10.0.0.7:22', '10.0.0.7@10.0.0.7:8443', // listed under its reverse name, Alpha.example; ports in number order
    'host2.example@10.0.0.41:80', 'host10.example@10.0.0.40:80',
    'multi.example@10.0.0.4:443', 'multi.example@10.0.0.30:443', // one name on two addresses, in address order
    'zeta.example@10.0.0.5:80', 'zeta.example@10.0.0.5:443', 'zeta.example@10.0.0.5:443/udp', '10.0.0.5@10.0.0.5:443', // scanned by address: still with its host
  ]);
  assert.equal(rows[0].host, '10.0.0.10', 'the results themselves keep their order');
  assert(reportPDF({ id: 't', status: 'completed', results: rows }, { filters: {} }).toString('latin1').startsWith('%PDF-'));
  // in a table, a value the rows of a group repeat is drawn once, and again where the group continues on a new page
  const draw = (merge, startY) => {
    const d = new Doc({ embedFonts: false }); if (startY) d.y = startY(d);
    d.table([{ title: 'Host', width: 100, merge }, { title: 'Port', width: 1 }], [['one', '22'], ['one', '80'], ['one', '443'], ['two', '22']].map(([h, p]) => ({ group: h, cells: [h, p] })));
    return d;
  };
  const count = (d, text) => d.pages.map((ops) => ops.join('\n')).join('\n').split(`(${text})`).length - 1;
  assert.equal(count(draw(false), 'one'), 3); assert.equal(count(draw(true), 'one'), 1); assert.equal(count(draw(true), 'two'), 1); assert.equal(count(draw(true), '443'), 1);
  const split = draw(true, (d) => d.bottom - 60); // room for the titles and two rows, so the third "one" row starts a page
  assert.equal(split.pages.length, 2); assert.equal(count(split, 'one'), 2, 'shown again at the top of the new page');
});

t('PDF fonts: embedded subset TrueType with ToUnicode; bidi and OpenType shaping; standard-font fallback', () => {
  const { Doc } = require('../src/pdf');
  const { TrueTypeFont, loadFont } = require('../src/ttf');
  const ft = loadFont(path.join(__dirname, '..', 'fonts', 'DejaVuSans.ttf'));
  assert(ft && ft.glyphFor(0x416) > 0 && ft.glyphFor(0x41) > 0); // Ж, A
  const sub = ft.subset([0, ft.glyphFor(0x41), ft.glyphFor(0x1fb)]); // ǻ is a composite glyph
  assert(sub.order.length > 3 && sub.font.length < 20000);
  assert.throws(() => new TrueTypeFont(sub.font, 'subset')); // subset intentionally has no cmap
  const d = new Doc();
  assert(d.usesEmbeddedFonts);
  d.paragraph('Ελληνικά Русский café ✔ → ≥');
  const pdfText = d.toBuffer().toString('latin1');
  assert(/\/Subtype \/CIDFontType2/.test(pdfText) && /\/FontFile2/.test(pdfText) && /\/ToUnicode/.test(pdfText) && /[A-Z]{6}\+DejaVuSans/.test(pdfText));
  const { bidiRuns, shapeRun } = require('../src/shape');
  // bidi: numbers stay left-to-right inside RTL text, bracket pairs mirror and stay in the RTL run
  assert.deepEqual(bidiRuns('port 443 עמוד 12 (שלום) end').map((r) => r.text), ['port 443 ', ' (שלום)', '12', 'עמוד ', ' end']);
  // Arabic: joined forms from the font's GSUB, visual order reversed, lam-alef ligature
  const iso = ['ب', 'ي', 'ت'].map((c) => ft.glyphFor(c.codePointAt(0)));
  const ar = shapeRun(ft, 'بيت', true).glyphs;
  assert.equal(ar.length, 3); assert.equal(ar[0].text, 'ت'); assert(ar.every((g, k) => g.g !== iso[2 - k]));
  assert.equal(shapeRun(ft, 'لا', true).glyphs.length, 1);
  // combining accent is positioned by GPOS over its base (no advance of its own)
  const acc = shapeRun(ft, 'e\u0301', false);
  assert.equal(acc.width, ft.advance(ft.glyphFor(0x65)));
  // Indic (only when a Devanagari font is installed)
  const deva = ['/usr/share/fonts/google-droid-sans-fonts/DroidSansDevanagari-Regular.ttf', '/usr/share/fonts/google-noto/NotoSansDevanagari-Regular.ttf'].map(loadFont).find(Boolean);
  if (deva) {
    assert.deepEqual(shapeRun(deva, 'कि', false).glyphs.map((g) => g.text), ['ि', 'क']);           // pre-base vowel sign reordered
    assert.equal(shapeRun(deva, 'क्ष', false).glyphs.length, 1);                                  // conjunct
    assert.deepEqual(shapeRun(deva, 'धर्म', false).glyphs.map((g) => g.text), ['ध', 'म', 'र्']);  // reph after its base
  }
  const legacy = new Doc({ embedFonts: false });
  legacy.paragraph('café');
  assert(/\/BaseFont \/Helvetica/.test(legacy.toBuffer().toString('latin1')));
});

t('Local names: NetBIOS node status parsing, mDNS reverse names, private address check', () => {
  const { parseNbstat, nbstatQuery, arpaName, isLocalAddress } = require('../src/localnames');
  const q = nbstatQuery(0x1234);
  assert.equal(q.length, 50); assert.equal(q.readUInt16BE(0), 0x1234); assert.equal(q.readUInt16BE(46), 0x21);
  // response: header, answer name (echo of query name), NBSTAT RR with two names and a MAC
  const name = q.subarray(12, 46);
  const ent = (n, suffix, flags) => { const b = Buffer.alloc(18, 0x20); b.write(n, 0, 'latin1'); b[15] = suffix; b.writeUInt16BE(flags, 16); return b; };
  const rd = Buffer.concat([Buffer.from([2]), ent('WORKGROUP', 0x00, 0x8400), ent('BACKUP', 0x00, 0x0400), Buffer.from([0x3c, 0x2a, 0xf4, 0x96, 0x5e, 0xa2])]);
  const hdr = Buffer.alloc(12); hdr.writeUInt16BE(0x1234, 0); hdr.writeUInt16BE(0x8400, 2); hdr.writeUInt16BE(1, 6);
  const rr = Buffer.alloc(10); rr.writeUInt16BE(0x21, 0); rr.writeUInt16BE(1, 2); rr.writeUInt16BE(rd.length, 8);
  const st = parseNbstat(Buffer.concat([hdr, name, rr, rd]));
  assert.deepEqual(st.names.map((x) => [x.name, x.group]), [['WORKGROUP', true], ['BACKUP', false]]);
  assert.equal(st.mac, '3c:2a:f4:96:5e:a2');
  assert.equal(arpaName('192.168.1.9'), '9.1.168.192.in-addr.arpa');
  assert(arpaName('fe80::1').endsWith('.8.e.f.ip6.arpa'));
  assert(isLocalAddress('192.168.1.5') && isLocalAddress('10.1.2.3') && isLocalAddress('fd00::1') && !isLocalAddress('8.8.8.8'));
});

t('Split DNS: per-network servers chosen by domain, default route and reverse lookups', async () => {
  const { serverPlan, _setLinks } = require('../src/dns');
  _setLinks([
    { ifname: 'wg0', servers: ['10.9.0.1'], domains: ['corp.example'], search: ['corp.example'], defaultRoute: false },
    { ifname: 'wg1', servers: ['10.8.0.1'], domains: ['dev.corp.example'], search: [], defaultRoute: false },
    { ifname: 'eth0', servers: ['192.0.2.53'], domains: [], search: [], defaultRoute: true },
  ]);
  try {
    const ifs = async (n, o) => (await serverPlan(n, {}, o)).map((g) => g.ifname);
    assert.deepEqual(await ifs('a.dev.corp.example'), ['wg1', 'wg0', 'eth0']); // longest domain match first
    assert.deepEqual(await ifs('host.corp.example'), ['wg0', 'eth0']);
    assert.deepEqual(await ifs('www.example.org'), ['eth0']);
    assert.deepEqual(await ifs('10.1.2.3', { ptr: true }), ['eth0', 'wg0', 'wg1']); // reverse: every network
    assert.deepEqual((await serverPlan('host.corp.example', { dnsServers: '9.9.9.9' })).map((g) => g.source), ['config']);
    // configured servers: one group by default, one per server with "ask all DNS servers"
    const two = { dnsServers: '192.0.2.1, 198.51.100.1' };
    assert.deepEqual((await serverPlan("x.example", { ...two, dnsQueryAll: false })).map((g) => g.servers), [['192.0.2.1', '198.51.100.1']]);
    assert.deepEqual((await serverPlan('x.example', { ...two, dnsQueryAll: true })).map((g) => g.servers), [['192.0.2.1'], ['198.51.100.1']]);
    assert.deepEqual((await serverPlan('10.1.2.3', { ...two, dnsQueryAll: true }, { ptr: true })).length, 2);
  } finally { _setLinks(null); }
});

t('resolv.conf search domains (fallback without systemd-resolved)', () => {
  const { resolvConfSearch } = require('../src/dns');
  assert.deepEqual(resolvConfSearch('# x\nnameserver 10.0.0.1\nsearch Corp.Example. lab.example\noptions ndots:1\n'), ['corp.example', 'lab.example']);
  assert.deepEqual(resolvConfSearch('domain home.arpa\nnameserver 1.1.1.1\n'), ['home.arpa']);
  assert.deepEqual(resolvConfSearch('search a.example\nsearch b.example\n'), ['b.example']); // last line wins, as in glibc
  assert.deepEqual(resolvConfSearch('nameserver 1.1.1.1\n'), []);
});

t('virtualization ports: Proxmox, VMware ESXi / vCenter / Horizon', async () => {
  const { negotiate, serviceFromBanner, DEFAULT_SERVICES, STARTTLS } = require('../src/tls/starttls');
  const plain = require('../src/plaintext');
  const fakeIO = (banner) => ({ readUntil: async () => Buffer.from(banner), write: () => { throw new Error('authd preamble must not write'); } });
  const ok = '220 VMware Authentication Daemon Version 1.10: SSL Required, ServerDaemonProtocol:SOAP, MKSDisplayProtocol:VNC , VMXARGS supported, NFCSSL supported/t\r\n';
  await negotiate('vmware-authd', fakeIO(ok), 'esx.example');
  await assert.rejects(negotiate('vmware-authd', fakeIO('220 VMware Authentication Daemon Version 1.00\r\n'), 'esx'), /does not require SSL/);
  await assert.rejects(negotiate('vmware-authd', fakeIO('220 ProFTPD ready\r\n'), 'esx'), /authd banner refused/);
  assert.equal(serviceFromBanner(Buffer.from(ok)), 'vmware-authd');
  assert(STARTTLS.has('vmware-authd'));
  assert.equal(DEFAULT_SERVICES[8006], 'https'); assert.equal(DEFAULT_SERVICES[8007], 'https');
  assert.equal(DEFAULT_SERVICES[902], 'vmware-authd'); assert.equal(DEFAULT_SERVICES[5480], 'https'); assert.equal(DEFAULT_SERVICES[5989], 'wbem-https');
  assert.equal(plain.identify(427, undefined, null), 'slp'); assert.equal(plain.identify(5988, undefined, null), 'wbem');
  assert.equal(plain.identify(902, 'vmware-authd', Buffer.from('220 VMware Authentication Daemon Version 1.00\r\n')), 'vmware-authd');
  assert.match(plain.plaintextFindings('slp')[0].detail, /ESXiArgs/);
  const ports = require('../src/store').DEFAULT_CONFIG.ports.split(/,\s*/);
  for (const p of ['8006', '8007', '902', '5480', '5989', '427']) assert(ports.includes(p), `default ports lack ${p}`);
});

t('plain HTTP: login prompts and forms are found and graded', async () => {
  const http = require('http');
  const plain = require('../src/plaintext');
  const { gradeFindings } = require('../src/grading');
  const pages = {
    '/basic': (q, r) => { r.writeHead(401, { 'WWW-Authenticate': 'Basic realm="Router admin"' }); r.end('no'); },
    '/digest': (q, r) => { r.writeHead(401, { 'WWW-Authenticate': 'Digest realm="cam", nonce="x", qop="auth"' }); r.end(); },
    '/ntlm': (q, r) => { r.writeHead(401, [['WWW-Authenticate', 'Negotiate'], ['WWW-Authenticate', 'NTLM']]); r.end(); },
    '/form': (q, r) => r.end('<html><form method=post action="/do-login"><input name=u><input type="password" name=p></form></html>'),
    '/form-https': (q, r) => r.end('<html><form action="https://secure.example/login"><input type=password name=p></form></html>'),
    '/spa': (q, r) => r.end('<html><head><title>Sign in - Console</title></head><body><div id=app></div></html>'),
    '/home': (q, r) => r.end('<html><title>Welcome</title><a href="/login">Sign in</a></html>'),
    '/hop1': (q, r) => { r.writeHead(302, { Location: '/hop2' }); r.end(); },
    '/hop2': (q, r) => { r.writeHead(301, { Location: 'http://127.0.0.1:PORT/form' }); r.end(); },
    '/tohttps': (q, r) => { r.writeHead(302, { Location: 'https://127.0.0.1/' }); r.end(); },
    '/elsewhere': (q, r) => { r.writeHead(302, { Location: 'http://other.example/form' }); r.end(); },
    '/meta': (q, r) => r.end('<html><head><meta http-equiv="refresh" content="0; URL=form" /></head><body>Loading</body></html>'),
    '/jshttps': (q, r) => r.end('<html><script>top.location.href="https://127.0.0.1:443"</script></html>'),
    '/jslogin': (q, r) => r.end('<html><head><script>function gotoLogin() { document.cookie = "t"; }</script></head><body onload="gotoLogin()"></body></html>'),
    '/bigapp': (q, r) => r.end(`<html><body>${'Lots of real page content. '.repeat(20)}<script>btn.onclick = () => { location.href = "/form"; }</script></body></html>`),
  };
  let route = '/basic';
  const srv = http.createServer((q, r) => (pages[q.url === '/' ? route : q.url] || ((x, y) => { y.writeHead(404); y.end(); }))(q, r));
  await new Promise((res) => srv.listen(0, '127.0.0.1', res));
  const port = srv.address().port;
  pages['/hop2'] = (q, r) => { r.writeHead(301, { Location: `http://127.0.0.1:${port}/form` }); r.end(); };
  const check = async (start) => { route = start; const h = await plain.checkHTTP({ ip: '127.0.0.1', host: '127.0.0.1', port, readTimeout: 3000 }); return { h, f: plain.httpFindings(h) }; };
  const worst = (f) => (f.find((x) => x.severity === 'critical') || f.find((x) => x.severity === 'high') || f[0] || {}).severity;
  try {
    let r = await check('/basic');
    assert.deepEqual(r.h.auth, { schemes: ['Basic'], realm: 'Router admin' }); assert.equal(worst(r.f), 'critical');
    assert.equal(gradeFindings(r.f), 'F');
    r = await check('/digest'); assert.deepEqual(r.h.auth.schemes, ['Digest']); assert.equal(worst(r.f), 'high');
    r = await check('/ntlm'); assert.deepEqual(r.h.auth.schemes, ['Negotiate', 'NTLM']); assert.equal(worst(r.f), 'high');
    r = await check('/form'); assert.deepEqual(r.h.login, { kind: 'form', postsToHttps: false }); assert.equal(worst(r.f), 'critical');
    r = await check('/form-https'); assert.equal(r.h.login.postsToHttps, true); assert.equal(worst(r.f), 'high');
    r = await check('/spa'); assert.equal(r.h.login.kind, 'title'); assert.equal(worst(r.f), 'high');
    r = await check('/home'); assert.equal(r.h.login, null); assert.equal(worst(r.f), 'medium');
    r = await check('/hop1'); assert.equal(r.h.path, '/form'); assert.equal(r.h.status, 302); assert.equal(r.h.login.kind, 'form'); assert.equal(worst(r.f), 'critical');
    r = await check('/tohttps'); assert.equal(r.h.redirectsToHttps, true); assert.equal(r.f.length, 1); assert.equal(r.f[0].severity, 'info');
    r = await check('/meta'); assert.equal(r.h.clientRedirect, 'meta refresh'); assert.equal(r.h.path, '/form'); assert.equal(worst(r.f), 'critical');
    r = await check('/jshttps'); assert.equal(r.h.redirectsToHttps, true); assert.equal(r.f[0].severity, 'info');
    r = await check('/jslogin'); assert.equal(r.h.login.kind, 'script'); assert.equal(r.h.login.hint, 'gotoLogin()'); assert.equal(worst(r.f), 'high');
    r = await check('/bigapp'); assert.equal(r.h.path, '/'); assert.equal(r.h.login, null); // redirects in a real page's code are not followed
    r = await check('/elsewhere'); assert.equal(r.h.login, null); assert.equal(r.h.path, '/'); // off-host redirects are not followed
  } finally { srv.close(); }
});

// ---- server names (SNI), sites on one address, exclusions ----
/**
 * Minimal TLS 1.2 server. `sites` maps a server name to its certificate (DER, null for none, or a
 * function of the hello for a site that holds several).
 * A hello that names none of them gets `fallback`: 'refuse' (a fatal unrecognized_name alert, as a
 * strict-SNI server sends), a certificate, or null. `seen` lists the server name of every hello.
 */
async function fakeTLS() {
  const net = require('net');
  const SUITES_OFFERED = [0xc02f, 0x009c];
  const record = (type, payload) => Buffer.concat([Buffer.from([type, 3, 3, payload.length >> 8, payload.length & 255]), payload]);
  const alert = (code) => record(21, Buffer.from([2, code]));
  const hs = (type, body) => Buffer.concat([Buffer.from([type, 0, body.length >> 8, body.length & 255]), body]);
  const vec24 = (b) => Buffer.concat([Buffer.from([0, b.length >> 8, b.length & 255]), b]);
  const parseHello = (rec) => {
    let p = 5 + 4;                                  // record header, handshake header
    const version = rec.readUInt16BE(p); p += 2 + 32;
    p += 1 + rec[p];                                // session id
    const n = rec.readUInt16BE(p); p += 2;
    const ciphers = []; for (let i = 0; i < n; i += 2) ciphers.push(rec.readUInt16BE(p + i));
    p += n; p += 1 + rec[p];                        // compression methods
    let sni = null;
    if (p + 2 <= rec.length) {
      const end = p + 2 + rec.readUInt16BE(p); p += 2;
      while (p + 4 <= end) {
        const type = rec.readUInt16BE(p); const len = rec.readUInt16BE(p + 2);
        if (type === 0) sni = rec.subarray(p + 9, p + 4 + len).toString('ascii'); // list length, name type, name length
        p += 4 + len;
      }
    }
    return { version, ciphers, sni };
  };
  const f = { sites: {}, fallback: 'refuse', seen: [], connections: 0 };
  const srv = net.createServer((sock) => {
    f.connections++;
    let buf = Buffer.alloc(0);
    sock.on('error', () => {});
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      if (buf[0] !== 22) return sock.destroy();     // SSL 2.0 hello
      if (buf.length < 5 || buf.length < 5 + buf.readUInt16BE(3)) return;
      const h = parseHello(buf);
      f.seen.push(h.version > 0x0300 ? h.sni : undefined); // SSL 3.0 hellos have no extensions, so no name
      const known = h.sni != null && Object.prototype.hasOwnProperty.call(f.sites, h.sni);
      if (!known && f.fallback === 'refuse') return sock.end(alert(112));
      let cert = known ? f.sites[h.sni] : f.fallback;
      if (typeof cert === 'function') cert = cert(h); // a site with several certificates picks one by the hello
      const cipher = SUITES_OFFERED.find((c) => h.ciphers.includes(c));
      if (h.version < 0x0303) return sock.end(alert(70));
      if (!cipher) return sock.end(alert(40));
      const hello = Buffer.concat([Buffer.from([3, 3]), Buffer.alloc(32, 7), Buffer.from([0, cipher >> 8, cipher & 255, 0, 0, 0])]);
      const flight = [hs(2, hello)];
      if (cert) flight.push(hs(11, vec24(vec24(cert))));
      flight.push(hs(14, Buffer.alloc(0)));
      sock.end(record(22, Buffer.concat(flight)));
    });
  });
  await new Promise((res) => srv.listen(0, '127.0.0.1', res));
  f.port = srv.address().port;
  f.close = () => srv.close();
  return f;
}
const sniCfg = () => ({ ...require('../src/store').DEFAULT_CONFIG, checkHTTP: false, checkTrust: false, reverseDns: false });
const OBSOLETE = 'No TLS 1.2 or TLS 1.3';

t('SNI: a server that refuses unnamed handshakes is analysed under the address\'s name, or reported as not analysed', async () => {
  const { EndpointAnalyzer } = require('../src/analyzer');
  const cfg = sniCfg();
  const f = await fakeTLS();
  f.sites = { 'site.test': null };
  const scan = (over) => { f.seen.length = 0; return new EndpointAnalyzer({ host: '127.0.0.1', ip: '127.0.0.1', port: f.port, sni: null, hostIsName: false, names: [], connectTimeout: 2000, readTimeout: 2000, ...over }, cfg).run(); };
  const titles = (r) => r.findings.map((x) => x.title);
  try {
    // address target: the second of its names is the one the server serves
    let r = await scan({ names: ['Other.test.', 'not a host name', '10.1.2.3', 'site.test'] });
    assert.deepEqual(f.seen.slice(0, 3), [null, 'other.test', 'site.test']);
    assert(f.seen.length > 6 && f.seen.slice(3).every((s) => s === 'site.test' || s === undefined), 'analysis continues under the accepted name');
    assert.equal(r.sni, 'site.test'); assert.equal(r.sniAuto, true); assert.equal(r.sniRefused, undefined);
    assert.deepEqual(r.sniNames, [{ name: 'other.test', result: 'refused' }, { name: 'site.test', result: 'used' }]);
    assert.equal(r.protocols['TLS1.2'].supported, true); assert.equal(r.protocols['TLS1.2'].ciphers.length, 2);
    assert.notEqual(r.grade, '?');
    assert(titles(r).includes('Server name (SNI) required')); assert(!titles(r).includes(OBSOLETE));
    assert.equal(r.findings.find((x) => x.title === 'Server name (SNI) required').severity, 'info');

    // no name known: not analysed, and not reported as "only obsolete protocols"
    r = await scan({});
    assert.deepEqual(r.sniRefused, { sni: null, tried: [] }); assert.equal(r.sni, null); assert.equal(r.sniAuto, undefined);
    assert.equal(r.grade, '?'); assert.equal(r.tls, true);
    assert(titles(r).includes('Not analysed: server name (SNI) required')); assert(!titles(r).includes(OBSOLETE));
    assert(/no name is known/.test(r.findings[0].detail));

    // a name is known, but the server does not serve it
    r = await scan({ names: ['other.test'] });
    assert.deepEqual(r.sniRefused, { sni: null, tried: ['other.test'] }); assert.equal(r.sni, null);
    assert(/other\.test/.test(r.findings[0].detail));

    // hostname target whose own name is refused: falls back to the address's name, or says which name was refused
    r = await scan({ host: 'wrong.test', sni: 'wrong.test', hostIsName: true, names: ['site.test'] });
    assert.equal(r.sni, 'site.test'); assert.equal(r.sniAuto, true); assert.equal(r.protocols['TLS1.2'].supported, true);
    r = await scan({ host: 'wrong.test', sni: 'wrong.test', hostIsName: true, names: ['wrong.test'] });
    assert.deepEqual(r.sniRefused, { sni: 'wrong.test', tried: [] });
    assert(/for wrong\.test/.test(r.findings[0].detail)); assert(!titles(r).includes(OBSOLETE));

    // a name that is accepted first time is left alone
    r = await scan({ host: 'site.test', sni: 'site.test', hostIsName: true, names: ['other.test'] });
    assert.equal(r.sni, 'site.test'); assert.equal(r.sniAuto, undefined); assert(!titles(r).some((x) => /SNI/.test(x)));

    // a server that needs no name: nothing changes, and no name is tried
    f.fallback = null;
    r = await scan({ names: ['site.test'] });
    assert.equal(r.sni, null); assert.equal(r.sniAuto, undefined); assert.equal(r.sniRefused, undefined); assert.equal(r.sniNames, undefined);
    assert(f.seen.every((s) => s === null || s === undefined)); assert(!titles(r).some((x) => /SNI/.test(x)));
    assert.equal(r.protocols['TLS1.2'].supported, true);
  } finally { f.close(); }

  // grading: the obsolete-protocols finding still stands when nothing was refused over the name
  const none = { protocols: { 'TLS1.2': { supported: false, ciphers: [] } }, features: {} };
  assert(grade(none).findings.some((x) => x.title === OBSOLETE));
  assert(!grade({ ...none, sniRefused: { sni: null, tried: [] } }).findings.some((x) => x.title === OBSOLETE));
});

t('SNI: every name of an address is tried, and each one with its own certificate is analysed', async () => {
  const { EndpointAnalyzer, analyzeSites } = require('../src/analyzer');
  const cfg = sniCfg();
  const A = der('leaf'); const B = der('int'); const D = der('ca');
  const fp = (c) => require('crypto').createHash('sha256').update(c).digest('hex');
  const leafOf = (r) => r.cert.chain[0].fingerprintSHA256;
  const f = await fakeTLS();
  const times = { connectTimeout: 2000, readTimeout: 2000 };
  const first = (over) => new EndpointAnalyzer({ host: '127.0.0.1', ip: '127.0.0.1', port: f.port, sni: null, hostIsName: false, names: [], ...times, ...over }, cfg).run();
  const sites = (rows, names, nameless) => analyzeSites({ ip: '127.0.0.1', port: f.port, names, nameless, ...times }, rows, cfg);
  const names = ['a.test', 'b.test', 'c.test', 'x.test'];
  try {
    // strict server, scanned by address: a is used for the address, b has another certificate, c shares a's, x is not served
    f.sites = { 'a.test': A, 'b.test': B, 'c.test': A }; f.fallback = 'refuse';
    let r = await first({ names });
    assert.equal(r.sni, 'a.test'); assert.equal(leafOf(r), fp(A));
    f.seen.length = 0;
    let found = await sites([r], names, false);
    assert.deepEqual(found.map((x) => [x.host, x.sni, x.found, leafOf(x)]), [['b.test', 'b.test', 'name', fp(B)]]);
    assert.equal(found[0].protocols['TLS1.2'].supported, true); assert.equal(found[0].cert.hostMatch, false);
    const tried = [{ name: 'a.test', result: 'used' }, { name: 'b.test', result: 'own' }, { name: 'c.test', result: 'same', as: 'a.test' }, { name: 'x.test', result: 'refused' }];
    assert.deepEqual(r.sniNames, tried); assert.deepEqual(found[0].sniNames, tried);
    assert.equal(f.seen.filter((s) => s === 'c.test').length, 1, 'a name with a certificate already seen costs one handshake');
    assert.equal(f.seen.filter((s) => s === 'x.test').length, 1);
    assert.equal(f.seen.filter((s) => s === 'a.test').length, 1, 'the name already analysed is only asked for its certificate');

    // server with a default site, scanned by address: every name is still tried
    f.fallback = D;
    r = await first({ names });
    assert.equal(r.sni, null); assert.equal(leafOf(r), fp(D)); assert.equal(r.sniNames, undefined);
    found = await sites([r], names, false);
    assert.deepEqual(found.map((x) => [x.host, x.found, leafOf(x)]), [['a.test', 'name', fp(A)], ['b.test', 'name', fp(B)]]);
    assert.deepEqual(r.sniNames, [{ name: 'a.test', result: 'own' }, { name: 'b.test', result: 'own' }, { name: 'c.test', result: 'same', as: 'a.test' }, { name: 'x.test', result: 'same', as: null }]);

    // hostname target: its address is tried without a name, like an entered address, and so are the address's other names
    r = await first({ host: 'a.test', sni: 'a.test', hostIsName: true });
    found = await sites([r], ['a.test', 'b.test'], true);
    assert.deepEqual(found.map((x) => [x.host, x.sni, x.found, leafOf(x)]), [['127.0.0.1', null, 'address', fp(D)], ['b.test', 'b.test', 'name', fp(B)]]);
    assert.equal(found[0].cert.hostMatch, null);
    assert.deepEqual(r.sniNames, [{ name: null, result: 'own' }, { name: 'b.test', result: 'own' }]);

    // the same site whatever the name: no extra rows
    f.sites = { 'a.test': A }; f.fallback = A;
    r = await first({ host: 'a.test', sni: 'a.test', hostIsName: true });
    assert.deepEqual(await sites([r], ['a.test', 'other.test'], true), []);
    assert.deepEqual(r.sniNames, [{ name: null, result: 'same', as: 'a.test' }, { name: 'other.test', result: 'same', as: 'a.test' }]);

    // one site holding two certificates (as with RSA + ECDSA), chosen by the hello: still one site
    const two = (h) => (h.ciphers.length > 8 ? B : A);
    f.sites = { 'a.test': two }; f.fallback = two;
    r = await first({ host: 'a.test', sni: 'a.test', hostIsName: true });
    assert.equal(leafOf(r), fp(A));
    assert.deepEqual(await sites([r], ['a.test', 'other.test'], true), []);
    assert.deepEqual(r.sniNames, [{ name: null, result: 'same', as: 'a.test' }, { name: 'other.test', result: 'same', as: 'a.test' }]);

    // nothing to try, and rows that are not plain TLS, are left alone
    f.sites = { 'a.test': A }; f.fallback = A;
    r = await first({});
    assert.deepEqual(await sites([r], [], false), []); assert.equal(r.sniNames, undefined);
    assert.deepEqual(await sites([{ ...r, proto: { name: 'mssql' } }], names, true), []);
    assert.deepEqual(await sites([{ ...r, tls: false }], names, true), []);
  } finally { f.close(); }
});

t('exclusions: the Exclude list, by address, subnet, range and name', () => {
  const ports = parsePorts('443');
  const hosts = (targets, exclude = '') => buildTargets(targets, exclude, ports).hosts.map((h) => h.host);
  assert.deepEqual(hosts('10.0.0.0/29', '10.0.0.3\n  10.0.0.5  # printer'), ['10.0.0.1', '10.0.0.2', '10.0.0.4', '10.0.0.6']);
  assert.deepEqual(hosts('10.0.0.0/29', '10.0.0.0/30'), ['10.0.0.4', '10.0.0.5', '10.0.0.6']);
  assert.deepEqual(hosts('10.0.0.1-6', '10.0.0.2-4'), ['10.0.0.1', '10.0.0.5', '10.0.0.6']);
  assert.deepEqual(hosts('a.example\nB.Example', 'b.example.'), ['a.example']);
  assert.deepEqual(hosts('10.0.0.9:22', '10.0.0.9:22'), [], 'ports on an exclusion are ignored: the whole host is excluded');
  assert.deepEqual(hosts('10.0.0.1', '# 10.0.0.1'), ['10.0.0.1'], 'a commented-out exclusion does nothing');
  assert.deepEqual(hosts('[2001:db8::1]', '2001:0db8:0:0:0:0:0:1'), []);
  let r = buildTargets('10.1.2.3', '10.0.0.0/8', ports); // larger than the host limit: fine for an exclusion
  assert.deepEqual(r.hosts, []); assert.deepEqual(r.errors, []);
  assert(r.exclusions.hasAddress('10.200.1.1')); assert(!r.exclusions.hasAddress('11.0.0.1')); assert(r.exclusions.hasAddress('::ffff:10.0.0.1'));
  r = buildTargets('10.0.0.1', 'bad_spec', ports);
  assert.deepEqual(r.hosts.map((h) => h.host), ['10.0.0.1']); assert.equal(r.errors.length, 1);
  r = buildTargets('', 'Printer.Example.', ports);
  assert(r.exclusions.hasName('printer.example')); assert(r.exclusions.has('PRINTER.example')); assert(!r.exclusions.has('other.example'));
  // "!" is not target syntax: such a line is reported, and excludes nothing
  r = buildTargets('10.0.0.1\n!10.0.0.1', '', ports);
  assert.deepEqual(r.hosts.map((h) => h.host), ['10.0.0.1']); assert.equal(r.errors.length, 1); assert(/^Targets line 2 .*Unrecognised target/.test(r.errors[0]));
});

t('scan: excluded hosts are not connected to however they are reached; a host name\'s address is scanned too', async () => {
  const { Scan } = require('../src/scanner');
  const { resolveFresh } = require('../src/dns');
  const A = der('leaf'); const D = der('ca');
  const f = await fakeTLS();
  f.sites = { localhost: A }; f.fallback = D;
  // names: what a reverse lookup of the address would return (no DNS server is asked in these tests)
  const run = async (targets, exclude = '', names = null) => {
    f.connections = 0; f.seen.length = 0;
    const s = new Scan('test', { ...sniCfg(), targets, exclude, udpPorts: '', dnsServers: '127.0.0.1', connectTimeoutMs: 1500, readTimeoutMs: 1500 });
    if (names) s.reverseNames = async () => ({ names, source: 'dns', mac: null });
    await s.run();
    return { rows: s.results.map((r) => [r.host, r.ip, r.found || null, r.grade !== '?']), status: s.state.status, connections: f.connections, sni: s.results.map((r) => r.sni) };
  };
  try {
    let r = await run(`127.0.0.1:${f.port}`);
    assert.equal(r.status, 'completed'); assert.deepEqual(r.rows, [['127.0.0.1', '127.0.0.1', null, true]]); assert(r.connections > 10);
    r = await run(`127.0.0.1:${f.port}`, '127.0.0.1');
    assert.deepEqual(r.rows, []); assert.equal(r.connections, 0);
    r = await run(`127.0.0.0/30:${f.port}`, '127.0.0.1');
    assert.deepEqual(r.rows, []); assert.equal(r.connections, 0);
    // the rest needs "localhost" to resolve to 127.0.0.1 without a DNS server (/etc/hosts)
    const lo = await resolveFresh('localhost', sniCfg());
    if (lo.source === '/etc/hosts' && lo.addresses.includes('127.0.0.1')) {
      // host name target: one row for the name, one for what its address presents without a name
      r = await run(`localhost:${f.port}`);
      assert.deepEqual(r.rows, [['localhost', '127.0.0.1', null, true], ['127.0.0.1', '127.0.0.1', 'address', true]]);
      // an excluded address is skipped although a target name resolves to it
      r = await run(`localhost:${f.port}`, '127.0.0.1');
      assert.deepEqual(r.rows, []); assert.equal(r.connections, 0);
      // an excluded name takes its addresses with it
      r = await run(`127.0.0.1:${f.port}`, 'localhost');
      assert.deepEqual(r.rows, []); assert.equal(r.connections, 0);

      // strict server, scanned by address: the address borrows its first name, the other name gets its own row
      f.sites = { localhost: A, 'b.test': D }; f.fallback = 'refuse';
      r = await run(`127.0.0.1:${f.port}`, '', ['localhost', 'b.test']);
      assert.deepEqual(r.rows, [['127.0.0.1', '127.0.0.1', null, true], ['b.test', '127.0.0.1', 'name', true]]);
      assert.deepEqual(r.sni, ['localhost', 'b.test']);
      // an excluded name is not sent as a server name either
      r = await run(`127.0.0.1:${f.port}`, 'b.test', ['localhost', 'b.test']);
      assert.deepEqual(r.rows, [['127.0.0.1', '127.0.0.1', null, true]]); assert(!f.seen.includes('b.test'));
      // address and name both listed: the name has its row, so the address (which answers to nothing else) adds none
      r = await run(`127.0.0.1:${f.port}\nlocalhost:${f.port}`, '', ['localhost']);
      assert.deepEqual(r.rows, [['localhost', '127.0.0.1', null, true]]);
      // nothing the address answers to: it is reported as not analysed
      r = await run(`127.0.0.1:${f.port}`, '', ['other.test']);
      assert.deepEqual(r.rows, [['127.0.0.1', '127.0.0.1', null, false]]);
    }
  } finally { f.close(); }
});

t('scan: an open port is analysed while discovery is still running, one port of an address at a time', async () => {
  const { Scan } = require('../src/scanner');
  const A = der('leaf');
  const f1 = await fakeTLS(); const f2 = await fakeTLS();
  f1.fallback = A; f2.fallback = A;
  const [lo, hi] = [f1.port, f2.port].sort((a, b) => a - b);
  try {
    // one probe at a time, the higher open port first, then 300 closed ports, then the lower open port
    const closed = []; for (let p = 20001; closed.length < 300; p++) if (p !== lo && p !== hi) closed.push(p);
    const s = new Scan('test', { ...sniCfg(), targets: `127.0.0.1:${hi},${closed.join(',')},${lo}`, udpPorts: '', portConcurrency: 1, portsPerHost: 1, connectTimeoutMs: 1500, readTimeoutMs: 1500 });
    const started = []; let running = 0; let overlap = 0;
    const analysePort = s.analysePort.bind(s);
    s.analysePort = async (p, nm) => {
      started.push({ port: p.port, done: s.state.discovery.done, total: s.state.discovery.total, phase: s.state.phase });
      if (++running > 1) overlap++;
      try { return await analysePort(p, nm); } finally { running--; }
    };
    const firstResult = new Promise((res) => s.once('result', () => res({ done: s.state.discovery.done, total: s.state.discovery.total })));
    await s.run();
    const ours = (port) => port === lo || port === hi; // some other program may listen on one of the 300
    assert.equal(s.state.status, 'completed'); assert.equal(s.state.discovery.total, 302); assert(s.state.discovery.open >= 2);
    assert.deepEqual(started[0], { port: hi, done: 1, total: 302, phase: 'discovery' }, 'analysis starts with the first open port, not after discovery');
    assert.deepEqual(started.map((x) => x.port).filter(ours), [hi, lo]); assert.equal(overlap, 0, 'one port of an address at a time');
    assert((await firstResult).done >= 1);
    const ports = s.results.map((r) => r.port);
    assert.deepEqual(ports.filter(ours), [lo, hi]); assert.deepEqual(ports, [...ports].sort((a, b) => a - b), 'results end up in port order');
    assert.equal(s.state.analysis.done, s.state.analysis.total); assert.equal(s.state.phase, null);
  } finally { f1.close(); f2.close(); }
});

t('scan: open ports of one address are analysed at the same time, up to "ports analysed in parallel per host"', async () => {
  const { Scan } = require('../src/scanner');
  const { sanitize, DEFAULT_CONFIG } = require('../src/store');
  assert.equal(DEFAULT_CONFIG.portsPerHost, 4);
  assert.equal(sanitize({}).portsPerHost, 4, 'a configuration saved before the setting existed gets the default');
  assert.equal(sanitize({ portsPerHost: 0 }).portsPerHost, 1); assert.equal(sanitize({ portsPerHost: 1000 }).portsPerHost, 64);
  const A = der('leaf');
  const fakes = []; for (let i = 0; i < 5; i++) { const f = await fakeTLS(); f.fallback = A; fakes.push(f); }
  const ports = fakes.map((f) => f.port).sort((a, b) => a - b);
  const run = async (portsPerHost) => {
    const s = new Scan('test', { ...sniCfg(), targets: `127.0.0.1:${ports.join(',')}`, udpPorts: '', portsPerHost, connectTimeoutMs: 1500, readTimeoutMs: 1500 });
    let running = 0; let most = 0;
    const analysePort = s.analysePort.bind(s);
    s.analysePort = async (p, nm) => {
      most = Math.max(most, ++running);
      // long enough for every other open port to have been found
      try { await new Promise((r) => setTimeout(r, 100)); return await analysePort(p, nm); } finally { running--; }
    };
    await s.run();
    assert.equal(s.state.status, 'completed'); assert.equal(running, 0);
    assert.deepEqual(s.results.map((r) => r.port), ports); assert(s.results.every((r) => r.tls && !r.error));
    assert.equal(s.state.analysis.done, 5); assert.equal(s.state.analysis.total, 5);
    return most;
  };
  try {
    assert.equal(await run(1), 1, 'one at a time');
    assert.equal(await run(3), 3, 'three at a time, the rest as those finish');
    assert.equal(await run(8), 5, 'all five at once');
  } finally { for (const f of fakes) f.close(); }
});

t('filters: "Not graded" selects the endpoints that have no grade', () => {
  const { applyFilters } = require('../src/report');
  const rows = [{ host: 'a', port: 443, encrypted: true, grade: 'A' }, { host: 'b', port: 443, encrypted: true, grade: '?' },
    { host: 'c', port: 80, encrypted: false, grade: 'A' }, { host: 'd', port: 8080, encrypted: false, grade: null },
    { host: 'e', port: 23, encrypted: false }, { host: 'f', port: 443, encrypted: false, error: 'timed out', grade: null }];
  const hosts = (f) => applyFilters(rows, f).map((r) => r.host).join('');
  assert.equal(hosts({}), 'abcdef'); assert.equal(hosts({ grade: '' }), 'abcdef');
  assert.equal(hosts({ grade: '__none' }), 'def');
  assert.equal(hosts({ grade: 'A' }), 'ac'); assert.equal(hosts({ grade: '?' }), 'b', '"?" (encrypted, but not enough seen to grade) stays its own choice');
  assert.equal(hosts({ grade: '__none', nontls: '0' }), 'f', 'combines with the other filters');
});

t('filters: by service; rows without a service count as "unknown"', () => {
  const { applyFilters } = require('../src/report');
  const rows = [{ host: 'a', port: 443, encrypted: true, grade: 'A', service: 'https' }, { host: 'b', port: 22, encrypted: true, grade: 'A', service: 'ssh' },
    { host: 'c', port: 8443, encrypted: true, grade: 'B', service: 'https' }, { host: 'd', port: 9200, encrypted: false, grade: null, service: 'unknown' },
    { host: 'e', port: 9, encrypted: false, grade: null, service: null, error: 'connection failed' }];
  const hosts = (f) => applyFilters(rows, f).map((r) => r.host).join('');
  assert.equal(hosts({ service: '' }), 'abcde'); assert.equal(hosts({ service: 'https' }), 'ac'); assert.equal(hosts({ service: 'ssh' }), 'b');
  assert.equal(hosts({ service: 'unknown' }), 'de'); assert.equal(hosts({ service: 'http' }), '', 'an exact name, not a prefix');
  assert.equal(hosts({ service: 'https', grade: 'B' }), 'c', 'combines with the other filters');
});

t('an open port where nothing is recognised is listed as service "unknown", not by its port number or hint', async () => {
  const net = require('net');
  const { EndpointAnalyzer } = require('../src/analyzer');
  // accepts connections and says nothing; `onData` decides what happens to whatever a client sends
  const serve = (onData) => new Promise((resolve) => {
    const srv = net.createServer((sock) => {
      sock.on('error', () => {});
      const idle = setTimeout(() => sock.destroy(), 150); sock.on('close', () => clearTimeout(idle));
      sock.on('data', (d) => onData(sock, d));
    });
    srv.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const cfg = { ...require('../src/store').DEFAULT_CONFIG, checkTrust: false, reverseDns: false };
  const analyse = (srv, service) => new EndpointAnalyzer({ host: '127.0.0.1', ip: '127.0.0.1', port: srv.address().port, service, sni: null, hostIsName: false, names: [],
    connectTimeout: 1500, readTimeout: 1500, connectRetries: 0 }, cfg).run();
  const silent = await serve((sock) => sock.destroy()); // drops whatever it does not understand
  const web = await serve((sock, d) => (/^GET /.test(d.toString('latin1')) ? sock.end('HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok') : sock.destroy()));
  try {
    for (const hint of ['http', null, 'https']) {
      const r = await analyse(silent, hint);
      assert.equal(r.service, 'unknown', `hint ${hint}`); assert.equal(r.grade, null); assert.equal(r.encrypted, false); assert(!r.plaintext && !r.error && !r.http);
      assert.equal(r.note, 'Open port, no SSL/TLS detected'); assert.deepEqual(r.findings, []);
    }
    const r = await analyse(web, 'http'); // it answers HTTP: recognised, named and graded
    assert.equal(r.service, 'http'); assert.equal(r.plaintext, true); assert.equal(r.http.status, 200); assert(r.grade, 'graded');
  } finally { silent.close(); web.close(); }
});

t('NAS ports (Synology DSM, TrueNAS, Unraid): defaults, service names, and probes that confirm NFS, rpcbind, iSCSI, AFP, UPS servers and libvirt', async () => {
  const net = require('net');
  const { EndpointAnalyzer } = require('../src/analyzer');
  const { PROBES, rpcRecords } = require('../src/plainprobes');
  const { negotiate, DEFAULT_SERVICES, STARTTLS } = require('../src/tls/starttls');
  const plain = require('../src/plaintext');
  const { DEFAULT_CONFIG } = require('../src/store');

  // ---- tables ----
  const ports = DEFAULT_CONFIG.ports.split(/,\s*/);
  for (const p of ['5000', '5001', '5005', '5006', '6690', '6281', '5510', '9900', '9901', '16509', '16514', '8081', '9000', '9001', '5700-5703', '873', '111', '2049', '3260', '548', '3493', '3551']) {
    assert(ports.includes(p), `default ports lack ${p}`);
  }
  for (const p of [5001, 5006, 9901, 8081]) assert.equal(DEFAULT_SERVICES[p], 'https', `port ${p}`);
  assert.equal(DEFAULT_SERVICES[16514], 'libvirt-tls'); assert.equal(DEFAULT_SERVICES[3493], 'nut'); assert(STARTTLS.has('nut'));
  for (const p of [6690, 6281, 5510]) assert.equal(DEFAULT_SERVICES[p], undefined, `port ${p}: a proprietary protocol, not named from its number`);
  for (const p of [5000, 5005, 9900, 9000, 9001]) assert.equal(plain.identify(p, undefined, null), 'http');
  assert.deepEqual([873, 2049, 111, 3260, 548, 3493, 3551, 16509].map((p) => plain.identify(p, DEFAULT_SERVICES[p], null)), ['rsync', 'nfs', 'rpcbind', 'iscsi', 'afp', 'nut', 'apcupsd', 'libvirt']);
  assert.equal(plain.identify(12345, undefined, Buffer.from('@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n')), 'rsync', 'the rsync greeting names it on any port');
  for (const svc of ['rsync', 'nfs', 'rpcbind', 'iscsi', 'afp', 'nut', 'apcupsd', 'libvirt']) assert.equal(plain.plaintextFindings(svc).length, 1, svc);
  for (const svc of ['rsync', 'nfs', 'rpcbind', 'iscsi', 'afp', 'nut', 'apcupsd', 'libvirt']) assert.equal(typeof PROBES[svc], 'function', svc);

  // ---- Network UPS Tools STARTTLS ----
  const fakeIO = (answer) => { const sent = []; return { sent, write: (d) => sent.push(String(d)), readUntil: async () => Buffer.from(answer) }; };
  const ok = fakeIO('OK STARTTLS\n'); await negotiate('nut', ok, 'nas.example'); assert.deepEqual(ok.sent, ['STARTTLS\n']);
  await assert.rejects(negotiate('nut', fakeIO('ERR FEATURE-NOT-CONFIGURED\n'), 'nas.example'), /NUT STARTTLS refused/);

  // ---- stand-in servers: each answers its own protocol's probe and drops anything else ----
  const servers = [];
  const serve = (onData) => new Promise((resolve) => {
    const srv = net.createServer((sock) => {
      sock.on('error', () => {});
      const idle = setTimeout(() => sock.destroy(), 150); sock.on('close', () => clearTimeout(idle));
      sock.on('data', (d) => { try { if (onData(sock, d) === false) sock.destroy(); } catch { sock.destroy(); } });
    });
    servers.push(srv); srv.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const u32s = (v) => { const b = Buffer.alloc(v.length * 4); v.forEach((x, i) => b.writeUInt32BE(x >>> 0, i * 4)); return b; };
  const pstr = (x) => Buffer.concat([Buffer.from([x.length]), Buffer.from(x, 'latin1')]);
  // ONC RPC: `answer(program, version, procedure)` gives [accept_stat, ...result words]
  const rpcServer = (answer) => serve((sock, d) => {
    const calls = rpcRecords(d);
    if (!calls.length || calls.some((c) => c.length !== 40 || c.readUInt32BE(4) !== 0 || c.readUInt32BE(8) !== 2)) return false;
    for (const c of calls) {
      const body = u32s([c.readUInt32BE(0), 1, 0, 0, 0, ...answer(c.readUInt32BE(12), c.readUInt32BE(16), c.readUInt32BE(20))]);
      sock.write(Buffer.concat([u32s([0x80000000 | body.length]), body]));
    }
    return true;
  });
  const nfs34 = await rpcServer((prog) => (prog === 100003 ? [0] : [1]));
  const nfs3 = await rpcServer((prog, vers) => (prog !== 100003 ? [1] : vers === 3 ? [0] : [2, 3, 3])); // version 4 switched off: PROG_MISMATCH 3..3
  const otherRpc = await rpcServer(() => [1]); // an RPC service, but no NFS program
  const portmap = await rpcServer((prog, vers, proc) => (prog !== 100000 ? [1] : proc === 0 ? [0]
    : [0, 1, 100000, 2, 6, 111, 1, 100003, 3, 6, 2049, 1, 100003, 4, 6, 2049, 1, 100005, 3, 6, 20048, 1, 100021, 4, 6, 4045, 1, 390113, 1, 6, 5555, 0]));
  // answers a discovery login that offers no authentication: `status` is the Login Response's class and detail
  const iscsiServer = (flags, status, keys) => serve((sock, d) => {
    if (d[0] !== 0x43 || d.length < 48 || !/^InitiatorName=iqn\.[^\0]+\0SessionType=Discovery\0AuthMethod=None\0+$/.test(d.subarray(48).toString('latin1'))) return false;
    const text = Buffer.from(keys, 'latin1'); const bhs = Buffer.alloc(48);
    bhs[0] = 0x23; bhs[1] = flags; bhs.writeUIntBE(text.length, 5, 3); d.copy(bhs, 8, 8, 14); d.copy(bhs, 16, 16, 20); bhs.writeUInt16BE(status, 36);
    sock.write(Buffer.concat([bhs, text, Buffer.alloc((4 - (text.length % 4)) % 4)]));
    return true;
  });
  const iscsiOpen = await iscsiServer(0x81, 0x0000, 'AuthMethod=None\0TargetPortalGroupTag=1\0');
  const iscsiChap = await iscsiServer(0x00, 0x0201, ''); // authentication failure: it wants CHAP
  const iscsiAcl = await iscsiServer(0x00, 0x0202, '');
  const afpServer = (uams) => serve((sock, d) => {
    if (d.length !== 18 || d[0] !== 0 || d[1] !== 3 || d[16] !== 15) return false; // DSIGetStatus carrying FPGetSrvrInfo
    const name = pstr('nas'); const machine = pstr('Netatalk3.1.12');
    const versions = Buffer.concat([Buffer.from([2]), pstr('AFP3.4'), pstr('AFP3.3')]);
    const logins = Buffer.concat([Buffer.from([uams.length]), ...uams.map(pstr)]);
    const head = Buffer.alloc(10); const at = 10 + name.length;
    head.writeUInt16BE(at, 0); head.writeUInt16BE(at + machine.length, 2); head.writeUInt16BE(at + machine.length + versions.length, 4); head.writeUInt16BE(0x8ffb, 8);
    const block = Buffer.concat([head, name, machine, versions, logins]);
    sock.write(Buffer.concat([Buffer.from([1, 3, 0, 1]), u32s([0, block.length, 0]), block]));
    return true;
  });
  const afpWeak = await afpServer(['Cleartxt Passwrd', 'DHCAST128', 'DHX2']);
  const afpStrong = await afpServer(['DHX2', 'Client Krb v2']);
  const nutServer = await serve((sock, d) => {
    const line = d.toString('latin1');
    if (line === 'VER\n') return sock.write('Network UPS Tools upsd 2.8.0 - http://www.networkupstools.org/\n');
    if (line === 'STARTTLS\n') return sock.write('ERR FEATURE-NOT-CONFIGURED\n');
    return false;
  });
  const apcServer = await serve((sock, d) => {
    if (!d.equals(Buffer.from('\0\x06status', 'latin1'))) return false;
    const lines = ['APC      : 001,036,0879\n', 'HOSTNAME : nas\n', 'MODEL    : Back-UPS ES 700G \n', 'STATUS   : ONLINE \n', 'END APC  : 2026-12-15 10:00:00 -0700\n'];
    sock.write(Buffer.concat([...lines.map((l) => Buffer.concat([Buffer.from([0, l.length]), Buffer.from(l, 'latin1')])), Buffer.from([0, 0])]));
    return true;
  });
  const libvirtServer = (auth) => serve((sock, d) => {
    if (d.length !== 28 || d.readUInt32BE(4) !== 0x20008086 || d.readUInt32BE(12) !== 66 || d.readUInt32BE(16) !== 0) return false; // AUTH_LIST call
    sock.write(u32s([28 + 4 + 4 * auth.length, 0x20008086, 1, 66, 1, d.readUInt32BE(20), 0, auth.length, ...auth]));
    return true;
  });
  const libvirtOpen = await libvirtServer([0]);
  const libvirtSasl = await libvirtServer([1]);
  const silent = await serve(() => false);

  const cfg = { ...DEFAULT_CONFIG, checkTrust: false, reverseDns: false };
  const analyse = (srv, service, over = {}) => new EndpointAnalyzer({ host: '127.0.0.1', ip: '127.0.0.1', port: srv.address().port, service, sni: null, hostIsName: false, names: [],
    connectTimeout: 1500, readTimeout: 1500, connectRetries: 0 }, { ...cfg, ...over }).run();
  const titles = (r) => r.findings.map((f) => `${f.severity}: ${f.title}`);
  try {
    const cases = await Promise.all([
      analyse(nfs34, 'nfs'), analyse(nfs3, 'nfs'), analyse(otherRpc, 'nfs'), analyse(portmap, 'rpcbind'), analyse(iscsiOpen, 'iscsi'), analyse(iscsiChap, 'iscsi'), analyse(iscsiAcl, 'iscsi'),
      analyse(afpWeak, 'afp'), analyse(afpStrong, 'afp'), analyse(nutServer, 'nut'), analyse(apcServer, 'apcupsd'), analyse(libvirtOpen, 'libvirt'), analyse(libvirtSasl, 'libvirt'),
      ...['nfs', 'rpcbind', 'iscsi', 'afp', 'nut', 'apcupsd', 'libvirt'].map((svc) => analyse(silent, svc)), analyse(nfs34, 'nfs', { checkPlaintext: false }),
    ]);
    const [n34, n3, notNfs, pm, isOpen, isChap, isAcl, aWeak, aStrong, ups, apc, lvOpen, lvSasl, ...rest] = cases;
    const confirmed = (r, service, grade) => { assert.equal(r.service, service); assert.equal(r.plaintext, true); assert.equal(r.encrypted, false); assert.equal(r.grade, grade, `${service} grade`); assert(!r.error); };

    confirmed(n34, 'nfs', 'C'); assert.match(n34.banner, /^NFS v3, v4 /); assert.deepEqual(titles(n34), ['high: NFS without transport encryption']);
    confirmed(n3, 'nfs', 'C'); assert.match(n3.banner, /^NFS v3 /);
    assert.equal(notNfs.service, 'unknown', 'an RPC server without the NFS program is not NFS'); assert.equal(notNfs.grade, null); assert(!notNfs.plaintext);
    confirmed(pm, 'rpcbind', 'A-'); assert.equal(pm.banner, 'rpcbind lists 5 RPC programs: portmapper, nfs, mountd, nlockmgr, 390113'); assert.deepEqual(titles(pm), ['low: RPC portmapper (rpcbind) reachable']);
    confirmed(isOpen, 'iscsi', 'C'); assert.equal(isOpen.banner, 'iSCSI target: discovery without authentication');
    assert.deepEqual(titles(isOpen), ['high: iSCSI without encryption', 'low: iSCSI discovery without CHAP authentication']);
    confirmed(isChap, 'iscsi', 'C'); assert.equal(isChap.banner, 'iSCSI target: discovery requires authentication'); assert.deepEqual(titles(isChap), ['high: iSCSI without encryption']);
    confirmed(isAcl, 'iscsi', 'C'); assert.equal(isAcl.banner, 'iSCSI target: discovery refused: this initiator is not authorised'); assert.deepEqual(titles(isAcl), ['high: iSCSI without encryption']);
    confirmed(aWeak, 'afp', 'C'); assert.equal(aWeak.banner, 'AFP server "nas" (Netatalk3.1.12): AFP3.4, AFP3.3; logins: Cleartxt Passwrd, DHCAST128, DHX2');
    assert.deepEqual(titles(aWeak), ['high: AFP (Apple Filing Protocol) without encryption', 'high: AFP offers cleartext password login', 'medium: AFP offers DHX login (DHCAST128)']);
    confirmed(aStrong, 'afp', 'C'); assert.deepEqual(titles(aStrong), ['high: AFP (Apple Filing Protocol) without encryption']);
    confirmed(ups, 'nut', 'B'); assert.match(ups.banner, /^Network UPS Tools upsd 2\.8\.0/); assert.deepEqual(titles(ups), ['medium: Network UPS Tools without TLS']);
    confirmed(apc, 'apcupsd', 'A-'); assert.equal(apc.banner, 'apcupsd status server (UPS: Back-UPS ES 700G)');
    confirmed(lvOpen, 'libvirt', 'F'); assert.equal(lvOpen.banner, 'libvirt daemon over plain TCP; authentication: none');
    assert.deepEqual(titles(lvOpen), ['critical: libvirt accepts connections without authentication', 'high: libvirt over plain TCP']);
    confirmed(lvSasl, 'libvirt', 'C'); assert.match(lvSasl.banner, /authentication: SASL$/); assert.deepEqual(titles(lvSasl), ['high: libvirt over plain TCP']);
    // a port that does not answer the protocol's probe keeps no name, whatever its number or hint says
    for (const r of rest.slice(0, 7)) { assert.equal(r.service, 'unknown'); assert.equal(r.grade, null); assert(!r.plaintext && !r.banner); assert.deepEqual(r.findings, []); }
    assert.equal(rest[7].service, 'unknown', 'plaintext checks switched off: no probe, no name');

    // the rsync daemon greets first
    const rsyncd = await serve(() => false);
    rsyncd.removeAllListeners('connection');
    rsyncd.on('connection', (sock) => { sock.on('error', () => {}); sock.write('@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n'); setTimeout(() => sock.destroy(), 150); });
    const rs = await analyse(rsyncd, undefined);
    confirmed(rs, 'rsync', 'C'); assert.equal(rs.banner, '@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4'); assert.deepEqual(titles(rs), ['high: rsync daemon without encryption']);
    // Synology's waits for the client's greeting, and says nothing to anything else
    const synology = await serve((sock, d) => (/^@RSYNCD: \d+\.\d+\n$/.test(d.toString('latin1')) ? void sock.write('@RSYNCD: 31.0\n') : false));
    const [quiet, notRsync] = await Promise.all([analyse(synology, 'rsync'), analyse(silent, 'rsync')]);
    confirmed(quiet, 'rsync', 'C'); assert.equal(quiet.banner, '@RSYNCD: 31.0');
    assert.equal(notRsync.service, 'unknown', 'not by the port number alone'); assert.equal(notRsync.grade, null);
  } finally { for (const srv of servers) srv.close(); }
});

t('IP cameras: default ports, and probes that confirm RTSP (open streams, Basic logins), RTMP, the private protocols of Dahua and Reolink, and ONVIF', async () => {
  const net = require('net'); const http = require('http');
  const { EndpointAnalyzer } = require('../src/analyzer');
  const { PROBES } = require('../src/plainprobes');
  const { DEFAULT_SERVICES } = require('../src/tls/starttls');
  const plain = require('../src/plaintext');
  const { DEFAULT_CONFIG } = require('../src/store');
  const { COMMON_TCP } = require('../src/probe');

  // ---- tables ----
  const ports = DEFAULT_CONFIG.ports.split(/,\s*/);
  const common = new Set(parsePorts(COMMON_TCP).map((p) => p.port));
  for (const p of [554, 8554, 10554, 322, 7441, 7447, 1935, 81, 8000, 8899, 2020, 37777, 34567]) {
    assert(ports.includes(String(p)), `default ports lack ${p}`); assert(common.has(p), `the probe's common ports lack ${p}`);
  }
  assert.equal(new Set(ports).size, ports.length, 'no port is listed twice');
  assert.equal(DEFAULT_SERVICES[322], 'rtsps'); assert.equal(DEFAULT_SERVICES[7441], 'rtsps');
  assert.deepEqual([554, 8554, 10554, 7447, 1935, 37777, 2020, 8899, 81, 8000].map((p) => plain.identify(p, DEFAULT_SERVICES[p], null)), ['rtsp', 'rtsp', 'rtsp', 'rtsp', 'rtmp', 'dahua', 'http', 'http', 'http', 'http']);
  assert.deepEqual(plain.SECOND_SERVICE, { 5000: 'dhip', 9000: 'reolink' }); // after HTTP, which Synology DSM and TrueNAS speak there
  assert.equal(plain.identify(34567, undefined, null), null, 'XMEye: a proprietary protocol, not named from its number');
  for (const svc of ['rtsp', 'rtmp', 'dahua', 'dhip', 'reolink']) { assert.equal(plain.plaintextFindings(svc).length, 1, svc); assert.equal(typeof PROBES[svc], 'function', svc); }

  // ---- stand-in servers ----
  const servers = [];
  const listen = (srv) => new Promise((resolve) => { servers.push(srv); srv.listen(0, '127.0.0.1', () => resolve(srv)); });
  // RTSP: `describe(path)` gives [status, extra header lines, body]; anything that is not RTSP is dropped
  const rtspServer = (describe, { closeEach = false, seen = [] } = {}) => listen(net.createServer((sock) => {
    sock.on('error', () => {});
    sock.on('data', (d) => {
      const m = d.toString('latin1').match(/^(OPTIONS|DESCRIBE) rtsp:\/\/127\.0\.0\.1:\d+(\/\S*) RTSP\/1\.0\r\nCSeq: (\d+)\r\n/);
      if (!m) return sock.destroy();
      seen.push(d.toString('latin1'));
      const [status, extra, body] = m[1] === 'OPTIONS' ? [200, ['Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN'], ''] : describe(m[2]);
      const reply = `RTSP/1.0 ${status} X\r\nCSeq: ${m[3]}\r\nServer: TestCam/1.0\r\n${extra.map((x) => `${x}\r\n`).join('')}${body ? `Content-Type: application/sdp\r\nContent-Length: ${body.length}\r\n` : ''}\r\n${body}`;
      if (closeEach) sock.end(reply); else sock.write(reply);
    });
  }));
  const sdp = 'v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=Media Presentation\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n';
  const seen = [];
  const rtspOpen = await rtspServer((p) => (p === '/Streaming/Channels/101' ? [200, [], sdp] : [404, [], '']), { seen });
  const rtspOpenClosing = await rtspServer((p) => (p === '/stream1' ? [200, [], sdp] : [404, [], '']), { closeEach: true });
  const rtspBoth = await rtspServer(() => [401, ['WWW-Authenticate: Digest realm="cam", nonce="abc"', 'WWW-Authenticate: Basic realm="cam"'], '']);
  const rtspBasic = await rtspServer(() => [401, ['WWW-Authenticate: Basic realm="cam"'], '']);
  const rtspDigest = await rtspServer(() => [401, ['WWW-Authenticate: Digest realm="cam", nonce="abc"'], '']);
  const rtspEmpty = await rtspServer(() => [404, [], '']);
  const rtspNotSdp = await rtspServer(() => [200, [], 'hello']); // 200 to anything, but no media description
  const rtmpServer = await listen(net.createServer((sock) => {
    sock.on('error', () => {}); let got = Buffer.alloc(0);
    sock.on('data', (d) => { got = Buffer.concat([got, d]); if (got[0] !== 3) return sock.destroy(); if (got.length >= 1537) sock.write(Buffer.concat([Buffer.from([3]), Buffer.alloc(1536, 7), got.subarray(1, 1537)])); });
  }));
  // Dahua DVRIP: current firmware answers only the request for a login challenge, older firmware the version query too
  const dahuaServer = ({ challenge, version }) => listen(net.createServer((sock) => {
    sock.on('error', () => {});
    const reply = (cmd, text) => { const body = Buffer.from(text, 'latin1'); const head = Buffer.alloc(32); head[0] = cmd; head.writeUInt32LE(body.length, 4); sock.write(Buffer.concat([head, body])); };
    sock.on('data', (d) => {
      if (d.length !== 32 || (d[0] !== 0xa0 && d[0] !== 0xa4)) return sock.destroy();
      if (d[0] === 0xa0) { assert.equal(d.toString('hex'), `a001${'00'.repeat(22)}050201010000a1aa`, 'no username or password'); if (challenge) reply(0xb0, 'Realm:Login to AMC0TEST123\r\nRandom:12345\r\n\r\n'); }
      if (d[0] === 0xa4 && version) reply(0xb4, '2.800.0000000.16.R\0\0');
    });
  }));
  const dahuaNew = await dahuaServer({ challenge: true }); const dahuaOld = await dahuaServer({ challenge: true, version: true }); const dahuaOldest = await dahuaServer({ version: true });
  // Dahua DHIP and Reolink share their ports with web servers: they hang up on HTTP
  const dhipServer = await listen(net.createServer((sock) => {
    sock.on('error', () => {});
    sock.on('data', (d) => {
      if (d.toString('latin1', 4, 8) !== 'DHIP' || d.readUInt32LE(16) !== d.length - 32) return sock.destroy();
      const body = Buffer.from('{"error":{"code":268894212,"message":"Server internal error!"},"id":1,"result":false,"session":0}\n', 'latin1');
      const head = Buffer.alloc(32); head[0] = 0x20; head.write('DHIP', 4, 'latin1'); head.writeUInt32LE(body.length, 16); head.writeUInt32LE(body.length, 24);
      sock.end(Buffer.concat([head, body]));
    });
  }));
  const reolinkServer = await listen(net.createServer((sock) => {
    sock.on('error', () => {});
    sock.on('data', (d) => {
      if (d.toString('hex') !== 'f0debc0a01000000000000000000000012dc1465') return sock.destroy();
      const body = Buffer.alloc(157, 0x23); const head = Buffer.from('f0debc0a01000000000000000000000012dd1466', 'hex'); head.writeUInt32LE(body.length, 8);
      sock.write(Buffer.concat([head, body]));
    });
  }));
  const silent = await listen(net.createServer((sock) => { sock.on('error', () => {}); sock.on('data', () => sock.destroy()); }));
  // HTTP: a camera's web server; `onvif` is 'open', 'login' or null (no ONVIF at all)
  const posts = [];
  const camWeb = (onvif) => listen(http.createServer((req, res) => {
    let body = ''; req.on('data', (d) => { body += d; });
    req.on('end', () => {
      if (req.method === 'GET') { res.writeHead(200, { 'Content-Type': 'text/html' }); return res.end('<html><body>camera</body></html>'); }
      posts.push(`${req.url} ${req.headers['content-type']} ${body}`);
      const soap = (status, inner) => { res.writeHead(status, { 'Content-Type': 'application/soap+xml; charset=utf-8' }); res.end(`<?xml version="1.0"?><SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="http://www.onvif.org/ver10/device/wsdl"><SOAP-ENV:Body>${inner}</SOAP-ENV:Body></SOAP-ENV:Envelope>`); };
      if (!onvif || req.url !== '/onvif/device_service') { res.writeHead(404); return res.end(); }
      if (/<GetSystemDateAndTime /.test(body)) return soap(200, '<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime/></tds:GetSystemDateAndTimeResponse>');
      if (/<GetDeviceInformation /.test(body) && onvif === 'open') return soap(200, '<tds:GetDeviceInformationResponse><tds:Manufacturer>TestCam</tds:Manufacturer><tds:Model>TC-100</tds:Model><tds:FirmwareVersion>1.2.3</tds:FirmwareVersion><tds:SerialNumber>42</tds:SerialNumber></tds:GetDeviceInformationResponse>');
      return soap(400, '<SOAP-ENV:Fault><SOAP-ENV:Code><SOAP-ENV:Value>SOAP-ENV:Sender</SOAP-ENV:Value><SOAP-ENV:Subcode><SOAP-ENV:Value>ter:NotAuthorized</SOAP-ENV:Value></SOAP-ENV:Subcode></SOAP-ENV:Code></SOAP-ENV:Fault>');
    });
  }).on('clientError', (e, sock) => sock.destroy()));
  const onvifOpen = await camWeb('open'); const onvifLogin = await camWeb('login'); const plainWeb = await camWeb(null);

  const cfg = { ...DEFAULT_CONFIG, checkTrust: false, reverseDns: false };
  const analyse = (srv, service, over = {}) => new EndpointAnalyzer({ host: '127.0.0.1', ip: '127.0.0.1', port: srv.address().port, service, sni: null, hostIsName: false, names: [],
    connectTimeout: 1500, readTimeout: 1500, connectRetries: 0 }, { ...cfg, ...over }).run();
  const titles = (r) => r.findings.map((f) => `${f.severity}: ${f.title}`);
  const confirmed = (r, service, grade) => { assert.equal(r.service, service); assert.equal(r.plaintext, true); assert.equal(r.encrypted, false); assert.equal(r.grade, grade, `${service} grade`); assert(!r.error); };
  try {
    const [open, openClosing, both, basic, digest, empty, notSdp, rtmp, dNew, dOld, dOldest, dhip, reolink, oOpen, oLogin, web, ...rest] = await Promise.all([
      analyse(rtspOpen, 'rtsp'), analyse(rtspOpenClosing, 'rtsp'), analyse(rtspBoth, 'rtsp'), analyse(rtspBasic, 'rtsp'), analyse(rtspDigest, 'rtsp'), analyse(rtspEmpty, 'rtsp'), analyse(rtspNotSdp, 'rtsp'),
      analyse(rtmpServer, 'rtmp'), analyse(dahuaNew, 'dahua'), analyse(dahuaOld, 'dahua'), analyse(dahuaOldest, 'dahua'), analyse(dhipServer, 'dhip'), analyse(reolinkServer, 'reolink'), analyse(onvifOpen, 'http'), analyse(onvifLogin, 'http'), analyse(plainWeb, 'http'),
      ...['rtsp', 'rtmp', 'dahua', 'dhip', 'reolink'].map((svc) => analyse(silent, svc)), analyse(rtspOpen, 'rtsp', { checkPlaintext: false }),
    ]);
    confirmed(open, 'rtsp', 'F'); assert.equal(open.banner, 'RTSP server (TestCam/1.0): stream at /Streaming/Channels/101 readable without a login');
    assert.deepEqual(titles(open), ['critical: RTSP stream viewable without a login', 'high: RTSP without encryption']);
    assert(seen.length >= 3 && seen.every((x) => !/Authorization/i.test(x)), 'no credentials are ever sent');
    assert(!seen.some((x) => /^(SETUP|PLAY)/.test(x)), 'nothing is played');
    confirmed(openClosing, 'rtsp', 'F'); assert.match(openClosing.banner, /stream at \/stream1 readable without a login$/, 'a server that closes after every reply is asked on new connections');
    confirmed(both, 'rtsp', 'C'); assert.equal(both.banner, 'RTSP server (TestCam/1.0): login required (Digest, Basic)');
    assert.deepEqual(titles(both), ['high: RTSP without encryption', 'high: RTSP offers Basic authentication']);
    confirmed(basic, 'rtsp', 'F'); assert.deepEqual(titles(basic), ['critical: RTSP Basic authentication without encryption', 'high: RTSP without encryption']);
    confirmed(digest, 'rtsp', 'C'); assert.equal(digest.banner, 'RTSP server (TestCam/1.0): login required (Digest)'); assert.deepEqual(titles(digest), ['high: RTSP without encryption']);
    confirmed(empty, 'rtsp', 'C'); assert.equal(empty.banner, 'RTSP server (TestCam/1.0): no stream at the usual paths'); assert.deepEqual(titles(empty), ['high: RTSP without encryption']);
    confirmed(notSdp, 'rtsp', 'C'); assert.deepEqual(titles(notSdp), ['high: RTSP without encryption'], 'a 200 without a media description is not an open stream');
    confirmed(rtmp, 'rtmp', 'C'); assert.equal(rtmp.banner, 'RTMP server (plain handshake, version 3)'); assert.deepEqual(titles(rtmp), ['high: RTMP without encryption']);
    for (const [r, banner] of [[dNew, ', device AMC0TEST123'], [dOld, ', device AMC0TEST123, version 2.800.0000000.16.R (told without a login)'], [dOldest, ', version 2.800.0000000.16.R (told without a login)']]) {
      confirmed(r, 'dahua', 'C'); assert.equal(r.banner, `Dahua private protocol (DVRIP)${banner}`); assert.deepEqual(titles(r), ['high: Dahua private protocol without encryption']);
    }
    confirmed(dhip, 'dhip', 'C'); assert.equal(dhip.banner, 'Dahua DHIP (JSON device management)'); assert.deepEqual(titles(dhip), ['high: Dahua DHIP without encryption']); assert.equal(dhip.note, 'No encryption offered');
    confirmed(reolink, 'reolink', 'B'); assert.equal(reolink.banner, 'Reolink private protocol (Baichuan)'); assert.deepEqual(titles(reolink), ['medium: Reolink private protocol without TLS']); assert.equal(reolink.note, "No TLS: the vendor's own encryption");
    // ONVIF on a plain-HTTP port
    confirmed(oOpen, 'http', 'C'); assert.equal(oOpen.banner, 'ONVIF device service: TestCam TC-100 (firmware 1.2.3); answers without a login');
    assert.deepEqual(titles(oOpen), ['high: ONVIF camera control over plain HTTP', 'high: ONVIF answers device queries without a login', 'medium: Plain HTTP served without redirect to HTTPS']);
    confirmed(oLogin, 'http', 'C'); assert.equal(oLogin.banner, 'ONVIF device service');
    assert.deepEqual(titles(oLogin), ['high: ONVIF camera control over plain HTTP', 'medium: Plain HTTP served without redirect to HTTPS']);
    confirmed(web, 'http', 'B'); assert(!web.banner); assert.deepEqual(titles(web), ['medium: Plain HTTP served without redirect to HTTPS'], 'a web server without ONVIF gets no ONVIF finding');
    assert(posts.length >= 5 && posts.every((x) => x.startsWith('/onvif/device_service application/soap+xml') && !/Security|Password/i.test(x)), 'ONVIF requests carry no credentials');
    // a port that does not answer the protocol's probe keeps no name, whatever its number or hint says
    for (const r of rest.slice(0, 5)) { assert.equal(r.service, 'unknown'); assert.equal(r.grade, null); assert(!r.plaintext && !r.banner); assert.deepEqual(r.findings, []); }
    assert.equal(rest[5].service, 'unknown', 'plaintext checks switched off: no probe, no name');
    // on a port shared with web servers: HTTP is asked first, then the camera's protocol
    const shared = (srv, service) => { plain.SECOND_SERVICE[srv.address().port] = service; return analyse(srv, 'http'); };
    const [s5000, s9000, sWeb, sSilent] = await Promise.all([shared(dhipServer, 'dhip'), shared(reolinkServer, 'reolink'), shared(plainWeb, 'dhip'), shared(silent, 'reolink')]);
    confirmed(s5000, 'dhip', 'C'); confirmed(s9000, 'reolink', 'B'); assert(!s5000.http && !s9000.http);
    confirmed(sWeb, 'http', 'B'); assert.equal(sSilent.service, 'unknown'); assert.equal(sSilent.grade, null);
  } finally { for (const srv of servers) { delete plain.SECOND_SERVICE[srv.address()?.port]; srv.close(); } }
});

t('plain HTTP is recognised on any port that waits for the client, also where TLS is usual', async () => {
  const net = require('net'); const http = require('http');
  const { EndpointAnalyzer } = require('../src/analyzer');
  const { DEFAULT_SERVICES } = require('../src/tls/starttls');
  const listen = (srv) => new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve(srv)));
  const web = await listen(http.createServer((req, res) => { if (req.url !== '/') { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': 'text/html' }); res.end('<html><title>Hub</title></html>'); }).on('clientError', (e, sock) => sock.destroy()));
  const seen = [];
  const greeter = await listen(net.createServer((sock) => { sock.on('error', () => {}); sock.write('HELLO custom protocol 1.0\r\n'); sock.on('data', (d) => { seen.push(d.toString('latin1')); sock.destroy(); }); }));
  const mute = await listen(net.createServer((sock) => { sock.on('error', () => {}); sock.on('data', () => sock.destroy()); }));
  const analyse = (srv, service, over = {}) => new EndpointAnalyzer({ host: '127.0.0.1', ip: '127.0.0.1', port: srv.address().port, service, sni: null, hostIsName: false, names: [], connectTimeout: 1500, readTimeout: 1500, connectRetries: 0 },
    { ...require('../src/store').DEFAULT_CONFIG, checkTrust: false, reverseDns: false, ...over }).run();
  try {
    assert.equal(DEFAULT_SERVICES[8081], 'https');
    const [onHttps, anyPort, custom, nothing, off] = await Promise.all([analyse(web, 'https'), analyse(web, undefined), analyse(greeter, undefined), analyse(mute, undefined), analyse(web, 'https', { checkPlaintext: false })]);
    for (const r of [onHttps, anyPort]) { assert.equal(r.service, 'http'); assert.equal(r.plaintext, true); assert.equal(r.grade, 'B'); assert.equal(r.http.status, 200); }
    assert.equal(custom.service, 'unknown'); assert(!seen.some((x) => /^GET /.test(x)), 'a server that greets first is not asked for a web page');
    assert.equal(nothing.service, 'unknown'); assert.equal(nothing.grade, null); assert(!nothing.http);
    assert.equal(off.service, 'unknown', 'plaintext checks switched off');
  } finally { web.close(); greeter.close(); mute.close(); }
});

t('SMB over NetBIOS: a Windows machine that is out of sessions is asked again, so nothing is reported as unsupported for lack of a session', async () => {
  const net = require('net');
  const smb = require('../src/smb/smb');
  // an SMB 3.1.1 NEGOTIATE response captured from Samba (see smb.test.js); the dialect is set per request
  const reply311 = Buffer.from('fe534d4240000000000000000000010001000000000000000000000000000000fffe0000000000000000000000000000000000000000000000000000000000004100010011030300746573747372760000000000000000002f000000000080000000800000008000b61efb34fe8bdd01000000000000000080004a00d0000000604806062b0601050502a03e303ca00e300c060a2b06010401823702020aa32a3028a0261b246e6f745f646566696e65645f696e5f5246433431373840706c656173655f69676e6f72650000000000000100260000000000010020000100189b4e6ae852f86ce0478187f688138d272809516041face11f8f0f7370e7722000002000400000000000100020000000000080004000000000001000100', 'hex');
  const MAX = 2; let sessions = 0; const asked = []; let refusedBusy = 0;
  const srv = net.createServer((sock) => {
    sock.on('error', () => {}); let up = false; let buf = Buffer.alloc(0);
    sock.on('close', () => { if (up) sessions--; });
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]); if (!smb.frameComplete(buf)) return;
      const f = smb.unframe(buf); buf = Buffer.alloc(0);
      if (f.type === 0x81) {
        const raw = f.payload.subarray(1, 33); let name = '';
        for (let i = 0; i < 30; i += 2) name += String.fromCharCode(((raw[i] - 0x41) << 4) | (raw[i + 1] - 0x41));
        asked.push(name = name.trim());
        if (name !== 'WINBOX') return sock.end(Buffer.from([0x83, 0, 0, 1, 0x82])); // called name not present
        if (sessions >= MAX) { refusedBusy++; return sock.end(Buffer.from([0x83, 0, 0, 1, 0x83])); } // insufficient resources
        up = true; sessions++; return sock.write(Buffer.from([0x82, 0, 0, 0]));
      }
      const p = f.payload;
      if (p.readUInt32BE(0) !== 0xfe534d42 || p.readUInt16LE(12) !== 0) return sock.destroy(); // SMB1 is off; no session setup here
      const dialects = Array.from({ length: p.readUInt16LE(66) }, (_, i) => p.readUInt16LE(100 + i * 2)).filter((x) => x !== 0x02ff);
      const r = Buffer.from(reply311); r.writeUInt16LE(Math.max(...dialects), 68);
      setTimeout(() => { if (!sock.destroyed) sock.write(smb.frame(r)); }, 20);
    });
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const target = () => ({ host: '127.0.0.1', ip: '127.0.0.1', port: srv.address().port, netbios: true, names: ['winbox.example.net'], connectTimeout: 1500, readTimeout: 1500, connectRetries: 0 });
  try {
    const r = await smb.analyze(target());
    assert(!r.error, r.error); assert(refusedBusy > 0, 'the stand-in did run out of sessions');
    assert.deepEqual(r.protocolList, ['SMB2.0.2', 'SMB2.1', 'SMB3.0', 'SMB3.0.2', 'SMB3.1.1']);
    assert(!(r.details.errors || []).some((x) => /insufficient resources/.test(x)), JSON.stringify(r.details.errors));
    assert.equal(asked.filter((x) => x === '*SMBSERVER').length, 1, 'the name that worked is remembered');
  } finally { srv.close(); }
});

t('VNC over WebSocket (the browser console of QEMU virtual machines, Unraid ports 57xx) gets the VNC analysis', async () => {
  const net = require('net'); const crypto = require('crypto');
  const vnc = require('../src/vnc/vnc');
  const { EndpointAnalyzer } = require('../src/analyzer');
  assert(vnc.isWebSocketPort(5700) && vnc.isWebSocketPort(5799) && !vnc.isWebSocketPort(5900) && !vnc.isWebSocketPort(5699));
  const frame = (payload) => Buffer.concat([Buffer.from(payload.length < 126 ? [0x82, payload.length] : [0x82, 126, payload.length >> 8, payload.length & 0xff]), payload]);
  // a WebSocket server that speaks RFB 3.8 and offers the given security types; `seen` collects what clients sent, unmasked
  const wsVnc = (types, seen = []) => net.createServer((sock) => {
    sock.on('error', () => {});
    let upgraded = false; let buf = Buffer.alloc(0);
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      if (!upgraded) {
        const end = buf.indexOf('\r\n\r\n'); if (end < 0) return;
        const head = buf.subarray(0, end).toString('latin1'); buf = buf.subarray(end + 4);
        const key = (head.match(/\r\nSec-WebSocket-Key: (\S+)/) || [])[1];
        if (!/^GET \/ HTTP\/1\.1\r\n/.test(head) || !key || !/\r\nUpgrade: websocket/.test(head) || !/\r\nSec-WebSocket-Protocol: binary/.test(head)) { sock.end('HTTP/1.1 400 Bad Request\r\n\r\n'); return; }
        const accept = crypto.createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
        upgraded = true;
        // the banner travels with the response, as it may on a real connection
        sock.write(Buffer.concat([Buffer.from(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\nSec-WebSocket-Protocol: binary\r\n\r\n`), frame(Buffer.from('RFB 003.008\n'))]));
      }
      while (buf.length >= 6 && buf.length >= 6 + (buf[1] & 0x7f)) {
        const n = buf[1] & 0x7f; assert(buf[1] & 0x80, 'client frames are masked');
        const payload = Buffer.from(buf.subarray(6, 6 + n)); for (let i = 0; i < n; i++) payload[i] ^= buf[2 + (i % 4)];
        buf = buf.subarray(6 + n); seen.push(payload.toString('latin1'));
        if (payload.toString('latin1') === 'RFB 003.008\n') sock.write(frame(Buffer.from([types.length, ...types])));
      }
    });
  });
  const listen = (srv, port) => new Promise((resolve) => { srv.once('error', () => resolve(false)); srv.listen(port, '127.0.0.1', () => resolve(true)); });
  const seen = []; const open = wsVnc([1], seen); const password = wsVnc([2]); const web = net.createServer((sock) => { sock.on('error', () => {}); sock.on('data', () => sock.end('HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n')); });
  await listen(open, 0); await listen(web, 0);
  let port = 0; // the analyzer asks for WebSocket VNC on ports 5700-5799 only: take a free one
  for (let p = 5799; p >= 5720 && !port; p--) if (await listen(password, p)) port = p;
  assert(port, 'no free port in 5720-5799 for the test server');
  try {
    const target = (srv, over) => ({ host: '127.0.0.1', ip: '127.0.0.1', port: srv.address().port, connectTimeout: 1500, readTimeout: 1500, connectRetries: 0, ...over });
    assert.equal(await vnc.detect(target(open, { websocket: true })), true);
    assert.equal(await vnc.detect(target(web, { websocket: true })), false, 'an HTTP server that does not upgrade');
    const a = await vnc.analyze(target(open, { websocket: true }));
    assert.deepEqual(a.protocolList, ['RFB 3.8', 'WebSocket']); assert.equal(a.encrypted, false); assert.equal(a.tls, false);
    assert.deepEqual(a.details.securityTypes.map((x) => x.name), ['None']); assert.match(a.details.notes.join(' '), /WebSocket/);
    assert.deepEqual(a.findings.map((f) => f.severity), ['critical', 'high']);
    assert(seen.includes('RFB 003.008\n'), 'the client version went out in a masked frame');
    // through the analyzer, on a 57xx port without any hint
    const r = await new EndpointAnalyzer({ ...target(password), sni: null, hostIsName: false, names: [] }, { ...require('../src/store').DEFAULT_CONFIG, checkTrust: false, reverseDns: false }).run();
    assert.equal(r.service, 'vnc'); assert.equal(r.grade, 'C'); assert.deepEqual(r.protocolList, ['RFB 3.8', 'WebSocket']);
    assert.deepEqual(r.findings.map((f) => f.title), ['VNC Authentication (DES challenge-response) offered', 'No encrypted VNC security type offered']);
  } finally { open.close(); password.close(); web.close(); }
});

t('VNC server that refuses the scanner is not graded, and not compared with the scans around it', async () => {
  const { EndpointAnalyzer } = require('../src/analyzer');
  const { diffScans } = require('../src/changes');
  const { createServer } = require('./fakes/vnc');
  const run = async (cfg) => {
    const srv = createServer(cfg); await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    try { return await new EndpointAnalyzer({ host: '127.0.0.1', ip: '127.0.0.1', port: srv.address().port, service: 'vnc', sni: null, hostIsName: false, names: [], connectTimeout: 1500, readTimeout: 1500, connectRetries: 0 }, { ...require('../src/store').DEFAULT_CONFIG, checkTrust: false, reverseDns: false }).run(); } finally { srv.close(); }
  };
  const refused = await run({ reason: 'Too many security failures' }); const normal = await run({ types: [2] });
  assert.equal(refused.service, 'vnc'); assert.equal(refused.grade, null); assert(!refused.error);
  assert.match(refused.note, /Too many security failures/); assert.deepEqual(refused.findings.map((f) => f.severity), ['info']);
  assert.equal(normal.grade, 'C'); assert(!normal.proto.inconclusive);
  const at = (r) => { const c = JSON.parse(JSON.stringify(r)); c.port = 5900; delete c.changes; return c; };
  const diff = (a, b) => diffScans({ results: [at(a)] }, [at(b)]);
  assert.deepEqual(diff(refused, normal), []); assert.deepEqual(diff(normal, refused), []);
  const old = at(refused); old.grade = 'A'; delete old.proto.inconclusive; // as saved by earlier versions
  assert.deepEqual(diff(old, normal), [], 'no "Grade dropped A -> C"');
  assert.deepEqual(diff({ ...normal, grade: 'A', findings: [] }, normal).map((c) => c.title), ['Grade dropped A → C', ...normal.findings.filter((f) => f.severity === 'high').map((f) => `New weakness: ${f.title}`)], 'real changes are still reported');
});

t('QUIC server that never answers a handshake gets the grade "?", and is not compared with the scans around it', async () => {
  const { analyzeUDPModule } = require('../src/analyzer');
  const { diffScans } = require('../src/changes');
  const { createServer } = require('./fakes/quic');
  const run = async (mode) => {
    const s = await createServer(mode);
    try { return await analyzeUDPModule('quic', { host: '127.0.0.1', ip: '127.0.0.1', port: s.address().port, sni: null, hostIsName: false, names: [], connectTimeout: 300, readTimeout: 300, connectRetries: 0 }, { ...require('../src/store').DEFAULT_CONFIG, readTimeoutMs: 300, enumerateCiphers: false }); } finally { s.close(); }
  };
  const [silent, refused, hello] = await Promise.all(['silent', 'refuse', 'hello'].map(run));
  for (const r of [silent, refused]) { assert.equal(r.service, 'quic'); assert.equal(r.encrypted, true); assert.equal(r.grade, '?'); assert(r.note); assert(r.findings.some((f) => /^QUIC not analysed/.test(f.title))); }
  assert.equal(hello.grade, 'A-', 'draft-29 offered: low'); assert(!hello.proto.inconclusive);
  const at = (r) => { const c = JSON.parse(JSON.stringify(r)); c.port = 443; delete c.changes; return c; };
  const worse = at(hello); worse.grade = 'B'; worse.findings.push({ severity: 'medium', category: 'x', title: 'x' });
  const old = at(silent); old.grade = 'A-'; delete old.proto.inconclusive; // as saved by earlier versions
  for (const before of [silent, old]) assert.deepEqual(diffScans({ results: [at(before)] }, [at(worse)]), []);
  assert.equal(diffScans({ results: [at(hello)] }, [at(worse)]).length, 2, 'real changes are still reported');
});

// ---- protocol module test files ----
const { execFileSync } = require('child_process');
for (const f of fs.readdirSync(__dirname).filter((x) => x.endsWith('.test.js')).sort()) {
  t(`module tests: ${f}`, () => {
    try { execFileSync(process.execPath, [path.join(__dirname, f)], { stdio: 'pipe', timeout: 120000 }); }
    catch (e) { throw new Error(`${f} failed:\n${String(e.stdout || '').slice(-1500)}${String(e.stderr || '').slice(-1500)}`); }
  });
}
Promise.all(pending).then(() => { if (!process.exitCode) console.log(`\n${n} tests passed`); });
