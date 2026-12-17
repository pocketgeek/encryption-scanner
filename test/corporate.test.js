'use strict';
// Corporate protocols against stand-in servers that answer as the protocol's documentation says:
// with and without a login, and something else entirely on the port. Plus the ports nothing is sent to.
const assert = require('assert');
const net = require('net');
const dgram = require('dgram');
const tls = require('tls');
const crypto = require('crypto');
const { EndpointAnalyzer } = require('../src/analyzer');
const { PROBES } = require('../src/plainprobes');
const { DEFAULT_CONFIG } = require('../src/store');
const { DEFAULT_SERVICES } = require('../src/tls/starttls');
const plain = require('../src/plaintext');
const modules = require('../src/modules');
const { holdBack } = require('../src/guard');
const { Scan, defaultPortList, udpDetect } = require('../src/scanner');
const { Probe, COMMON_TCP } = require('../src/probe');
const { parsePorts } = require('../src/targets');

const { L, t, tTLS, closers, u16, u32, le16, le32, cat, serve, udpServe, cfg, target, analyse, udp, titles, has, hasNot, ours, web, httpServe, httpsServe, pair, run } = require('./standins');

t('tables: every service has a probe and a finding; default and common ports contain the new ones', () => {
  for (const s of ['redis', 'amqp', 'kafka', 'mqtt', 'memcached', 'zookeeper', 'cassandra', 'oracle', 'sap', 'db2', 'winrm', 'smartinstall', 'tacacs', 'socks', 'rsh']) {
    assert.equal(typeof PROBES[s], 'function', s); assert.equal(plain.plaintextFindings(s).length, 1, s);
  }
  const wanted = [3268, 3269, 6379, 6380, 2375, 2376, 2380, 2484, 4848, 5601, 5671, 5984, 5985, 6443, 7001, 7002, 8089, 8140, 8172, 8200, 8500, 8501, 8530, 8531, 9094, 9142, 9401, 9419, 10255, 15671, 15672, 44300, 50001,
    5672, 9092, 1883, 11211, 2181, 9042, 1521, 3200, 3299, 3300, 50000, 5060, 4786, 49, /* NICE */ 2007, 2012, 2013, 2014, 3113, 5620, 5621, 5630, 5633, 5634, 5638, 5650, 5065, 6505, 20010, 25002, 30010, 50817];
  const def = defaultPortList(DEFAULT_CONFIG); const common = new Set(parsePorts(COMMON_TCP).map((p) => p.port));
  for (const p of wanted) { assert(def.some((x) => x.port === p && x.transport === 'tcp'), `default ${p}`); assert(common.has(p), `common ${p}`); }
  for (const [p, s] of [[1434, 'sqlbrowser'], [5060, 'sip'], [1701, 'l2tp']]) assert(def.some((x) => x.port === p && x.transport === 'udp' && x.service === s), s);
  for (const p of [9100, 102, 502, 802, 1502, 4840, 6607]) assert(!def.some((x) => x.port === p), `${p} is not a default port`);
  for (const p of [8501, 30010, 5065, 9094]) assert(DEFAULT_SERVICES[p], String(p));
});

t('Redis', async () => {
  const redis = (line) => serve((s, d) => (ours(d, 'PING') ? void s.write(line) : false));
  const open = await analyse(await redis('+PONG\r\n'), 'redis'); assert.equal(open.service, 'redis'); assert.equal(open.grade, 'F'); has(open, /critical: Redis accepts commands/);
  const auth = await analyse(await redis('-NOAUTH Authentication required.\r\n'), 'redis'); assert.match(auth.banner, /login required/); hasNot(auth, /accepts commands/);
  const prot = await analyse(await redis('-DENIED Redis is running in protected mode\r\n'), 'redis'); assert.match(prot.banner, /protected mode/);
  const other = await analyse(await serve(() => false), 'redis'); assert.equal(other.service, 'unknown'); assert.equal(other.grade, null);
});

t('AMQP', async () => {
  const lstr = (s) => cat(u32(s.length), s); const prop = (k, v) => cat(Buffer.from([k.length]), k, 'S', lstr(v));
  const broker = (mechs) => serve((s, d) => {
    if (!d.equals(Buffer.from('AMQP\0\0\x09\x01', 'latin1'))) return false;
    const table = cat(prop('product', 'RabbitMQ'), prop('version', '3.13.1'));
    const args = cat(u16(10), u16(10), Buffer.from([0, 9]), u32(table.length), table, lstr(mechs), lstr('en_US'));
    s.write(cat(Buffer.from([1, 0, 0]), u32(args.length), args, Buffer.from([0xce])));
  });
  const srv = await broker('PLAIN AMQPLAIN ANONYMOUS'); const r = await analyse(srv, 'amqp');
  assert.equal(r.service, 'amqp'); assert.match(r.banner, /RabbitMQ 3\.13\.1; logins: PLAIN, AMQPLAIN, ANONYMOUS/); has(r, /medium: AMQP broker offers anonymous/); has(r, /high: AMQP broker without TLS/);
  assert(srv.received.every((d) => d.toString('latin1').startsWith('AMQP')), 'nothing but AMQP was sent');
  hasNot(await analyse(await broker('PLAIN'), 'amqp'), /anonymous/);
  const v1 = await analyse(await serve((s, d) => (ours(d, 'AMQP') ? void s.end(Buffer.from('AMQP\0\x01\0\0', 'latin1')) : false)), 'amqp'); assert.match(v1.banner, /protocol 1\.0/);
});

t('Kafka', async () => {
  const broker = (mode) => serve((s, d) => {
    s.state.buf = cat(s.state.buf || Buffer.alloc(0), d); const b = s.state.buf;
    if (b.length < 4 || b.length < 4 + b.readUInt32BE(0)) return;
    const key = b.readInt16BE(4); const version = b.readInt16BE(6); const id = b.subarray(8, 12); const body = b.subarray(14 + b.readInt16BE(12)); s.state.buf = Buffer.alloc(0);
    const reply = (x) => s.write(cat(u32(4 + x.length), id, x));
    if (key === 18) { assert.equal(version, 0); return void reply(cat(u16(0), u32(3), u16(3), u16(0), u16(12), u16(17), u16(0), u16(1), u16(18), u16(0), u16(3))); }
    if (key === 17) { if (mode === 'sasl') return void reply(cat(u16(33), u32(2), u16(5), 'PLAIN', u16(13), 'SCRAM-SHA-256')); return void reply(cat(u16(34), u32(0))); }
    if (key === 3 && mode === 'open') { assert.equal(version, 4); assert.deepEqual([...body], [0, 0, 0, 0, 0], 'no topics, none created'); return void reply(cat(u32(0), u32(1), u32(1), u16(2), 'k1', u32(9092), u16(0xffff), u16(2), 'id', u32(1), u32(0))); }
    return false;
  });
  const open = await analyse(await broker('open'), 'kafka'); assert.equal(open.service, 'kafka'); has(open, /high: Kafka serves clients without/);
  const sasl = await analyse(await broker('sasl'), 'kafka'); assert.match(sasl.banner, /login required \(PLAIN, SCRAM-SHA-256\)/); has(sasl, /PLAIN logins without TLS/); hasNot(sasl, /serves clients/);
  const shy = await analyse(await broker('closed'), 'kafka'); assert.equal(shy.service, 'kafka'); hasNot(shy, /serves clients/);
});

t('MQTT, Memcached, ZooKeeper', async () => {
  const mqtt = (code) => serve((s, d) => (d[0] === 0x10 && d.toString('latin1', 4, 8) === 'MQTT' ? void s.write(Buffer.from([0x20, 2, 0, code])) : false));
  has(await analyse(await mqtt(0), 'mqtt'), /high: MQTT broker accepts clients without/);
  const auth = await analyse(await mqtt(5), 'mqtt'); assert.match(auth.banner, /login required/); hasNot(auth, /accepts clients/);
  const mc = (line) => serve((s, d) => (ours(d, 'version\r\n') ? void s.write(line) : false));
  const open = await analyse(await mc('VERSION 1.6.21\r\n'), 'memcached'); assert.match(open.banner, /1\.6\.21/); has(open, /high: Memcached accepts/);
  hasNot(await analyse(await mc('CLIENT_ERROR unauthenticated\r\n'), 'memcached'), /accepts/);
  const zk = (text) => serve((s, d) => (ours(d, 'srvr') ? void s.end(text) : false));
  assert.equal((await analyse(await zk('Zookeeper version: 3.8.4-abc, built on 2024\nLatency min/avg/max: 0/0.0/0\nMode: standalone\nNode count: 5\n'), 'zookeeper')).banner, 'ZooKeeper 3.8.4 (standalone)');
  assert.equal((await analyse(await zk('srvr is not executed because it is not in the whitelist.\n'), 'zookeeper')).service, 'zookeeper');
});

t('Cassandra', async () => {
  const str = (s) => cat(u16(s.length), s); const list = (l) => cat(u16(l.length), ...l.map(str));
  const db = (auth) => serve((s, d) => {
    if (d[0] !== 4) return false;
    const reply = (op, body) => s.write(cat(Buffer.from([0x84, 0, 0, d[3], op]), u32(body.length), body));
    if (d[4] === 5) return void reply(6, cat(u16(2), str('COMPRESSION'), list(['lz4']), str('CQL_VERSION'), list(['3.4.6'])));
    if (d[4] === 1) { assert(d.includes('CQL_VERSION') && d.includes('3.4.6')); return void (auth ? reply(3, str('org.apache.cassandra.auth.PasswordAuthenticator')) : reply(2, Buffer.alloc(0))); }
    return false;
  });
  has(await analyse(await db(false), 'cassandra'), /critical: Cassandra accepts/);
  const r = await analyse(await db(true), 'cassandra'); assert.match(r.banner, /CQL 3\.4\.6\): login required/); hasNot(r, /accepts/);
});

t('Oracle, SAP and Db2: named, graded as not encrypted as far as can be seen', async () => {
  const refuse = '(DESCRIPTION=(TMP=)(VSNNUM=318767104)(ERR=1189)(ERROR_STACK=(ERROR=(CODE=1189)(EMFI=4))))';
  const ora = await serve((s, d) => {
    if (d[4] !== 1 || d.readUInt16BE(0) !== d.length) return false;
    assert.equal(d.toString('latin1', d.readUInt16BE(26)), '(CONNECT_DATA=(COMMAND=VERSION))'); assert.equal(d.readUInt16BE(24), 32);
    s.end(cat(u16(12 + refuse.length), u16(0), Buffer.from([4, 0, 0, 0, 0x22, 0]), u16(refuse.length), refuse));
  });
  const o = await analyse(ora, 'oracle'); assert.equal(o.banner, 'Oracle TNS listener 19.0'); assert.equal(o.grade, 'B'); assert.match(o.note, /native network encryption/);
  assert.equal(ora.received.length, 1, 'one packet, and no TLS hello');
  const sap = await serve((s, d) => (d.equals(cat(u32(8), 'NI_PING\0')) ? void s.write(cat(u32(8), 'NI_PONG\0')) : false));
  assert.equal((await analyse(sap, 'sap')).service, 'sap');
  const ebc = Buffer.from('d8c4c2f261d5e36040', 'hex'); // "QDB2/NT- "
  const db2 = await serve((s, d) => {
    if (d[2] !== 0xd0 || d.readUInt16BE(8) !== 0x1041 || d.readUInt16BE(0) !== d.length) return false;
    const p = cat(u16(4 + ebc.length), u16(0x1147), ebc, u16(12), u16(0x115a), Buffer.from('e2d8d3f1f1f0f5f9', 'hex'));
    s.write(cat(u16(10 + p.length), Buffer.from([0xd0, 2, 0, 1]), u16(4 + p.length), u16(0x1443), p));
  });
  const r = await analyse(db2, 'db2'); assert.equal(r.banner, 'Db2 server (QDB2/NT-, SQL11059)'); assert.equal(r.grade, 'B');
  for (const svc of ['oracle', 'sap', 'db2']) assert.equal((await analyse(await serve((s) => void s.end('HTTP/1.0 400 Bad Request\r\n\r\n')), svc)).service, 'http', `${svc}: a web server is not mistaken for it`);
});

t('Cisco Smart Install and TACACS+', async () => {
  const si = await analyse(await serve((s, d) => (d.toString('hex') === '000000010000000100000004000000080000000100000000' ? void s.write(Buffer.from('000000040000000000000003000000080000000100000000', 'hex')) : false)), 'smartinstall');
  assert.equal(si.service, 'smartinstall'); assert.equal(si.grade, 'F');
  const tac = (flags, status) => serve((s, d) => {
    if (d[0] >> 4 !== 0xc || d[1] !== 1 || d.length !== 12 + d.readUInt32BE(8)) return false;
    s.write(cat(Buffer.from([0xc0, 1, 2, flags]), d.subarray(4, 8), u32(6), Buffer.from([status, 0, 0, 0, 0, 0])));
  });
  has(await analyse(await tac(1, 4), 'tacacs'), /high: TACACS\+ accepts unobfuscated/);
  const ok = await analyse(await tac(1, 7), 'tacacs'); assert.equal(ok.service, 'tacacs'); assert.equal(ok.grade, 'B'); hasNot(ok, /unobfuscated/);
});

t('admin APIs over HTTP: open, with a login, and something else', async () => {
  const j = (x) => ({ status: 200, body: JSON.stringify(x) });
  const open = {
    docker: { '/version': j({ Version: '27.1.1', ApiVersion: '1.46' }) },
    kubelet: { '/pods': j({ kind: 'PodList', apiVersion: 'v1', items: [] }) },
    etcd: { '/version': j({ etcdserver: '3.5.9', etcdcluster: '3.5.0' }), '/v3/kv/range': (h, body) => { assert.equal(JSON.parse(body).count_only, true); return j({ header: { revision: '7' }, count: '312' }); } },
    elasticsearch: { '/': j({ name: 'n1', cluster_name: 'logs', version: { number: '8.14.0' }, tagline: 'You Know, for Search' }) },
    consul: { '/v1/agent/self': j({ Config: { Datacenter: 'dc1', Version: '1.19.0' } }) },
  };
  for (const [name, routes] of Object.entries(open)) {
    const r = await analyse(await httpServe(web(routes), true), name);
    assert.equal(r.service, name); assert.equal(r.grade, 'F', name); assert.match(r.banner, /answers without a login/); has(r, /^critical: .*(open|readable) without a/);
  }
  const closed = {
    kubelet: { '/pods': { status: 401, body: 'Unauthorized' } },
    etcd: { '/version': j({ etcdserver: '3.5.9' }), '/v3/kv/range': { status: 400, body: '{"error":"etcdserver: user name is empty","code":3}' } },
    elasticsearch: { '/': { status: 401, body: '{"error":{"type":"security_exception"}}', headers: { 'WWW-Authenticate': 'Basic realm="security" charset="UTF-8"' } } },
    consul: { '/v1/agent/self': { status: 403, body: 'Permission denied: anonymous token lacks permission \'agent:read\'' } },
  };
  for (const [name, routes] of Object.entries(closed)) {
    const r = await analyse(await httpServe(web(routes)), name);
    assert.equal(r.service, name); assert.match(r.banner, /login required/); hasNot(r, /without a (login|token)/);
  }
  const other = await analyse(await httpServe(web({ '/': { status: 200, body: 'hello' } })), 'docker'); assert.equal(other.service, 'http'); hasNot(other, /Docker/);
  const off = await analyse(await httpServe(web(open.docker)), 'docker', { ...cfg, checkAdminAPIs: false }); assert.equal(off.service, 'http'); hasNot(off, /Docker/);
});

t('AD certificate web enrolment, and WinRM over HTTP', async () => {
  const ntlm = { status: 401, body: '', headers: { 'WWW-Authenticate': 'Negotiate, NTLM' } };
  const iis = 'Microsoft-IIS/10.0';
  const ca = await analyse(await httpServe(web({ '/': { status: 200, body: 'IIS' }, '/certsrv/': ntlm }, iis)), 'http');
  assert.equal(ca.grade, 'F'); has(ca, /critical: AD CS web enrolment over plain HTTP/); assert.match(ca.banner, /certsrv/);
  hasNot(await analyse(await httpServe((m, u, h) => ({ status: 401, body: '', headers: { Server: iis, 'WWW-Authenticate': 'NTLM' } })), 'http'), /AD CS/); // the whole site wants a login
  const apache = await httpServe(web({ '/': { status: 200, body: 'x' }, '/certsrv/': ntlm }, 'Apache')); hasNot(await analyse(apache, 'http'), /AD CS/);
  assert(!apache.received.some((d) => d.includes('certsrv')), 'only Microsoft servers are asked');

  const winrm = (basic) => httpServe(web({ '/wsman': (h, body) => (h.wsmanidentify && /Identify/.test(body)
    ? { status: 200, body: '<s:Envelope xmlns:s="x"><s:Body><wsmid:IdentifyResponse xmlns:wsmid="y"><wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor></wsmid:IdentifyResponse></s:Body></s:Envelope>' }
    : { status: 401, body: '', headers: { 'WWW-Authenticate': `Negotiate, Kerberos${basic ? ', Basic realm="WSMAN"' : ''}` } }) }, 'Microsoft-HTTPAPI/2.0'));
  const w = await analyse(await winrm(false), 'winrm'); assert.equal(w.service, 'winrm'); assert.equal(w.grade, 'A-'); assert.match(w.banner, /Microsoft Corporation/);
  const b = await analyse(await winrm(true), 'winrm'); assert.equal(b.grade, 'F'); has(b, /critical: WinRM offers Basic/);
});

// ---- TLS ----
tTLS('the same checks over HTTPS count towards the TLS grade', async () => {
  const docker = await analyse(await httpsServe(web({ '/version': { status: 200, body: '{"ApiVersion":"1.46","Version":"27.1.1"}' } })), 'docker');
  assert.equal(docker.tls, true); assert.equal(docker.grade, 'F'); has(docker, /critical: Docker API open/);
  const ca = await analyse(await httpsServe(web({ '/': { status: 200, body: 'x' }, '/certsrv/': { status: 401, body: '', headers: { 'WWW-Authenticate': 'NTLM' } } }, 'Microsoft-IIS/10.0')), 'https');
  has(ca, /info: AD CS web enrolment accepts Windows logins/);
  const w = await analyse(await httpsServe(web({ '/wsman': { status: 401, body: '', headers: { 'WWW-Authenticate': 'Basic realm="WSMAN"' } } }, 'Microsoft-HTTPAPI/2.0')), 'winrm-https');
  has(w, /low: WinRM accepts Basic/);
});

tTLS('LDAPS channel binding of a domain controller: never, when supported, always; no login anywhere else', async () => {
  const { ber, element, children, USER, AD_CAPABILITY } = require('../src/ldap/binding');
  const dc = (policy, caps = [AD_CAPABILITY]) => new Promise((resolve) => {
    const s = tls.createServer(pair, (sock) => {
      sock.on('error', () => {}); let buf = Buffer.alloc(0);
      sock.on('data', (d) => {
        buf = cat(buf, d); let e; try { e = element(buf); } catch { return sock.destroy(); } if (!e) return; buf = buf.subarray(e.end);
        const [id, op] = children(e.body); const msg = (o) => ber(0x30, ber(2, id.body), o);
        const result = (tag, code, dn, text) => ber(tag, ber(0x0a, Buffer.from([code])), ber(4, dn), ber(4, text));
        if (op.tag === 0x63) { sock.write(msg(ber(0x64, ber(4, ''), ber(0x30, ber(0x30, ber(4, 'supportedCapabilities'), ber(0x31, ...caps.map((c) => ber(4, c)))))))); return sock.write(msg(result(0x65, 0, '', ''))); }
        const auth = children(op.body)[2]; s.logins.push(auth.tag);
        if (auth.tag === 0x8a) {
          const info = Buffer.from('02000800' + '43004f0052005000' + '07000800' + '00c0bd6f0e1ddb01' + '00000000', 'hex');
          const c = Buffer.alloc(56); c.write('NTLMSSP\0', 0, 'latin1'); c.writeUInt32LE(2, 8); c.writeUInt32LE(0xa2898205, 20); crypto.randomBytes(8).copy(c, 24); c.writeUInt16LE(info.length, 40); c.writeUInt16LE(info.length, 42); c.writeUInt32LE(56, 44);
          return sock.write(msg(result(0x61, 0, cat(c, info), '')));
        }
        const m = auth.body; assert.equal(m.readUInt32LE(8), 3); const field = (o) => m.subarray(m.readUInt32LE(o + 4), m.readUInt32LE(o + 4) + m.readUInt16LE(o));
        assert.equal(field(36).toString('utf16le'), USER);
        const bound = field(20).subarray(44).includes(Buffer.from([10, 0, 16, 0]));
        const bad = policy === 'always' || (policy === 'when supported' && bound);
        sock.write(msg(result(0x61, 49, '', `80090346: LdapErr: DSID-0C090597, comment: AcceptSecurityContext error, data ${bad ? '80090346' : '52e'}, v4563\0`.replace(/^80090346/, bad ? '80090346' : '8009030C'))));
      });
    });
    s.logins = []; s.on('tlsClientError', () => {}); closers.push(() => s.close()); s.listen(0, L, () => resolve(s));
  });
  for (const [policy, logins, finding] of [['never', 2, /medium: LDAPS channel binding not checked/], ['when supported', 2, /low: LDAPS channel binding optional/], ['always', 1, null]]) {
    const s = await dc(policy); const r = await analyse(s, 'ldaps');
    assert.match(r.banner || '', new RegExp(`channel binding: ${policy}$`)); assert.equal(s.logins.filter((x) => x === 0x8b).length, logins, `${policy}: login attempts`);
    if (finding) has(r, finding); else hasNot(r, /channel binding/);
  }
  const openldap = await dc('never', ['1.3.6.1.4.1.4203.1.5.1']); const r = await analyse(openldap, 'ldaps'); assert.equal(openldap.logins.length, 0, 'no login on a server that is not Active Directory'); hasNot(r, /channel binding/);
  const off = await dc('never'); await analyse(off, 'ldaps', { ...cfg, checkLDAPBinding: false }); assert.equal(off.logins.length, 0);
});

// ---- UDP and SIP ----
const ssrp = (list) => { const b = Buffer.from(list.map((x) => `ServerName;SQL01;InstanceName;${x[0]};IsClustered;No;Version;15.0.2000.5${x[1] ? `;tcp;${x[1]}` : ''};;`).join(''), 'latin1'); return cat(Buffer.from([5]), le16(b.length), b); };
t('SQL Server Browser: instances are listed, and their ports analysed', async () => {
  const s = await udpServe((m) => (m.length === 1 && m[0] === 3 ? ssrp([['PROD', 50123], ['PIPES', 0]]) : null));
  const r = await udp('sqlbrowser', s);
  assert.deepEqual(r.proto.details.instances.map((x) => [x.instance, x.tcpPort]), [['PROD', 50123], ['PIPES', null]]); assert.equal(r.grade, 'A-');
  // in a scan: the instance's port is on no list, and is followed unless the target has its own ports
  const sql = await serve(() => false); const port = sql.address().port;
  const b = await udpServe((m) => (m[0] === 3 ? ssrp([['PROD', port]]) : null)); const bp = b.address().port;
  const scan = async (c) => { const x = new Scan('t', { ...cfg, dnsServers: '', exclude: '', ...c }); const logs = []; x.on('log', (l) => logs.push(l.msg)); await x.run(); assert.equal(x.state.status, 'completed', x.state.errors.join()); return { x, logs }; };
  const { x } = await scan({ targets: L, ports: '', udpPorts: `${bp}/sqlbrowser` });
  const row = x.results.find((q) => q.port === port); assert(row, 'instance analysed'); assert.equal(row.found, 'sqlbrowser'); assert.equal(row.transport, 'tcp');
  assert.equal(x.state.discovery.done, x.state.discovery.total); assert.equal(x.state.analysis.done, x.state.analysis.total);
  const own = await scan({ targets: `${L}:${bp}/udp/sqlbrowser`, ports: '', udpPorts: '' });
  assert(!own.x.results.some((q) => q.port === port)); assert(own.logs.some((l) => /its own port list/.test(l)));
});

t('SIP over UDP and TCP, L2TP', async () => {
  const answer = (d) => { const q = d.toString('latin1'); assert.match(q, /^OPTIONS sip:/); return `SIP/2.0 200 OK\r\n${q.match(/Via: .*\r\n/)[0]}Server: Asterisk PBX 20.5\r\nAllow: INVITE, OPTIONS\r\nContent-Length: 0\r\n\r\n`; };
  const u = await udp('sip', await udpServe((m) => Buffer.from(answer(m)))); assert.equal(u.grade, 'C'); assert.equal(u.proto.details.software, 'Asterisk PBX 20.5');
  const c = await analyse(await serve((s, d) => void s.write(answer(d))), 'sip'); assert.equal(c.service, 'sip'); has(c, /high: SIP without TLS/);
  assert.equal((await analyse(await serve(() => false), 'sip')).service, 'unknown');

  const avp = (type, v) => cat(u16(0x8000 | (6 + v.length)), u16(0), u16(type), v);
  const lns = (type) => udpServe((m) => {
    assert.equal(m.readUInt16BE(0), 0xc802); assert.equal(m.readUInt16BE(2), m.length);
    if (m.readUInt16BE(4) !== 0) return null; // for our tunnel: the StopCCN
    const own = m.subarray(m.indexOf(Buffer.from([0x80, 8, 0, 0, 0, 9])) + 6); const avps = cat(avp(0, u16(type)), avp(7, Buffer.from('vpn-gw')), avp(8, Buffer.from('MikroTik')), avp(9, u16(77)));
    return cat(u16(0xc802), u16(12 + avps.length), own.subarray(0, 2), u16(0), u16(0), u16(1), avps);
  });
  const s = await lns(2); const r = await udp('l2tp', s); has(r, /high: L2TP tunnels accepted/); assert.equal(r.proto.details.hostName, 'vpn-gw');
  await new Promise((q) => setTimeout(q, 50)); const last = s.received.at(-1); assert.equal(last.readUInt16BE(4), 77, 'the tunnel is closed again'); assert.equal(last.readUInt16BE(18), 4);
  has(await udp('l2tp', await lns(4)), /medium: L2TP answers outside IPsec/);
});

// ---- industrial ----
const on = { ...cfg, checkIndustrial: true };
t('Modbus, S7, BACnet and OPC UA answer their own requests only', async () => {
  const obj = (id, s) => cat(Buffer.from([id, s.length]), s);
  const mb = (d, x) => cat(d.subarray(0, 4), u16(1 + x.length), d.subarray(6, 7), x);
  const plc = await serve((s, d) => (d.length === 11 && d[7] === 0x2b ? void s.write(mb(d, cat(Buffer.from([0x2b, 0x0e, 1, 1, 0, 0, 2]), obj(0, 'Schneider Electric'), obj(1, 'BMX P34 2020')))) : false));
  const m = await analyse(plc, 'modbus', on); assert.equal(m.grade, 'F'); assert.equal(m.proto.details.vendor, 'Schneider Electric'); assert.equal(plc.received.length, 1, 'one request, no TLS hello');
  assert.equal((await analyse(await serve((s, d) => void s.write(mb(d, Buffer.from([0xab, 1])))), 'modbus', on)).service, 'modbus');

  const s7 = await serve((s, d) => {
    if (d[5] === 0xe0) return void s.write(Buffer.from('0300001611d00001000100c0010ac1020100c2020102', 'hex'));
    if (d[7] === 0x32) return void s.write(Buffer.from('0300001b02f080320300000000000800000000f0000001000100f0', 'hex')); return false;
  });
  const s = await analyse(s7, 's7', on); assert.equal(s.service, 's7'); has(s, /high: Siemens S7/);
  const mms = await analyse(await serve((x, d) => (d[5] === 0xe0 ? void x.write(Buffer.from('0300000b06d00001000100', 'hex')) : false)), 's7', on); has(mms, /medium: Industrial protocol/);

  const name = (id, v) => { const str = cat(Buffer.from([0x75, v.length + 1, 0]), v); const b = cat(Buffer.from([1, 0, 0x30, 1, 0x0c, 0x0c, 2, 0, 0, 1, 0x19, id, 0x3e]), str, Buffer.from([0x3f])); return cat(Buffer.from([0x81, 0x0a]), u16(4 + b.length), b); };
  const bac = await udp('bacnet', await udpServe((q) => (q[0] === 0x81 ? name(q[16], q[16] === 0x79 ? 'Honeywell' : 'WEB-8000') : null))); assert.deepEqual(bac.proto.details, { vendor: 'Honeywell', model: 'WEB-8000' }); assert.equal(bac.grade, 'C');

  const str = (x) => (x == null ? le32(0xffffffff) : cat(le32(x.length), x)); const header = cat(Buffer.alloc(8), le32(1), le32(0), Buffer.from([0]), le32(0), Buffer.from([0, 0, 0])); const P = 'http://opcfoundation.org/UA/SecurityPolicy#';
  const ep = (mode, policy, logins) => cat(str('opc.tcp://plc:4840'), str('urn:plc'), str('urn:p'), Buffer.from([3]), str('en'), str('PLC server'), le32(0), str(null), str(null), le32(1), str('opc.tcp://plc:4840'), str('CERT'), le32(mode), str(P + policy), le32(logins.length), ...logins.map((l) => cat(str(`p${l}`), le32(l), str(null), str(null), str(null))), str('http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary'), Buffer.from([0]));
  const frame = (type, x) => cat(type, le32(8 + x.length), x);
  const ua = (eps) => serve((c, d) => {
    const type = d.toString('latin1', 0, 4);
    if (type === 'HELF') return void c.write(frame('ACKF', cat(le32(0), le32(65536), le32(65536), le32(0), le32(0))));
    if (type === 'OPNF') return void c.write(frame('OPNF', cat(le32(9), str(`${P}None`), str(null), str(null), le32(1), le32(1), Buffer.from([1, 0, 0xc1, 1]), header, le32(0), le32(9), le32(5), Buffer.alloc(8), le32(60000), str(null))));
    if (type === 'MSGF') { // answered in two chunks
      assert.equal(d.readUInt32LE(8), 9); assert.equal(d.readUInt32LE(12), 5);
      const body = cat(Buffer.from([1, 0, 0xaf, 1]), header, le32(eps.length), ...eps); const seq = (n) => cat(le32(9), le32(5), le32(n), le32(2));
      return void c.write(cat(frame('MSGC', cat(seq(2), body.subarray(0, 100))), frame('MSGF', cat(seq(3), body.subarray(100)))));
    }
    return type === 'CLOF' ? undefined : false;
  });
  const bad = await analyse(await ua([ep(1, 'None', [0, 1]), ep(3, 'Basic256Sha256', [1])]), 'opcua', on); assert.equal(bad.encrypted, true); assert.equal(bad.grade, 'C'); has(bad, /without security, also without a login/); assert.equal(bad.proto.details.application, 'PLC server');
  const old = await analyse(await ua([ep(3, 'Basic128Rsa15', [1])]), 'opcua', on); assert.equal(old.grade, 'B'); has(old, /Deprecated OPC UA security policy: Basic128Rsa15/); hasNot(old, /without security/);
  const good = await analyse(await ua([ep(3, 'Basic256Sha256', [1])]), 'opcua', on); assert.equal(good.grade, 'A'); assert.deepEqual(titles(good), []);
});

// Modbus Security: a TLS server that answers Modbus requests with `pdu` (null: not at all)
const mbaps = (pdu, options) => new Promise((resolve) => {
  const s = tls.createServer({ ...pair, ...options }, (c) => {
    c.on('error', () => {}); c.on('data', (d) => { s.requests.push(d); if (pdu) c.write(cat(d.subarray(0, 4), u16(1 + pdu.length), d.subarray(6, 7), pdu)); });
  });
  s.requests = []; s.on('tlsClientError', () => {}); closers.push(() => s.close()); s.listen(0, L, () => resolve(s));
});
const IDENT = cat(Buffer.from([0x2b, 0x0e, 1, 1, 0, 0, 2, 0, 4]), 'ACME', Buffer.from([1, 5]), 'RTU-7');
tTLS('Modbus Security: client certificate required, not enforced, not asked for; another TLS service', async () => {
  for (const version of ['TLSv1.2', 'TLSv1.3']) {
    const strict = await mbaps(IDENT, { requestCert: true, rejectUnauthorized: true, minVersion: version, maxVersion: version, ca: pair.cert });
    const r = await analyse(strict, 'modbus-tls', on); assert.equal(r.service, 'modbus-tls', version); assert.equal(r.tls, true); assert.equal(r.encrypted, true); assert.equal(r.proto.details.clientCertificate, 'required', version);
    assert.deepEqual(r.protocolList, [version.replace('v', '')], 'Modbus itself was not seen'); assert.match(r.proto.details.modbus, /not confirmed/); assert.deepEqual(r.proto.findings, []); assert.notEqual(r.grade, 'F'); assert(r.cert, 'certificate read');
    assert.equal(strict.requests.length, 0, 'no request got in');

    const open = await mbaps(IDENT, { minVersion: version, maxVersion: version });
    const o = await analyse(open, 'modbus-tls', on); assert.equal(o.grade, 'F', version); has(o, /critical: Modbus Security answers without a client certificate/); assert.deepEqual(o.proto.details, { clientCertificate: 'not requested', vendor: 'ACME', product: 'RTU-7' });
    assert.deepEqual(o.protocolList, ['Modbus Security', version.replace('v', '')]); assert.equal(open.requests.length, 1); assert.equal(open.requests[0].subarray(7).toString('hex'), '2b0e0100', 'only the identification is read');
  }
  // asks for a certificate and lets clients in without one; the role rules answer with exception 1
  const lax = await analyse(await mbaps(Buffer.from([0xab, 1]), { requestCert: true, rejectUnauthorized: false }), 'modbus-tls', on);
  assert.equal(lax.grade, 'C'); has(lax, /high: Modbus Security lets clients in without a certificate/); hasNot(lax, /critical/); assert.equal(lax.proto.details.clientCertificate, 'requested, not required');
  // TLS, but nothing of Modbus: an ordinary TLS port, with the TLS analysis
  const other = await mbaps(null, {}); const x = await analyse(other, 'modbus-tls', on);
  assert.equal(x.service, 'tls'); assert.equal(x.proto, undefined); assert.equal(x.tls, true); assert.match(x.note, /probably not Modbus Security/); assert(x.grade && x.grade !== 'F');
  // the option "TLS analysis inside SQL Server ..." is about other protocols
  assert.equal((await analyse(await mbaps(IDENT, {}), 'modbus-tls', { ...on, tlsThroughWrappers: false })).tls, true);
  // no TLS at all; and the option off
  const plain = await serve(() => false); const p = await analyse(plain, 'modbus-tls', on); assert.equal(p.service, 'unknown'); assert.equal(p.grade, null); assert.match(p.error, /no TLS answer/); assert(plain.received.every((d) => d[0] === 0x16), 'nothing but a TLS hello');
  const off = await mbaps(IDENT, {}); const h = await analyse(off, 'modbus-tls'); assert.equal(h.notProbed, true); assert.equal(off.requests.length, 0);
});

t('Probe tab: an industrial port gets its own protocol and no TLS hello', async () => {
  const probe = async (srv, name) => { // the real ports need root: a free one takes their place
    const { port } = srv.address(); modules.TCP_PORTS[port] = name;
    try { const p = new Probe('p', { host: L, tcp: String(port), udp: 'none', timeoutMs: 300 }, on); await p.run(); return p.state.tcp.open[0]; } finally { delete modules.TCP_PORTS[port]; }
  };
  const plc = await serve((s, d) => (d[7] === 0x2b ? void s.write(cat(d.subarray(0, 4), u16(3), d.subarray(6, 7), Buffer.from([0xab, 1]))) : false));
  const e = await probe(plc, 'modbus'); assert.equal(e.service, 'modbus'); assert.equal(e.detail, 'Modbus responded'); assert(!e.guess); assert.equal(plc.received.length, 1); assert.equal(plc.received[0][7], 0x2b);
  const mute = await serve(() => false); const m = await probe(mute, 'modbus'); assert.equal(m.service, 'modbus'); assert.equal(m.guess, true, 'named by its port only');
  assert(mute.received.length && mute.received.every((d) => d.length === 11 && d[7] === 0x2b), 'nothing but Modbus requests');
  if (pair) { const s = await probe(await mbaps(IDENT, {}), 'modbus-tls'); assert.equal(s.service, 'modbus-tls'); assert.equal(s.tls, true); assert(!s.guess); }
});

t('solar and battery systems, management controllers and less common web ports are in the port lists', () => {
  const tcp = (c) => new Set(defaultPortList(c).filter((p) => p.transport === 'tcp').map((p) => p.port)); const def = tcp(DEFAULT_CONFIG); const common = new Set(parsePorts(COMMON_TCP).map((p) => p.port));
  const wanted = { solar: [5033, 7070, 7979, 8050, 8082, 8084, 8085, 8484, 8899, 10081], bmc: [623, 664, 2068, 3520, 3900, 5120, 5123, 5900, 5901, 7578, 7582, 16992, 16993, 17988, 17990], web: [82, 444, 1311, 3128, 4444, 7443, 8008, 8088, 8444, 8888, 9090, 10000, 18443],
    media: [1255, 5055, 6466, 6467, 7878, 8009, 8686, 8989, 9696, 32400, 55442], other: [631, 1080, 2323, 3002, 4431, 6000, 8142, 8143, 8170, 8222] };
  for (const [k, list] of Object.entries(wanted)) for (const p of list) { assert(def.has(p), `${k}: ${p} is a default port`); assert(common.has(p), `${k}: ${p} is a common port`); }
  for (const p of tcp(on)) assert(common.has(p), `${p}: every default port is a common port of the Probe tab`);
  assert(defaultPortList(DEFAULT_CONFIG).some((p) => p.port === 664 && p.transport === 'udp' && p.service === 'ipmi')); assert.equal(modules.UDP_PORTS[664], 'ipmi');
  for (const p of [444, 8444, 9090, 10000]) assert.equal(DEFAULT_SERVICES[p], 'https', String(p)); assert.equal(DEFAULT_SERVICES[2087], 'https');
  for (const p of [5033, 10081, 17990, 7578]) assert(plain.PORT_USE[p] && !DEFAULT_SERVICES[p], `${p}: described, not named`);
});

t('SOCKS: without a login, with one, and something else on the port', async () => {
  const proxy = (method) => serve((s, d) => (d.equals(Buffer.from([5, 2, 0, 2])) ? void s.write(Buffer.from([5, method])) : false));
  const s = await proxy(0); const open = await analyse(s, 'socks'); assert.equal(open.service, 'socks'); assert.equal(open.grade, 'C'); has(open, /high: SOCKS proxy accepts clients without a login/); assert(s.received.every((d) => d.length === 4), 'the greeting, and no request');
  for (const m of [2, 0xff]) { const r = await analyse(await proxy(m), 'socks'); assert.equal(r.service, 'socks'); assert.equal(r.grade, 'B'); hasNot(r, /without a login/); }
  for (const other of [(c, d) => void c.write(d), (c) => void c.end('HTTP/1.1 400 Bad Request\r\n\r\n'), () => false]) assert.notEqual((await analyse(await serve(other), 'socks')).service, 'socks');
});

t('port 514: rsh only when the server hangs up as rshd does, not a silent syslog receiver', async () => {
  const on514 = async (srv) => { const { port } = srv.address(); plain.PORT_SERVICE[port] = 'rsh'; plain.PORT_USE[port] = plain.PORT_USE[514]; try { return await analyse(srv, null); } finally { delete plain.PORT_SERVICE[port]; delete plain.PORT_USE[port]; } };
  const quiet = await on514(await serve(() => undefined)); // which hangs up after 1.5 idle seconds
  assert.equal(quiet.service, 'unknown'); assert.equal(quiet.grade, null); assert.deepEqual(quiet.findings, []); assert.match(quiet.note, /possibly a syslog receiver, or rsh/);
  const rshd = await on514(await serve(() => undefined, (c) => c.end())); assert.equal(rshd.service, 'rsh'); assert.equal(rshd.grade, 'F'); has(rshd, /critical: rsh open/);
  assert.equal((await on514(await serve(() => undefined, (c) => c.end('\x01rshd: Permission denied.\n')))).service, 'rsh');
});

t('an answer that only starts like TLS is not TLS', async () => {
  const { looksLikeTLS } = require('../src/tls/parser');
  const nas = Buffer.from('1603000200000001010000000000000000000000000000000000000000000000', 'hex'); // what ports 3261, 3263 and 3264 of a Synology NAS answered to a TLS hello
  const r = await analyse(await serve((s, d) => (d[0] === 0x16 ? void s.end(nas) : undefined)), null); assert.equal(r.service, 'unknown'); assert.equal(r.grade, null); assert.equal(r.tls, false); assert.deepEqual(r.findings, []);
  assert.equal((await analyse(await serve((s, d) => void s.write(d)), null)).tls, false, 'nor is an echo of the hello');
  for (const [h, yes] of [['1603', false], ['160303', true], ['160303004a02000046', true], ['160303000400000000', true], ['15030300020228', true], ['160303004a01000046', false], ['485454502f312e31', false]]) assert.equal(looksLikeTLS(Buffer.from(h, 'hex')), yes, h);
});

t('port 1502: Modbus of inverters only with the option on, TriStation on UDP never', async () => {
  const pdu = (d, x) => cat(d.subarray(0, 4), u16(1 + x.length), d.subarray(6, 7), x);
  const got = []; const s = net.createServer((c) => { c.on('error', () => {}); c.on('data', (d) => { got.push(d); if (d[6] === 71 && d[7] === 0x2b) c.write(pdu(d, Buffer.from([0xab, 1]))); }); }); // answers as unit 71 only, like Kostal's
  if (await new Promise((resolve) => { s.once('error', () => resolve(false)); s.listen(1502, L, () => resolve(true)); })) {
    closers.push(() => s.close());
    const off = await new EndpointAnalyzer(target(1502), cfg).run(); assert.equal(off.notProbed, true); assert.match(off.note, /Modbus of solar inverters/); assert.equal(got.length, 0);
    const r = await new EndpointAnalyzer(target(1502), on).run(); assert.equal(r.service, 'modbus'); assert.equal(r.grade, 'F'); assert.deepEqual(got.map((d) => d[6]), [255, 1, 71]);
    const p = new Probe('p', { host: L, tcp: '1502', udp: 'none', timeoutMs: 300 }, on); await p.run(); assert.equal(p.state.tcp.open[0].service, 'modbus'); assert(got.every((d) => d.length === 11 && d[7] === 0x2b), 'nothing but Modbus requests');
  } else console.log('  (port 1502 is in use here: skipped)');
  const u = dgram.createSocket('udp4'); const seen = []; u.on('message', (m) => seen.push(m));
  if (await new Promise((resolve) => { u.once('error', () => resolve(false)); u.bind(1502, L, () => resolve(true)); })) {
    closers.push(() => u.close());
    for (const c of [cfg, on]) { assert.equal(await udpDetect({ ip: L, host: L, port: 1502 }, c), null); const p = new Probe('p', { host: L, tcp: 'none', udp: '1502', timeoutMs: 300, retries: 0 }, c); await p.run(); assert.match(p.state.udp.openFiltered[0].detail, /^Nothing was sent: TriStation/); }
    assert.equal(seen.length, 0);
  }
});

t('guard: nothing is sent to printers, nor to industrial ports while the option is off', async () => {
  for (const p of [9100, 9107]) { assert.match(holdBack('tcp', p, null, on), /printers/); assert.equal(holdBack('tcp', p, 'http', cfg), null); }
  assert.equal(holdBack('tcp', 9108, null, cfg), null); assert.equal(holdBack('udp', 9100, null, cfg), null);
  for (const p of [102, 502, 789, 802, 1502, 6607, 1911, 2404, 4840, 9600, 20000, 44818, 47808]) { assert(holdBack('tcp', p, null, cfg), String(p)); assert.equal(holdBack('tcp', p, 'https', cfg), null); }
  for (const p of [102, 502, 802, 1502, 4840, 6607]) assert.equal(holdBack('tcp', p, null, on), null); assert(holdBack('tcp', 20000, null, on), 'no check for DNP3: left alone'); assert.equal(holdBack('udp', 47808, null, on), null);
  for (const s of ['modbus', 'modbus-tls', 's7', 'opcua', 'bacnet']) { assert(holdBack('tcp', 12345, s, cfg)); assert.equal(modules.isEnabled(s, cfg), false); assert.equal(modules.isEnabled(s, on), true); }
  assert.equal(DEFAULT_CONFIG.checkIndustrial, false);
  const extra = defaultPortList(on).length - defaultPortList(cfg).length; assert.equal(extra, 7);
  for (const c of [cfg, on]) assert.match(holdBack('udp', 1502, null, c), /TriStation/, 'a safety controller: never'); assert.equal(modules.moduleFor('tcp', 1502, null, on), 'modbus'); assert.equal(defaultPortList({ ...on, ports: '502', udpPorts: '' }).filter((p) => p.port === 502).length, 1);

  // for real: ports 9100 and 20000 on this machine, through a scan and through the Probe tab
  const listen = (port) => new Promise((resolve) => { const got = []; const s = net.createServer((c) => { c.on('error', () => {}); c.on('data', (d) => got.push(d)); }); s.on('error', () => resolve(null)); s.listen(port, L, () => { closers.push(() => s.close()); resolve(got); }); });
  for (const port of [9100, 20000]) {
    const got = await listen(port); if (!got) { console.log(`  (port ${port} is in use here: skipped)`); continue; }
    const r = await new EndpointAnalyzer(target(port), cfg).run(); assert.equal(r.service, 'unknown'); assert.equal(r.grade, null); assert.match(r.note, /^Nothing was sent/);
    const p = new Probe('p', { host: L, tcp: String(port), udp: 'none', timeoutMs: 300 }, cfg); await p.run(); const e = p.state.tcp.open[0]; assert(e, 'open'); assert.equal(e.service, null); assert.match(e.detail, /^Nothing was sent/);
    assert.equal(got.length, 0, `port ${port} received ${got.map((d) => d.toString('hex'))}`);
  }
  const { applyFilters } = require('../src/report'); const held = { service: 'unknown', notProbed: true, findings: [], protocolList: [] };
  if (applyFilters) { assert.equal(applyFilters([held], { proto: '__none' }).length, 0, 'not listed as unencrypted'); assert.equal(applyFilters([held], {}).length, 1); }
  const u = dgram.createSocket('udp4'); const got = []; u.on('message', (m) => got.push(m));
  if (await new Promise((resolve) => { u.once('error', () => resolve(false)); u.bind(47808, L, () => resolve(true)); })) {
    closers.push(() => u.close());
    assert.equal(await udpDetect({ ip: L, host: L, port: 47808 }, cfg), null);
    const p = new Probe('p', { host: L, tcp: 'none', udp: '47808', timeoutMs: 300, retries: 0 }, cfg); await p.run(); assert.match(p.state.udp.openFiltered[0].detail, /^Nothing was sent/);
    assert.equal(got.length, 0);
  }
});

t('NICE Uptivity: private ports are described by number, never named', async () => {
  const got = await new Promise((resolve) => { const s = net.createServer((c) => { c.on('error', () => {}); c.on('data', () => c.destroy()); }); s.on('error', () => resolve(null)); s.listen(5633, L, () => { closers.push(() => s.close()); resolve(s); }); });
  if (!got) return console.log('  (port 5633 is in use here: skipped)');
  const r = await new EndpointAnalyzer(target(5633), cfg).run(); assert.equal(r.service, 'unknown'); assert.equal(r.grade, null); assert.match(r.note, /possibly NICE Uptivity screen recording/);
});

run();
