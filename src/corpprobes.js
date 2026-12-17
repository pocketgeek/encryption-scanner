'use strict';
// Probes that confirm the unencrypted services of corporate networks, in the form described in
// plainprobes.js: message brokers and caches (Redis, AMQP, Kafka, MQTT, Memcached, ZooKeeper,
// Cassandra), Oracle, SAP and Db2, WinRM, and network gear (Cisco Smart Install, TACACS+).
// Where the protocol tells, they also report whether clients get in without a login. None of
// them sends a username or password, reads stored data or changes anything.
const crypto = require('crypto');
const { dialog, exchange, u32s } = require('./exchange');
const { httpRequest, authChallenge } = require('./plaintext');

const clean = (s, max = 80) => String(s || '').replace(/[^\x20-\x7e]/g, '').trim().slice(0, max);
const open = (severity, title, detail) => ({ severity, category: 'authentication', title, detail });

/** Redis: PING is answered by +PONG without a login, by -NOAUTH when one is required. */
async function redis(target) {
  const line = (await exchange(target, 'PING\r\n', (b) => b.includes(0x0a))).toString('latin1').split(/\r?\n/)[0];
  if (/^\+PONG/.test(line)) return { banner: 'Redis: commands accepted without a login', findings: [open('critical', 'Redis accepts commands without a login',
    'Anyone who can reach the port can read, change and delete all data, and on many installations use CONFIG or modules to run code on the host. Set requirepass or ACL users, and bind Redis to the hosts that need it.')] };
  if (/^-NOAUTH|^-ERR operation not permitted/i.test(line)) return { banner: 'Redis: login required' };
  if (/^-DENIED/.test(line)) return { banner: 'Redis: refuses remote clients (protected mode)' };
  return /^-(NOPERM|LOADING|MASTERDOWN)/.test(line) ? { banner: `Redis: ${clean(line.slice(1))}` } : null;
}

/** AMQP: the 0-9-1 protocol header is answered by Connection.Start, which lists the logins, or by the header of the version the broker speaks. */
async function amqp(target) {
  const d = await exchange(target, Buffer.from('AMQP\0\0\x09\x01', 'latin1'), (b) => (b[0] === 0x41 ? b.length >= 8 : b.length >= 7 && b.length >= 8 + b.readUInt32BE(3)));
  if (d.length >= 8 && d.toString('latin1', 0, 4) === 'AMQP') return { banner: `AMQP broker (protocol ${d[5]}.${d[6]}${d[5] === 0 ? `.${d[7]}` : ''})` };
  if (d.length < 20 || d[0] !== 1 || d.readUInt16BE(1) !== 0 || d.readUInt32BE(7) !== 0x000a000a) return null; // a method frame on channel 0: Connection.Start
  const table = d.readUInt32BE(13); const at = 17 + table;
  if (at + 4 > d.length) return null;
  const props = d.subarray(17, at);
  const prop = (name) => { // a long string in the server's property table
    const i = props.indexOf(Buffer.concat([Buffer.from([name.length]), Buffer.from(`${name}S`, 'latin1')]));
    const o = i + name.length + 2;
    return i < 0 || o + 4 > props.length ? '' : clean(props.subarray(o + 4, o + 4 + props.readUInt32BE(o)).toString('latin1'), 40);
  };
  const mechanisms = clean(d.subarray(at + 4, at + 4 + d.readUInt32BE(at)).toString('latin1'), 200).split(/\s+/).filter(Boolean);
  const findings = mechanisms.includes('ANONYMOUS') ? [open('medium', 'AMQP broker offers anonymous login',
    'The ANONYMOUS login is on the list. What it may do depends on the user it is mapped to (RabbitMQ maps it to "guest", which is limited to local connections unless that was changed). Remove it if it is not needed.')] : [];
  return { banner: `AMQP broker ${[prop('product'), prop('version')].filter(Boolean).join(' ')}${mechanisms.length ? `; logins: ${mechanisms.join(', ')}` : ''}`.replace(/ ;/, ';').trim(), findings };
}

/**
 * Kafka: ApiVersions is answered before any login. SaslHandshake with a mechanism that does not
 * exist then gets the list of those that do, or an error on a listener without logins, where
 * a Metadata request for no topics shows whether clients are served.
 */
async function kafka(target) {
  const str = (s) => Buffer.concat([Buffer.from([s.length >> 8, s.length & 0xff]), Buffer.from(s, 'latin1')]);
  const request = (key, version, id, body = Buffer.alloc(0)) => {
    const head = Buffer.alloc(8); head.writeInt16BE(key, 0); head.writeInt16BE(version, 2); head.writeInt32BE(id, 4);
    const msg = Buffer.concat([head, str('encryption-scanner'), body]);
    return Buffer.concat([u32s([msg.length]), msg]);
  };
  const ask = async (io, key, version, id, body) => {
    io.write(request(key, version, id, body));
    const d = (await io.read((b) => b.length >= 4 && b.length >= 4 + b.readUInt32BE(0), Math.min(4000, target.readTimeout || 6000))).data;
    return d.length >= 10 && d.readUInt32BE(0) >= 6 && d.readInt32BE(4) === id ? d.subarray(8) : null;
  };
  const apis = new Map(); // API key -> [lowest, highest version]
  const first = await dialog(target, async (io) => {
    const v = await ask(io, 18, 0, 0x45530001);
    if (!v || v.length < 6 || v.readInt16BE(0) !== 0) return null;
    const n = v.readInt32BE(2);
    if (n < 1 || n > 1000 || v.length < 6 + n * 6) return null;
    for (let i = 0; i < n; i++) apis.set(v.readInt16BE(6 + i * 6), [v.readInt16BE(8 + i * 6), v.readInt16BE(10 + i * 6)]);
    const s = apis.has(17) ? await ask(io, 17, 1, 0x45530002, str('encryption-scanner')) : null;
    const mechanisms = [];
    if (s && s.length >= 6 && s.readInt16BE(0) === 33) { // UNSUPPORTED_SASL_MECHANISM, and those that are
      for (let i = 0, o = 6; i < Math.min(s.readInt32BE(2), 20) && o + 2 <= s.length; i++) { const len = s.readInt16BE(o); mechanisms.push(clean(s.toString('latin1', o + 2, o + 2 + len), 40)); o += 2 + len; }
    }
    return { mechanisms };
  });
  if (!first) return null;
  if (first.mechanisms.length) {
    return { banner: `Kafka broker: login required (${first.mechanisms.join(', ')})`, findings: first.mechanisms.includes('PLAIN') ? [{ severity: 'high', category: 'authentication', title: 'Kafka accepts PLAIN logins without TLS',
      detail: 'SASL/PLAIN sends the username and password readable. Use a SASL_SSL listener, or at least SCRAM.' }] : [] };
  }
  const [lo, hi] = apis.get(3) || [1, 0];
  const version = Math.min(hi, 4);
  const served = version >= Math.max(lo, 1) && await dialog(target, (io) => ask(io, 3, version, 0x45530003, Buffer.concat([u32s([0]), version >= 4 ? Buffer.from([0]) : Buffer.alloc(0)])));
  return { banner: `Kafka broker${served ? ': serves clients without a login' : ''}`, findings: served ? [open('high', 'Kafka serves clients without a login',
    'The listener has no authentication. Unless ACLs restrict anonymous clients, anyone who can reach the port can read and write every topic. Use a SASL_SSL or mutual-TLS listener.')] : [] };
}

/** MQTT 3.1.1: CONNECT without a username, under a client ID nobody else has. Nothing is subscribed to or published. */
async function mqtt(target) {
  const id = `escan-${crypto.randomBytes(5).toString('hex')}`;
  const body = Buffer.concat([Buffer.from('\0\x04MQTT\x04\x02\0\x0a', 'latin1'), Buffer.from([0, id.length]), Buffer.from(id, 'latin1')]); // version 4, clean session, keep-alive 10 s
  const d = await exchange(target, Buffer.concat([Buffer.from([0x10, body.length]), body]), (b) => b.length >= 2 && b.length >= 2 + b[1]);
  if (d.length < 4 || d[0] !== 0x20 || d[1] !== 2 || d[2] > 1 || d[3] > 5) return null; // CONNACK
  if (d[3] === 0) return { banner: 'MQTT broker: accepts clients without a login', findings: [open('high', 'MQTT broker accepts clients without a login',
    'Unless topic ACLs restrict anonymous clients, anyone who can reach the port can read and publish messages, including commands to devices. Switch off anonymous access.')] };
  return { banner: `MQTT broker: ${d[3] >= 4 ? 'login required' : ['', 'does not speak MQTT 3.1.1', 'refuses the client ID', 'server unavailable'][d[3]]}` };
}

/** Memcached (text protocol): "version" is refused until a login when one is configured. */
async function memcached(target) {
  const line = (await exchange(target, 'version\r\n', (b) => b.includes(0x0a))).toString('latin1').split(/\r?\n/)[0];
  if (/^CLIENT_ERROR unauthenticated/i.test(line)) return { banner: 'Memcached: login required' };
  const version = (line.match(/^VERSION (\S{1,40})/) || [])[1];
  return version ? { banner: `Memcached ${clean(version, 40)}: commands accepted without a login`, findings: [open('high', 'Memcached accepts commands without a login',
    'Anyone who can reach the port can read, change and flush the cache, which often holds sessions and query results. Bind it to localhost or to the application servers, or enable SASL.')] } : null;
}

/** ZooKeeper: the "srvr" command, the only one enabled by default; a server that has it switched off says so. */
async function zookeeper(target) {
  const t = (await exchange(target, 'srvr', (b) => /\nMode: \w+|not in the whitelist/.test(b.toString('latin1')))).toString('latin1');
  const version = (t.match(/^Zookeeper version: ([\w.]+)/) || [])[1];
  if (!version && !/^srvr is not executed because it is not in the whitelist/.test(t)) return null;
  const mode = (t.match(/\nMode: (\w+)/) || [])[1];
  return { banner: `ZooKeeper${version ? ` ${version}` : ''}${mode ? ` (${mode})` : ''}` };
}

/** Cassandra and ScyllaDB (CQL native protocol, version 4): OPTIONS, then STARTUP, which is answered by READY or by a request to log in. */
async function cassandra(target) {
  const str = (s) => Buffer.concat([Buffer.from([0, s.length]), Buffer.from(s, 'latin1')]);
  return dialog(target, async (io) => {
    const ask = async (stream, opcode, body = Buffer.alloc(0)) => {
      io.write(Buffer.concat([Buffer.from([4, 0, 0, stream, opcode]), u32s([body.length]), body]));
      const d = (await io.read((b) => b.length >= 9 && b.length >= 9 + b.readUInt32BE(5), Math.min(4000, target.readTimeout || 6000))).data;
      return d.length >= 9 && d[0] >= 0x81 && d[0] <= 0x86 && d.length >= 9 + d.readUInt32BE(5) ? { opcode: d[4], body: d.subarray(9, 9 + d.readUInt32BE(5)) } : null;
    };
    const options = await ask(1, 5);
    if (!options) return null;
    if (options.opcode === 0) return /protocol version/i.test(options.body.toString('latin1')) ? { banner: 'Cassandra (CQL native protocol)' } : null;
    if (options.opcode !== 6) return null; // SUPPORTED
    const cql = (options.body.toString('latin1').match(/CQL_VERSION\0[\x01-\xff]\0[\x01-\x20](\d+\.\d+\.\d+)/) || [])[1];
    if (!cql) return null;
    const startup = await ask(2, 1, Buffer.concat([Buffer.from([0, 1]), str('CQL_VERSION'), str(cql)]));
    const name = `Cassandra (CQL ${cql})`;
    if (startup?.opcode === 3) return { banner: `${name}: login required` };
    if (startup?.opcode !== 2) return { banner: name };
    return { banner: `${name}: accepts clients without a login`, findings: [open('critical', 'Cassandra accepts clients without a login',
      'Authentication is switched off (AllowAllAuthenticator), so anyone who can reach the port can read, change and drop every keyspace. Enable PasswordAuthenticator and an authorizer.')] };
  });
}

/** Oracle listener: a TNS connect packet that asks for the version, which is answered or refused, mostly naming the version either way. */
async function oracle(target) {
  const data = Buffer.from('(CONNECT_DATA=(COMMAND=VERSION))', 'latin1');
  const head = Buffer.alloc(58);
  head.writeUInt16BE(58 + data.length, 0); head[4] = 1; // CONNECT
  [0x0136, 0x012c, 0, 0x0800, 0x7fff, 0x7f08, 0, 1, data.length, 58].forEach((v, i) => head.writeUInt16BE(v, 8 + i * 2)); // versions, options, SDU, TDU, characteristics, turnaround, byte order, data length and offset
  const d = await exchange(target, Buffer.concat([head, data]), (b) => b.length >= 8 && b.length >= b.readUInt16BE(0) && (b[4] !== 2 || /Version \d/.test(b.toString('latin1'))), 3000);
  if (d.length < 8 || d.readUInt16BE(2) !== 0 || d.readUInt16BE(0) < 8 || d.readUInt16BE(0) > d.length) return null;
  const text = d.toString('latin1');
  const named = /\((DESCRIPTION|ERR|VSNNUM|ADDRESS)\b/.test(text);
  if (!((d[4] === 4 || d[4] === 5) && named) && !(d[4] === 2 && d.length >= 24 && d.readUInt16BE(8) >= 300 && d.readUInt16BE(8) < 400) && !(d[4] === 11 && d.readUInt16BE(0) === 8)) return null; // REFUSE, REDIRECT, ACCEPT, RESEND
  const vsn = Number((text.match(/\(VSNNUM=(\d+)\)/) || [])[1] || 0);
  const version = (text.match(/Version (\d[\d.]+)/) || [])[1] || (vsn ? `${vsn >>> 24}.${(vsn >>> 20) & 15}` : null);
  return { banner: `Oracle TNS listener${version ? ` ${version}` : ''}`, note: 'No TLS; native network encryption cannot be seen without a service name' };
}

/** SAP NI, the layer under SAP GUI (dispatcher), RFC (gateway), the message server and SAProuter: its keep-alive, NI_PING, is answered by NI_PONG. */
async function sap(target) {
  const d = await exchange(target, Buffer.concat([u32s([8]), Buffer.from('NI_PING\0', 'latin1')]), (b) => b.length >= 4 && b.length >= 4 + b.readUInt32BE(0));
  if (d.length < 12 || !/^NI_(PONG|RTERR)\0/.test(d.toString('latin1', 4))) return null;
  const p = target.port;
  const role = p === 3299 ? 'SAProuter' : p >= 3200 && p < 3299 ? 'dispatcher, SAP GUI' : p >= 3300 && p < 3400 ? 'gateway, RFC' : p >= 3600 && p < 3700 ? 'message server' : null;
  return { banner: `SAP NI service${role ? ` (${role} by its port)` : ''}`, note: 'No TLS; whether SNC is required cannot be seen without a login' };
}

// DRDA strings are EBCDIC
const EBCDIC = new Map([[0x40, ' '], [0x4b, '.'], [0x60, '-'], [0x61, '/'], [0x6d, '_'], ...[[0xc1, 'ABCDEFGHI'], [0xd1, 'JKLMNOPQR'], [0xe2, 'STUVWXYZ'], [0x81, 'abcdefghi'], [0x91, 'jklmnopqr'], [0xa2, 'stuvwxyz'], [0xf0, '0123456789']]
  .flatMap(([at, chars]) => [...chars].map((c, i) => [at + i, c]))]);
const fromEBCDIC = (b) => [...b].map((x) => EBCDIC.get(x) || '').join('').trim();

/** Db2 (DRDA): the exchange of server attributes, EXCSAT, comes before any login. */
async function db2(target) {
  const param = (code, value = '') => { const v = Buffer.from(value, 'hex'); const h = Buffer.alloc(4); h.writeUInt16BE(4 + v.length, 0); h.writeUInt16BE(code, 2); return Buffer.concat([h, v]); };
  const params = Buffer.concat([param(0x115e), param(0x116d), param(0x115a), param(0x1404, '1403000724070008240f00081440000814740008'), param(0x1147)]); // names left empty; manager levels
  const head = Buffer.alloc(10); head.writeUInt16BE(10 + params.length, 0); head[2] = 0xd0; head[3] = 0x01; head.writeUInt16BE(1, 4); head.writeUInt16BE(4 + params.length, 6); head.writeUInt16BE(0x1041, 8);
  const d = await exchange(target, Buffer.concat([head, params]), (b) => b.length >= 10 && b.length >= b.readUInt16BE(0));
  if (d.length < 10 || d[2] !== 0xd0 || d.readUInt16BE(8) !== 0x1443) return null; // EXCSATRD
  const reply = {};
  for (let o = 10; o + 4 <= Math.min(d.length, d.readUInt16BE(0)) && d.readUInt16BE(o) >= 4; o += d.readUInt16BE(o)) reply[d.readUInt16BE(o + 2)] = fromEBCDIC(d.subarray(o + 4, o + d.readUInt16BE(o)));
  return { banner: `${/DB2/i.test(reply[0x1147] || '') || !reply[0x1147] ? 'Db2' : 'DRDA'} server${[reply[0x1147], reply[0x115a]].filter(Boolean).length ? ` (${[reply[0x1147], reply[0x115a]].filter(Boolean).join(', ')})` : ''}`.slice(0, 200),
    note: 'No TLS; whether the server encrypts logins or data itself cannot be seen without a database name' };
}

/** WinRM over HTTP: WS-Management's Identify request, then a request without a login, whose refusal lists the logins. */
async function winrm(target) {
  const r = await identifyWinRM((opts) => httpRequest(target, '/wsman', opts));
  if (!r) return null;
  const findings = r.schemes.includes('Basic') ? [open('critical', 'WinRM offers Basic logins over HTTP',
    'Basic only base64-encodes the username and password of what is usually an administrator, so anyone on the network path can read them. Set the WinRM service\'s Auth\\Basic and AllowUnencrypted to false, and use Kerberos or HTTPS (5986).')] : [];
  return { banner: r.banner, findings, note: 'No TLS; Kerberos and NTLM logins encrypt the messages themselves' };
}

/** `request(opts)` posts to /wsman: { banner, schemes } when WinRM answers, else null. Shared with WinRM over HTTPS (webchecks.js). */
async function identifyWinRM(request) {
  const type = 'application/soap+xml;charset=UTF-8';
  const body = '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"><s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>';
  const id = await request({ type, body, headers: { WSMANIDENTIFY: 'unauthenticated' } });
  const known = !id.error && /IdentifyResponse/.test(id.body);
  const refusal = await request({ type, body });
  const auth = refusal.status === 401 ? authChallenge(refusal.headers) : null;
  if (!known && !(auth && (auth.realm === 'WSMAN' || /Microsoft-HTTPAPI/i.test((refusal.headers.server || [])[0] || '')))) return null;
  const vendor = known ? clean((id.body.match(/ProductVendor>([^<]{1,80})</) || [])[1]) : '';
  const schemes = auth ? auth.schemes : [];
  return { schemes, banner: `WinRM${vendor ? ` (${vendor})` : ''}${schemes.length ? `; logins: ${schemes.join(', ')}` : ''}` };
}

/** Cisco Smart Install client: the request and the reply of Cisco's own check script, smi_check. */
async function smartinstall(target) {
  const d = await exchange(target, u32s([1, 1, 4, 8, 1, 0]), (b) => b.length >= 24);
  return d.length === 24 && d.equals(u32s([4, 0, 3, 8, 1, 0])) ? { banner: 'Cisco Smart Install client' } : null;
}

/**
 * TACACS+ (RFC 8907): starts a login that names no user, marked as not obfuscated. A server
 * has to refuse that; one that goes on to ask for the username works without its shared secret.
 */
async function tacacs(target) {
  const session = crypto.randomBytes(4);
  const body = Buffer.from([1, 0, 1, 1, 0, 0, 0, 0]); // login, privilege 0, ASCII, service "login"; no user, port, address or data
  const d = await exchange(target, Buffer.concat([Buffer.from([0xc0, 1, 1, 1]), session, u32s([body.length]), body]), (b) => b.length >= 12 && b.length >= 12 + b.readUInt32BE(8));
  if (d.length < 12 || d[0] >> 4 !== 0xc || d[1] !== 1 || d[2] !== 2 || !d.subarray(4, 8).equals(session)) return null;
  const bare = (d[3] & 1) && [3, 4, 5].includes(d[12]); // GETDATA, GETUSER, GETPASS
  return { banner: `TACACS+ server${bare ? ': accepts logins without the shared secret' : ''}`, note: 'No TLS: MD5 obfuscation only', findings: bare ? [open('high', 'TACACS+ accepts unobfuscated logins',
    'The server went on with a login that was not protected by the shared secret, so administrators\' passwords can cross the network readable. Configure a key for every client and refuse unencrypted sessions.')] : [] };
}

/** SOCKS 5 (RFC 1928): the greeting, offering no login and a username with password; the proxy picks one. Nothing is requested through it. */
async function socks(target) {
  const d = await exchange(target, Buffer.from([5, 2, 0, 2]), (b) => b.length >= 2);
  if (d.length !== 2 || d[0] !== 5 || ![0, 2, 0xff].includes(d[1])) return null;
  if (d[1] !== 0) return { banner: `SOCKS 5 proxy: ${d[1] === 2 ? 'login required' : 'refuses clients without another kind of login'}` };
  return { banner: 'SOCKS 5 proxy: no login required', findings: [open('high', 'SOCKS proxy accepts clients without a login',
    'Whoever reaches the port can probably have the proxy connect to other addresses, from inside this network and under its address (the scanner did not try). Require a login, limit the proxy to the hosts that need it, and never make it reachable from the internet.')] };
}

const PROBES = { redis, amqp, kafka, mqtt, memcached, zookeeper, cassandra, oracle, sap, db2, winrm, smartinstall, tacacs, socks };

module.exports = { PROBES, identifyWinRM, fromEBCDIC };
