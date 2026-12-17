'use strict';
// Probes that confirm an unencrypted service whose client speaks first, so an open port is
// named by what answers on it and not by its number: rsync, NFS and rpcbind (ONC RPC), iSCSI, AFP,
// Network UPS Tools, apcupsd and libvirt, the storage and management ports of NAS systems
// (Synology DSM, TrueNAS, Unraid); and RTSP, RTMP and the private protocols of Dahua and
// Reolink, the video ports of IP cameras and recorders. Those of corporate networks (message
// brokers, databases, SAP, network gear) are in corpprobes.js. Each probe sends one harmless request (an
// RPC NULL call, a status query, the first step of a discovery login) and never
// credentials. It resolves to null when the answer is not the protocol's, else to
// { banner, findings?, note? }: what answered, findings beyond "no encryption", and what to
// say in place of "No encryption offered".
const crypto = require('crypto');
const { connect, IO } = require('./tls/conn');
const { authChallenge } = require('./plaintext');
const { dialog, exchange, u32s } = require('./exchange');
const corporate = require('./corpprobes');

// ---- ONC RPC over TCP (RFC 5531): record marking, AUTH_NONE calls ----
const RPC_PROGRAMS = { 100000: 'portmapper', 100003: 'nfs', 100005: 'mountd', 100011: 'rquotad', 100021: 'nlockmgr', 100024: 'status', 100227: 'nfs_acl' };
const rpcCall = (xid, prog, vers, proc) => u32s([0x80000028, xid, 0, 2, prog, vers, proc, 0, 0, 0, 0]); // one 40-byte record: CALL, RPC version 2, no credentials
/** The complete records of a record-marked stream, fragments joined. */
function rpcRecords(buf) {
  const out = []; let parts = [];
  for (let o = 0; o + 4 <= buf.length;) {
    const mark = buf.readUInt32BE(o); const len = mark & 0x7fffffff;
    if (len > 1 << 20 || o + 4 + len > buf.length) break;
    parts.push(buf.subarray(o + 4, o + 4 + len)); o += 4 + len;
    if (mark & 0x80000000) { out.push(Buffer.concat(parts)); parts = []; }
  }
  return out;
}
/** An accepted reply: { xid, stat (0 success, 1 no such program, 2 version mismatch ...), body }, else null. */
function rpcReply(rec) {
  if (rec.length < 24 || rec.readUInt32BE(4) !== 1 || rec.readUInt32BE(8) !== 0) return null; // REPLY, MSG_ACCEPTED
  const verf = rec.readUInt32BE(16); const o = 20 + ((verf + 3) & ~3);
  if (verf > 400 || o + 4 > rec.length) return null;
  return { xid: rec.readUInt32BE(0), stat: rec.readUInt32BE(o), body: rec.subarray(o + 4) };
}
async function rpc(target, calls) {
  const data = await exchange(target, Buffer.concat(calls), (b) => rpcRecords(b).length >= calls.length);
  return rpcRecords(data).map(rpcReply).filter(Boolean);
}

/** NFS: the NULL procedure of versions 3 and 4. */
async function nfs(target) {
  const asked = { 0x6e667303: 3, 0x6e667304: 4 };
  const versions = new Set();
  for (const r of await rpc(target, Object.entries(asked).map(([xid, v]) => rpcCall(Number(xid), 100003, v, 0)))) {
    if (!asked[r.xid]) continue;
    if (r.stat === 0) versions.add(asked[r.xid]);
    else if (r.stat === 2 && r.body.length >= 8) for (let v = Math.max(2, r.body.readUInt32BE(0)); v <= Math.min(4, r.body.readUInt32BE(4)); v++) versions.add(v);
  }
  if (!versions.size) return null;
  return { banner: `NFS ${[...versions].sort().map((v) => `v${v}`).join(', ')} (ONC RPC without transport encryption)` };
}

/** rpcbind / portmapper: NULL, then DUMP for the registered programs. */
async function rpcbind(target) {
  const replies = await rpc(target, [rpcCall(0x70626e01, 100000, 2, 0), rpcCall(0x70626e02, 100000, 2, 4)]);
  if (!replies.some((r) => r.xid === 0x70626e01 && (r.stat === 0 || r.stat === 2))) return null;
  const dump = replies.find((r) => r.xid === 0x70626e02 && r.stat === 0);
  const programs = new Set(); // entries of { more, program, version, protocol, port }
  if (dump) for (let o = 0; o + 20 <= dump.body.length && dump.body.readUInt32BE(o) === 1; o += 20) programs.add(dump.body.readUInt32BE(o + 4));
  const names = [...programs].map((p) => RPC_PROGRAMS[p] || String(p));
  return { banner: names.length ? `rpcbind lists ${names.length} RPC program${names.length === 1 ? '' : 's'}: ${names.slice(0, 10).join(', ')}${names.length > 10 ? ', ...' : ''}` : 'rpcbind (RPC portmapper)' };
}

/**
 * iSCSI (RFC 7143): the first PDU of a discovery login that offers no authentication, and
 * nothing else: a target picks from the initiator's list, so offering CHAP as well would not
 * show whether it is required. The Login Response tells. The login is not continued.
 */
async function iscsi(target) {
  const text = Buffer.from('InitiatorName=iqn.2001-04.com.example:encryption-scanner\0SessionType=Discovery\0AuthMethod=None\0', 'latin1');
  const bhs = Buffer.alloc(48);
  bhs[0] = 0x43; bhs[1] = 0x81; // Login Request, immediate; security negotiation, ready to move on to operational negotiation
  bhs.writeUIntBE(text.length, 5, 3); // DataSegmentLength
  Buffer.from('80e5c5010001', 'hex').copy(bhs, 8); // ISID of the "random" type
  bhs.writeUInt32BE(1, 16); // Initiator Task Tag
  const dataLen = (b) => b.readUIntBE(5, 3);
  const d = await exchange(target, Buffer.concat([bhs, text, Buffer.alloc((4 - (text.length % 4)) % 4)]), (b) => b.length >= 48 && b.length >= 48 + dataLen(b));
  if (d.length < 48 || (d[0] & 0x3f) !== 0x23) return null; // not a Login Response
  const keys = d.subarray(48, 48 + dataLen(d)).toString('latin1').split('\0');
  const auth = (keys.find((k) => k.startsWith('AuthMethod=')) || '').slice(11);
  const code = `${d[36].toString(16).padStart(2, '0')}${d[37].toString(16).padStart(2, '0')}`; // status class and detail
  const open = code === '0000' && auth !== 'Reject' && auth !== 'CHAP';
  const status = open ? 'discovery without authentication'
    : code === '0201' || auth === 'Reject' || auth === 'CHAP' ? 'discovery requires authentication'
      : code === '0202' ? 'discovery refused: this initiator is not authorised' : `discovery login refused (status ${code})`;
  const findings = open ? [{ severity: 'low', category: 'authentication', title: 'iSCSI discovery without CHAP authentication',
    detail: 'Anyone who can reach the port can list the storage targets. Each target may still ask for CHAP before it gives access to its disks.' }] : [];
  return { banner: `iSCSI target: ${status}`, findings };
}

/** AFP over TCP (DSI): DSIGetStatus returns the server information block without a login. */
async function afp(target) {
  const req = Buffer.concat([Buffer.from([0x00, 0x03]), Buffer.from('0001000000000000000200000000', 'hex'), Buffer.from([0x0f, 0x00])]); // request 1, 2 bytes: FPGetSrvrInfo
  const d = await exchange(target, req, (b) => b.length >= 16 && b.length >= 16 + b.readUInt32BE(8));
  if (d.length < 27 || d[0] !== 1 || d[1] !== 3) return null; // a DSI reply to DSIGetStatus
  const p = d.subarray(16, 16 + d.readUInt32BE(8));
  if (p.length < 11) return null;
  const str = (o) => (o > 0 && o < p.length ? p.subarray(o + 1, o + 1 + p[o]).toString('latin1') : '');
  const list = (o) => { // a count byte, then that many length-prefixed strings
    const out = [];
    if (o > 0 && o < p.length) for (let n = p[o], q = o + 1; n > 0 && q < p.length; n--, q += 1 + p[q]) out.push(str(q));
    return out;
  };
  const versions = list(p.readUInt16BE(2)); const uams = list(p.readUInt16BE(4));
  if (!versions.some((v) => /^AFP/i.test(v))) return null;
  const findings = [];
  if (uams.some((u) => /^Cleartxt Passwrd$/i.test(u))) findings.push({ severity: 'high', category: 'authentication', title: 'AFP offers cleartext password login',
    detail: 'The "Cleartxt Passwrd" login method sends the password unencrypted. Disable it and allow only DHX2 or Kerberos.' });
  if (uams.some((u) => /^DHCAST128$/i.test(u))) findings.push({ severity: 'medium', category: 'authentication', title: 'AFP offers DHX login (DHCAST128)',
    detail: 'DHX protects the password with a 128-bit Diffie-Hellman exchange, which can be broken from a captured login. Allow only DHX2 or Kerberos.' });
  const machine = str(p.readUInt16BE(0));
  return { banner: `AFP server "${str(10)}"${machine ? ` (${machine})` : ''}: ${versions.join(', ')}${uams.length ? `; logins: ${uams.join(', ')}` : ''}`.slice(0, 300), findings };
}

/**
 * rsync daemon: both sides greet with their protocol version. Most daemons do so at once, some
 * (Synology's) only after the client has. No module is asked for.
 */
async function rsync(target) {
  const d = await exchange(target, '@RSYNCD: 31.0\n', (b) => b.includes(0x0a));
  const line = d.toString('latin1').split(/\r?\n/)[0];
  return /^@RSYNCD: \d/.test(line) ? { banner: line.slice(0, 200) } : null;
}

/** Network UPS Tools (upsd): VER needs no login. */
async function nut(target) {
  const d = await exchange(target, 'VER\n', (b) => b.includes(0x0a));
  const line = d.toString('latin1').split(/\r?\n/)[0];
  return /^Network UPS Tools/i.test(line) ? { banner: line.slice(0, 200) } : null;
}

/** apcupsd's network information server: "status" returns length-prefixed lines, the first one "APC : ...". */
async function apcupsd(target) {
  const records = (b) => { const out = []; for (let o = 0; o + 2 <= b.length;) { const n = b.readUInt16BE(o); if (!n || o + 2 + n > b.length) break; out.push(b.subarray(o + 2, o + 2 + n).toString('latin1').trim()); o += 2 + n; } return out; };
  const d = await exchange(target, Buffer.from('\0\x06status', 'latin1'), (b) => b.length > 8192 || (b.length >= 2 && b.readUInt16BE(b.length - 2) === 0) || records(b).some((l) => /^MODEL\s*:/.test(l)), 3000);
  const lines = records(d);
  if (!lines.length || !/^APC\s*:/.test(lines[0])) return null;
  const model = (lines.find((l) => /^MODEL\s*:/.test(l)) || '').replace(/^MODEL\s*:\s*/, '');
  return { banner: `apcupsd status server${model ? ` (UPS: ${model})` : ''}`.slice(0, 200) };
}

/** libvirt remote protocol: REMOTE_PROC_AUTH_LIST is answered before any login. */
async function libvirt(target) {
  const PROGRAM = 0x20008086;
  const d = await exchange(target, u32s([28, PROGRAM, 1, 66, 0, 1, 0]), (b) => b.length >= 4 && b.length >= b.readUInt32BE(0)); // length, program, version, procedure, CALL, serial, status
  if (d.length < 28 || d.readUInt32BE(4) !== PROGRAM || d.readUInt32BE(16) !== 1) return null; // a REPLY of the remote program
  const types = [];
  if (d.readUInt32BE(24) === 0 && d.length >= 32) for (let i = 0, n = Math.min(d.readUInt32BE(28), 8); i < n && 36 + i * 4 <= d.length; i++) types.push(d.readUInt32BE(32 + i * 4));
  const names = types.map((t) => ({ 0: 'none', 1: 'SASL', 2: 'polkit' })[t] || `type ${t}`);
  const findings = types.includes(0) ? [{ severity: 'critical', category: 'authentication', title: 'libvirt accepts connections without authentication',
    detail: 'Anyone who can reach the port controls the hypervisor: its virtual machines, their disks and their consoles.' }] : [];
  return { banner: `libvirt daemon over plain TCP${names.length ? `; authentication: ${names.join(', ')}` : ''}`, findings };
}

// ---- IP cameras and video recorders ----
// Where the common makes serve their first stream: Hikvision, Dahua/Amcrest, Reolink, TP-Link Tapo, Axis, and generic firmware
const RTSP_PATHS = ['/', '/Streaming/Channels/101', '/cam/realmonitor?channel=1&subtype=0', '/h264Preview_01_main', '/stream1', '/axis-media/media.amp', '/live/ch00_0', '/11', '/onvif1'];

/**
 * RTSP (RFC 2326): OPTIONS names the server; DESCRIBE, without credentials, on the root and the
 * usual stream paths tells whether a stream is described to anyone and which logins are asked
 * for. Nothing is played, and no username or password is ever sent.
 */
async function rtsp(target) {
  const addr = target.ip || target.host;
  const base = `rtsp://${addr.includes(':') ? `[${addr}]` : addr}:${target.port}`;
  const timeout = Math.min(4000, target.readTimeout || 6000);
  const complete = (b) => {
    const t = b.toString('latin1'); const i = t.indexOf('\r\n\r\n');
    if (i < 0) return b.length > 65536;
    return b.length >= i + 4 + Number((t.slice(0, i).match(/\r\ncontent-length:\s*(\d+)/i) || [])[1] || 0);
  };
  let io = null; let cseq = 0; let connects = 0;
  const ask = async (method, url) => {
    let t = '';
    for (let attempt = 0; attempt < 2 && !t; attempt++) { // a server may close after each reply: ask again on a new connection
      const reused = io && !io.closed;
      if (!reused) {
        if (io) io.close();
        io = null;
        if (++connects > RTSP_PATHS.length + 3) return null;
        io = new IO(await connect(addr, target.port, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats), target.readTimeout || 6000);
      }
      io.write(`${method} ${url} RTSP/1.0\r\nCSeq: ${++cseq}\r\nUser-Agent: encryption-scanner\r\n${method === 'DESCRIBE' ? 'Accept: application/sdp\r\n' : ''}\r\n`);
      const r = await io.read(complete, timeout);
      t = r.data.toString('latin1');
      if (!t && reused && r.reason !== 'timeout') { io.close(); io = null; } else break;
    }
    const m = t.match(/^RTSP\/1\.\d (\d{3})/);
    if (!m) return null;
    const i = t.indexOf('\r\n\r\n'); const headers = {};
    for (const line of (i < 0 ? t : t.slice(0, i)).split('\r\n').slice(1)) {
      const k = line.indexOf(':'); if (k < 1) continue;
      const name = line.slice(0, k).trim().toLowerCase(); (headers[name] = headers[name] || []).push(line.slice(k + 1).trim());
    }
    return { status: Number(m[1]), headers, body: i < 0 ? '' : t.slice(i + 4) };
  };
  try {
    const hello = await ask('OPTIONS', `${base}/`);
    if (!hello) return null;
    let server = (hello.headers.server || [])[0] || null;
    let open = null; let auth = hello.status === 401 ? authChallenge(hello.headers) : null;
    for (const path of auth ? [] : RTSP_PATHS) {
      const r = await ask('DESCRIBE', base + path).catch(() => null);
      if (!r) break;
      server = server || (r.headers.server || [])[0] || null;
      if (r.status === 200 && /^m=(video|audio)/m.test(r.body)) { open = path; break; }
      if (r.status === 401) { auth = authChallenge(r.headers) || { schemes: [] }; break; }
    }
    const schemes = auth ? auth.schemes : [];
    const findings = [];
    if (open) findings.push({ severity: 'critical', category: 'authentication', title: 'RTSP stream viewable without a login',
      detail: `The stream at ${open} is described to anyone who asks, so the camera can be watched without a username or password. Require authentication for RTSP in the camera's settings.` });
    else if (schemes.includes('Basic')) findings.push(schemes.includes('Digest')
      ? { severity: 'high', category: 'authentication', title: 'RTSP offers Basic authentication',
        detail: 'The server accepts Basic as well as Digest logins. A client that picks Basic sends the password base64-encoded, readable on the network. Allow Digest only.' }
      : { severity: 'critical', category: 'authentication', title: 'RTSP Basic authentication without encryption',
        detail: 'The only login offered is Basic, which base64-encodes the username and password: anyone on the network path can read them. Switch the camera to Digest authentication, or to RTSP over TLS.' });
    const status = open ? `stream at ${open} readable without a login` : auth ? `login required${schemes.length ? ` (${schemes.join(', ')})` : ''}` : 'no stream at the usual paths';
    return { banner: `RTSP server${server ? ` (${server})` : ''}: ${status}`.slice(0, 300), findings };
  } catch { return null; } finally { if (io) io.close(); }
}

/** RTMP: the plain handshake. C0 (version 3) and C1 (1536 bytes) are answered by S0, S1 and S2. */
async function rtmp(target) {
  const c1 = Buffer.concat([Buffer.alloc(8), crypto.randomBytes(1528)]); // time 0, four zero bytes, random data
  const d = await exchange(target, Buffer.concat([Buffer.from([3]), c1]), (b) => b.length >= 1537);
  if (d.length < 1537 || d[0] !== 3) return null;
  return { banner: 'RTMP server (plain handshake, version 3)' };
}

/**
 * Dahua private protocol (DVRIP, TCP 37777; Amcrest and other rebrands too). Two 32-byte
 * requests, neither with a username or password: for the login challenge (command 0xa0,
 * answered by 0xb0 with "Realm:Login to <device ID>" and a random number), and for the
 * software version (0xa4, answered by 0xb4), which only older firmware gives before a login.
 */
async function dahua(target) {
  const complete = (b) => b.length >= 32 && b.length >= 32 + b.readUInt32LE(4);
  const ask = async (req, reply, wait) => {
    const d = await exchange(target, req, complete, wait);
    return d.length >= 32 && d[0] === reply ? d.subarray(32).toString('latin1') : null;
  };
  const login = Buffer.alloc(32); login[0] = 0xa0; login[1] = 0x01; Buffer.from('050201010000a1aa', 'hex').copy(login, 24);
  const system = Buffer.alloc(32); system[0] = 0xa4; system[8] = 0x08;
  const challenge = await ask(login, 0xb0, 4000);
  const info = await ask(system, 0xb4, 2000);
  if (challenge == null && info == null) return null;
  const device = ((challenge || '').match(/Realm:\s*(?:Login to )?([\x21-\x7e]{3,40})/) || [])[1];
  const version = ((info || '').match(/[\x20-\x7e]{3,40}/) || [])[0];
  return { banner: `Dahua private protocol (DVRIP)${device ? `, device ${device}` : ''}${version ? `, version ${version.trim()} (told without a login)` : ''}` };
}

/**
 * Dahua DHIP (TCP 5000 on the cameras): JSON messages behind a 32-byte header. Sends the
 * vendor's device discovery request; over TCP it is refused, but in a DHIP message.
 */
async function dhip(target) {
  const body = Buffer.from('{"id":1,"method":"DHDiscover.search","params":{"mac":"","uni":1}}\n\0', 'latin1');
  const head = Buffer.alloc(32); head[0] = 0x20; head.write('DHIP', 4, 'latin1');
  head.writeUInt32LE(1, 12); head.writeUInt32LE(body.length, 16); head.writeUInt32LE(body.length, 24);
  const d = await exchange(target, Buffer.concat([head, body]), (b) => b.length >= 32 && b.length >= 32 + b.readUInt32LE(16));
  if (d.length < 32 || d[0] !== 0x20 || d.toString('latin1', 4, 8) !== 'DHIP') return null;
  return { banner: 'Dahua DHIP (JSON device management)' };
}

/**
 * Reolink private protocol ("Baichuan", TCP 9000): the bare header of a login request, which
 * the camera answers with the nonce to log in with. No username or password is sent.
 */
async function reolink(target) {
  const MAGIC = 'f0debc0a';
  const req = Buffer.from(`${MAGIC}01000000000000000000000012dc1465`, 'hex'); // command 1, empty body, encryption wanted, message class 0x6514
  const d = await exchange(target, req, (b) => b.length >= 20 && b.length >= 20 + b.readUInt32LE(8));
  if (d.length < 20 || d.toString('hex', 0, 4) !== MAGIC || d.readUInt32LE(4) !== 1) return null;
  return { banner: 'Reolink private protocol (Baichuan)', note: 'No TLS: the vendor\'s own encryption' };
}

/**
 * rsh: rshd hangs up at once and without a word on a client whose port is not privileged (below 1024), which the
 * scanner's never is; some say "Permission denied" first. Nothing is sent. A syslog receiver, which
 * often has the same port (514), waits for messages, and hangs up later if at all.
 */
async function rsh(target) {
  const r = await dialog(target, (io) => io.read((b) => b.length > 0, 1000));
  const refused = r && (r.data.length ? r.data[0] === 1 && /denied/i.test(r.data.toString('latin1')) : r.reason === 'closed' || r.reason === 'error');
  return refused ? { banner: 'hangs up on a client without a privileged port, as rshd does' } : null;
}

const PROBES = { rsh, rsync, nfs, rpcbind, iscsi, afp, nut, apcupsd, libvirt, rtsp, rtmp, dahua, dhip, reolink, ...corporate.PROBES };

module.exports = { PROBES, rpcCall, rpcRecords, rpcReply };
