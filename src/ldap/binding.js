'use strict';
// LDAPS channel binding on Active Directory domain controllers (the LdapEnforceChannelBinding
// policy). Without it, an NTLM login captured elsewhere can be relayed to LDAPS. A domain
// controller checks the binding before the password, so a login that is bound to fail shows
// the policy: first without a channel binding, then with a wrong one. The user does not exist,
// so no account can be locked out, but a domain controller logs up to two failed logins of
// "encryption-scanner-check". Servers that are not Active Directory get no login at all.
const tls = require('tls');
const net = require('net');
const crypto = require('crypto');
const { IO } = require('../tls/conn');

const USER = 'encryption-scanner-check';
const AD_CAPABILITY = '1.2.840.113556.1.4.800';

// ---- BER ----
function ber(tag, ...parts) {
  const body = Buffer.concat(parts.map((p) => (typeof p === 'string' ? Buffer.from(p, 'latin1') : p)));
  const n = body.length;
  return Buffer.concat([Buffer.from(n < 128 ? [tag, n] : n < 256 ? [tag, 0x81, n] : [tag, 0x82, n >> 8, n & 0xff]), body]);
}
/** The element at `o`: { tag, body, end }, or null while it is incomplete. */
function element(b, o = 0) {
  if (o + 2 > b.length) return null;
  let n = b[o + 1]; let at = o + 2;
  if (n & 0x80) { const k = n & 0x7f; if (k < 1 || k > 4) throw new Error('bad length'); if (at + k > b.length) return null; n = b.readUIntBE(at, k); at += k; }
  return at + n > b.length ? null : { tag: b[o], body: b.subarray(at, at + n), end: at + n };
}
function children(b) { const out = []; for (let o = 0; o < b.length;) { const e = element(b, o); if (!e) break; out.push(e); o = e.end; } return out; }
const int = (n) => ber(0x02, Buffer.from([n]));
const message = (id, op) => ber(0x30, int(id), op);
const bind = (id, name, tag, token) => message(id, ber(0x60, int(3), ber(0x04, name), ber(tag, token)));

// ---- NTLM ----
const FLAGS = 0xa0888205; // Unicode, target name and information, NTLM with extended session security, 56 and 128 bit; no signing or sealing, which LDAPS refuses
const u32le = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const negotiate = () => Buffer.concat([Buffer.from('NTLMSSP\0', 'latin1'), u32le(1), u32le(FLAGS), Buffer.alloc(24)]);
/** The answer to a CHALLENGE, with random bytes in place of the password's proof; `binding`: 16 bytes of channel binding, or null for none. */
function authenticate(challenge, binding) {
  const at = challenge.readUInt32LE(44); const info = challenge.subarray(at, at + challenge.readUInt16LE(40));
  const pairs = [];
  for (let o = 0; o + 4 <= info.length && info.readUInt16LE(o) !== 0; o += 4 + info.readUInt16LE(o + 2)) if (![6, 10].includes(info.readUInt16LE(o))) pairs.push(info.subarray(o, o + 4 + info.readUInt16LE(o + 2)));
  const stamp = pairs.find((p) => p.readUInt16LE(0) === 7)?.subarray(4, 12) || (() => { const b = Buffer.alloc(8); b.writeBigUInt64LE((BigInt(Date.now()) + 11644473600000n) * 10000n); return b; })();
  if (binding) pairs.push(Buffer.from([10, 0, 16, 0]), binding); // MsvAvChannelBindings
  const nt = Buffer.concat([crypto.randomBytes(16), Buffer.from([1, 1, 0, 0, 0, 0, 0, 0]), stamp, crypto.randomBytes(8), Buffer.alloc(4), ...pairs, Buffer.alloc(8)]);
  const fields = [Buffer.alloc(24), nt, Buffer.alloc(0), Buffer.from(USER, 'utf16le'), Buffer.from('SCANNER', 'utf16le'), Buffer.alloc(0)]; // LM, NT, domain, user, workstation, session key
  let offset = 64; const head = [];
  for (const f of fields) { const h = Buffer.alloc(8); h.writeUInt16LE(f.length, 0); h.writeUInt16LE(f.length, 2); h.writeUInt32LE(offset, 4); head.push(h); offset += f.length; }
  return Buffer.concat([Buffer.from('NTLMSSP\0', 'latin1'), u32le(3), ...head, u32le(FLAGS), ...fields]);
}

// ---- LDAP over TLS ----
function connectTLS(target) {
  return new Promise((resolve, reject) => {
    const name = target.sni || (target.hostIsName ? target.host : undefined);
    const sock = tls.connect({ host: target.ip || target.host, port: target.port, servername: name && !net.isIP(name) ? name : undefined, rejectUnauthorized: false, ciphers: 'ALL:@SECLEVEL=0', minVersion: 'TLSv1' });
    const timer = setTimeout(() => sock.destroy(new Error('timeout')), target.connectTimeout || 5000);
    sock.once('secureConnect', () => { clearTimeout(timer); resolve(sock); });
    sock.once('error', (e) => { clearTimeout(timer); reject(e); });
  });
}
async function session(target, fn) {
  const io = new IO(await connectTLS(target), target.readTimeout || 6000);
  try {
    return await fn(async (request, last = () => true) => {
      io.write(request);
      const { data } = await io.read((b) => { const all = children(b); return all.length > 0 && last(all); }, Math.min(5000, target.readTimeout || 6000));
      return children(data).map((m) => children(m.body)[1]).filter(Boolean); // the operation of every message
    });
  } finally { io.close(); }
}

async function isActiveDirectory(target) {
  return session(target, async (ask) => {
    const search = ber(0x63, ber(0x04), ber(0x0a, Buffer.from([0])), ber(0x0a, Buffer.from([0])), int(0), int(5), ber(0x01, Buffer.from([0])), ber(0x87, 'objectClass'), ber(0x30, ber(0x04, 'supportedCapabilities')));
    const ops = await ask(message(1, search), (all) => all.some((m) => children(m.body)[1]?.tag === 0x65)); // until SearchResultDone
    return ops.some((op) => op.tag === 0x64 && op.body.includes(`${AD_CAPABILITY}`));
  });
}

/** One login bound to fail: 'binding' when the channel binding is the reason, 'password' when the server got as far as the login itself, else null. */
async function attempt(target, binding) {
  return session(target, async (ask) => {
    const first = (await ask(bind(1, 'NTLM', 0x8a, negotiate())))[0]; // sicilyNegotiate (MS-ADTS 5.1.1.1.3): the challenge comes back as the matched DN
    const challenge = first?.tag === 0x61 ? children(first.body)[1]?.body : null;
    if (!challenge || challenge.length < 48 || challenge.toString('latin1', 0, 8) !== 'NTLMSSP\0' || challenge.readUInt32LE(8) !== 2) return null;
    const second = (await ask(bind(2, '', 0x8b, authenticate(challenge, binding))))[0]; // sicilyResponse
    const diagnostic = second?.tag === 0x61 ? children(second.body)[2]?.body.toString('latin1') || '' : '';
    return /data 80090346/i.test(diagnostic) ? 'binding' : /data (52e|525|52f|530|531|532|533|701|773|775)\b/i.test(diagnostic) ? 'password' : null;
  });
}

/** { policy: 'always' | 'when supported' | 'never', banner, findings }, or null when it is not a domain controller or could not be told. */
async function checkChannelBinding(target) {
  try {
    if (!await isActiveDirectory(target)) return null;
    const without = await attempt(target, null);
    if (!without) return null;
    const wrong = without === 'binding' ? null : await attempt(target, crypto.randomBytes(16));
    if (without === 'password' && !wrong) return null;
    const policy = without === 'binding' ? 'always' : wrong === 'binding' ? 'when supported' : 'never';
    const findings = policy === 'always' ? [] : [policy === 'never'
      ? { severity: 'medium', category: 'authentication', title: 'LDAPS channel binding not checked (domain controller)', detail: 'NTLM logins captured from other connections can be relayed to LDAPS, which lets an attacker change directory objects in the victim\'s name. Set "Domain controller: LDAP server channel binding token requirements" to Always.' }
      : { severity: 'low', category: 'authentication', title: 'LDAPS channel binding optional (domain controller)', detail: 'The domain controller checks the channel binding only of clients that send one, so an NTLM login relayed from a client that does not can still get in. Set "Domain controller: LDAP server channel binding token requirements" to Always.' }];
    return { policy, banner: `Active Directory domain controller; LDAPS channel binding: ${policy}`, findings };
  } catch { return null; }
}

module.exports = { checkChannelBinding, ber, element, children, authenticate, USER, AD_CAPABILITY };
