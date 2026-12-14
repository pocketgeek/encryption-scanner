'use strict';
// Offline tests for src/smb/smb.js packet builders and parsers.
// Fixtures are replies captured from Samba 4.25 smbd (DNS host name replaced).
// Run: node test/smb.test.js
const assert = require('assert');
const smb = require('../src/smb/smb');

const FIX = {
  // SMB1 NEGOTIATE response, NT LM 0.12, user-level, encrypted passwords, signing disabled
  smb1: 'ff534d4272000000008803c00000000000000000000000000000fffe00000000110500033200010004410000000001006c560d00fdf38000e98dfa34fe8bdd01a401082800f7458023bdd8e4275400450053005400470052005000000054004500530054005300520056000000',
  // SMB2 NEGOTIATE response, dialect 3.1.1, contexts: preauth SHA-512, encryption AES-128-GCM, signing AES-CMAC
  smb311: 'fe534d4240000000000000000000010001000000000000000000000000000000fffe0000000000000000000000000000000000000000000000000000000000004100010011030300746573747372760000000000000000002f000000000080000000800000008000b61efb34fe8bdd01000000000000000080004a00d0000000604806062b0601050502a03e303ca00e300c060a2b06010401823702020aa32a3028a0261b246e6f745f646566696e65645f696e5f5246433431373840706c656173655f69676e6f72650000000000000100260000000000010020000100189b4e6ae852f86ce0478187f688138d272809516041face11f8f0f7370e7722000002000400000000000100020000000000080004000000000001000100',
  // SESSION_SETUP response: MORE_PROCESSING_REQUIRED + SPNEGO NegTokenResp carrying NTLMSSP CHALLENGE
  sess: 'fe534d4240000100160000c00100010001000000000000000100000000000000fffe000000000000fa7cf47c0000000000000000000000000000000000000000090000004800b500a181b23081afa0030a0101a10c060a2b06010401823702020aa281990481964e544c4d53535000020000000e000e003800000015828ae236bb2c7dc856212100000000000000005000500046000000060100000000000f540045005300540053005200560002000e00540045005300540053005200560001000e0054004500530054005300520056000400000003001400' + '73006d00620064002d0074006500730074003100' + '070008000a48fb34fe8bdd0100000000',
  // SMB2 NEGOTIATE for 3.0 against a 3.1.1-only server: STATUS_NOT_SUPPORTED
  reject30: 'fe534d4240000000bb0000c00000010001000000000000000000000000000000fffe000000000000000000000000000000000000000000000000000000000000090000000000000000',
};
const hex = (k) => Buffer.from(FIX[k], 'hex');

let n = 0; let failed = 0;
const t = (name, fn) => {
  try { fn(); n++; console.log(`ok - ${name}`); } catch (e) { failed++; console.log(`not ok - ${name}\n  ${e.stack.split('\n').slice(0, 3).join('\n  ')}`); }
};

t('session framing round trip', () => {
  const f = smb.frame(Buffer.from('abc'));
  assert.deepEqual([...f.subarray(0, 4)], [0, 0, 0, 3]);
  assert(!smb.frameComplete(f.subarray(0, 5)));
  assert(smb.frameComplete(f));
  assert.equal(smb.unframe(f).payload.toString(), 'abc');
  // NBSS keep-alive in front is skipped
  const ka = Buffer.concat([Buffer.from([0x85, 0, 0, 0]), f]);
  assert(smb.frameComplete(ka)); assert.equal(smb.unframe(ka).payload.toString(), 'abc');
});

t('NetBIOS name encoding of *SMBSERVER', () => {
  const nm = smb.nbName('*SMBSERVER');
  assert.equal(nm.length, 34); assert.equal(nm[0], 32); assert.equal(nm[33], 0);
  assert.equal(nm.subarray(1, 33).toString('latin1'), 'CKFDENECFDEFFCFGEFFCCACACACACACA');
  const req = smb.nbssSessionRequest();
  assert.equal(req[0], 0x81); assert.equal(req.readUInt16BE(2), 68); assert.equal(req.length, 72);
});

t('SMB1 negotiate request', () => {
  const p = smb.smb1Negotiate();
  assert.equal(p.readUInt32BE(0), 0xff534d42); assert.equal(p[4], 0x72);
  assert.equal(p[32], 0); // WordCount
  assert.equal(p.readUInt16LE(33), p.length - 35);
  assert(p.includes(Buffer.from('\x02NT LM 0.12\x00', 'latin1')));
  assert.equal(p.readUInt16LE(10) & 0x0800, 0, 'no extended security');
});

t('SMB1 negotiate response parse (Samba NT1, signing disabled)', () => {
  const r = smb.parseSmb1NegotiateResponse(hex('smb1'));
  assert.equal(r.supported, true); assert.equal(r.dialect, 'NT LM 0.12');
  assert.deepEqual(r.securityMode, { userLevel: true, encryptPasswords: true, signingEnabled: false, signingRequired: false });
  assert.equal(r.domain, 'TESTGRP'); assert.equal(r.server, 'TESTSRV');
  assert.equal(r.challengeLength, 8);
  assert(r.capabilities.includes('NT_SMBS') && !r.capabilities.includes('EXTENDED_SECURITY'));
  assert.match(r.systemTime, /^2026-/);
});

t('SMB1 negotiate: no dialect accepted / share-level / plaintext', () => {
  const p = hex('smb1');
  const none = Buffer.from(p); none.writeUInt16LE(0xffff, 33);
  assert.equal(smb.parseSmb1NegotiateResponse(none).supported, false);
  const weak = Buffer.from(p); weak[35] = 0x00; // SecurityMode: share-level, plaintext
  const r = smb.parseSmb1NegotiateResponse(weak);
  assert.equal(r.securityMode.userLevel, false); assert.equal(r.securityMode.encryptPasswords, false);
});

t('SMB2 negotiate request layout (3.1.1 with contexts)', () => {
  const p = smb.smb2Negotiate({ dialects: [0x0202, 0x0311], contexts: [smb.ctxPreauth(Buffer.alloc(32)), smb.ctxEncryption([1, 2])] });
  assert.equal(p.readUInt32BE(0), 0xfe534d42);
  const b = p.subarray(64);
  assert.equal(b.readUInt16LE(0), 36); assert.equal(b.readUInt16LE(2), 2);
  assert.equal(b.readUInt16LE(36), 0x0202); assert.equal(b.readUInt16LE(38), 0x0311);
  const off = b.readUInt32LE(28);
  assert.equal(off % 8, 0); assert.equal(b.readUInt16LE(32), 2);
  assert.equal(p.readUInt16LE(off), 1); // preauth context first
  const second = off + 8 + 38 + 2; // 38-byte preauth data padded to 8
  assert.equal(p.readUInt16LE(second), 2);
  assert.deepEqual([p.readUInt16LE(second + 8), p.readUInt16LE(second + 10), p.readUInt16LE(second + 12)], [2, 1, 2]);
  assert.equal(p.length, second + 8 + 6);
});

t('SMB2 negotiate request without 3.1.1 has no contexts', () => {
  const p = smb.smb2Negotiate({ dialects: [0x0300] });
  assert.equal(p.length, 64 + 36 + 2);
  assert.equal(p.readUInt32LE(64 + 28), 0);
});

t('SMB2 negotiate response parse (3.1.1 contexts, SPNEGO)', () => {
  const r = smb.parseSmb2NegotiateResponse(hex('smb311'));
  assert.equal(r.dialect, 0x0311); assert.equal(r.dialectName, '3.1.1');
  assert.equal(r.signingEnabled, true); assert.equal(r.signingRequired, false);
  assert.equal(r.maxReadSize, 8388608);
  assert(r.capabilities.includes('LARGE_MTU'));
  const ctx = Object.fromEntries(r.contexts.map((c) => [c.type, c]));
  assert.deepEqual(ctx[1].hashes, ['SHA-512']);
  assert.deepEqual(ctx[2].ciphers, [2]);
  assert.deepEqual(ctx[8].algorithms, [1]);
  const sp = smb.parseSpnego(r.securityBlob);
  assert.deepEqual(sp.mechs, ['NTLMSSP']); assert.equal(sp.hint, undefined);
});

t('SMB2 negotiate rejection', () => {
  const r = smb.parseSmb2NegotiateResponse(hex('reject30'));
  assert.equal(r.error, 'STATUS_NOT_SUPPORTED'); assert.equal(r.smb, true);
  assert.equal(smb.parseSmb2NegotiateResponse(Buffer.from('HTTP/1.1 400')).error, 'not an SMB2 response');
});

t('SPNEGO NegTokenInit with NTLMSSP NEGOTIATE', () => {
  const b = smb.spnegoInitNtlm();
  assert.equal(b[0], 0x60);
  const sp = smb.parseSpnego(b);
  assert.deepEqual(sp.mechs, ['NTLMSSP']);
  const i = b.indexOf(Buffer.from('NTLMSSP\0', 'latin1'));
  assert(i > 0); assert.equal(b.readUInt32LE(i + 8), 1);
  const ss = smb.smb2SessionSetup(b, 0x0311);
  assert.equal(ss.readUInt16LE(12), 1); assert.equal(ss.readUInt16LE(64 + 12), 88); assert.equal(ss.readUInt16LE(64 + 14), b.length);
});

t('SPNEGO mech list with Kerberos + NEGOEX', () => {
  // mechTypes SEQUENCE { MS-KRB5, KRB5, NEGOEX, NTLMSSP } inside NegTokenInit
  const oids = ['06092a864882f712010202', '06092a864886f712010202', '060a2b06010401823702021e', '060a2b06010401823702020a'].map((h) => Buffer.from(h, 'hex'));
  const seq = Buffer.concat([Buffer.from([0x30, oids.reduce((a, o) => a + o.length, 0)]), ...oids]);
  const a0 = Buffer.concat([Buffer.from([0xa0, seq.length]), seq]);
  const s30 = Buffer.concat([Buffer.from([0x30, a0.length]), a0]);
  const outer = Buffer.concat([Buffer.from([0xa0, s30.length]), s30]);
  const spnegoOid = Buffer.from('06062b0601050502', 'hex');
  const blob = Buffer.concat([Buffer.from([0x60, spnegoOid.length + outer.length]), spnegoOid, outer]);
  assert.deepEqual(smb.parseSpnego(blob).mechs, ['Kerberos (MS)', 'Kerberos', 'NEGOEX', 'NTLMSSP']);
});

t('NTLMSSP CHALLENGE target info', () => {
  const p = hex('sess');
  const h = smb.parseSmb2Header(p);
  assert.equal(h.status, 0xc0000016); assert.equal(h.command, 1);
  const c = smb.parseNtlmChallenge(p);
  assert.equal(c.targetName, 'TESTSRV');
  assert.equal(c.netbiosDomain, 'TESTSRV'); assert.equal(c.netbiosComputer, 'TESTSRV');
  assert.equal(c.dnsComputer, 'smbd-test1'); assert.equal(c.dnsDomain, '');
  assert.equal(c.osVersion, '6.1.0');
  assert.match(c.timestamp, /^2026-/);
});

t('GUID and FILETIME helpers', () => {
  assert.equal(smb.guid(Buffer.from('00112233445566778899aabbccddeeff', 'hex')), '33221100-5544-7766-8899-aabbccddeeff');
  assert.equal(smb.filetime(116444736000000000n), '1970-01-01T00:00:00.000Z');
  assert.equal(smb.filetime(0n), null);
});

t('exports contract', () => {
  assert.equal(typeof smb.detect, 'function'); assert.equal(typeof smb.analyze, 'function');
});

console.log(`${n} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
