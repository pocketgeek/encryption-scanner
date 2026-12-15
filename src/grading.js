'use strict';
// Turns raw endpoint analysis into findings and a letter grade.
const { GROUPS, GROUP_BITS } = require('./tls/constants');
const { trustFindings } = require('./trust');

const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

function gradeSSH(result) {
  const f = [];
  const add = (severity, category, title, detail) => f.push({ severity, category, title, detail });
  const s = result.ssh;
  if (s.ssh1) add('critical', 'protocol', 'SSH protocol 1 supported', `Banner ${s.banner}: SSH-1 is cryptographically broken.`);
  if (!s.ssh2) add('high', 'protocol', 'SSH protocol 2 not supported', s.banner || '');
  const al = s.algorithms;
  if (al) {
    const cats = { kex: 'key exchange', hostkey: 'host-key algorithms', cipher: 'ciphers', mac: 'MACs' };
    for (const [k, label] of Object.entries(cats)) {
      const bad = al[k].filter((a) => a.strength === 'insecure');
      const weak = al[k].filter((a) => a.strength === 'weak');
      if (bad.length) add(k === 'hostkey' || k === 'kex' ? 'high' : 'high', 'cipher', `Insecure SSH ${label}`, bad.map((a) => `${a.name} (${a.reasons.join(', ')})`).join('; '));
      if (weak.length) add(k === 'cipher' && weak.some((a) => /64-bit/.test(a.reasons.join())) ? 'medium' : 'low', 'cipher', `Weak SSH ${label}`, weak.map((a) => `${a.name} (${a.reasons.join(', ')})`).join('; '));
    }
    if (!al.kex.some((a) => a.strength === 'strong' || a.strength === 'acceptable')) add('high', 'kx', 'No secure SSH key exchange', '');
    if (s.features.terrapinVulnerable) add('medium', 'feature', 'Vulnerable to Terrapin (CVE-2023-48795)', 'ChaCha20-Poly1305 or CBC+EtM is offered without strict key exchange; update the server.');
    if (s.features.gexMinBits && s.features.gexMinBits < 2048) add('medium', 'kx', `Group exchange accepts ${s.features.gexMinBits}-bit moduli`, 'Remove small moduli from /etc/ssh/moduli.');
    if (al.compression.some((a) => a.name === 'zlib')) add('info', 'feature', 'Pre-authentication compression (zlib)', 'Prefer zlib@openssh.com or none.');
  }
  for (const k of s.hostKeys || []) {
    if (k.keyType === 'RSA' && k.bits < 2048) add(k.bits < 1024 ? 'critical' : 'high', 'certificate', `Weak RSA host key (${k.bits} bits)`, k.fingerprint);
    else if (k.keyType === 'RSA' && k.bits < 3072) add('low', 'certificate', `RSA host key below 3072 bits (${k.bits})`, k.fingerprint);
    if (k.keyType === 'DSA') add('high', 'certificate', `DSA host key (${k.bits} bits)`, k.fingerprint);
  }
  if (s.software) {
    const m = s.software.match(/^OpenSSH_(\d+)\.(\d+)/);
    if (m && (Number(m[1]) < 7 || (Number(m[1]) === 7 && Number(m[2]) < 4))) add('medium', 'feature', `Outdated server software (${s.software})`, 'OpenSSH before 7.4 is end-of-life with known vulnerabilities.');
    add('info', 'feature', 'Server software', s.software + (s.comment ? ' ' + s.comment : ''));
  }
  const tech = f.filter((x) => x.category !== 'certificate' || /host key/.test(x.title));
  const worst = Math.max(0, ...tech.map((x) => SEV_RANK[x.severity]));
  let g = ({ 4: 'F', 3: 'C', 2: 'B', 1: 'A-', 0: 'A' })[worst];
  if (g === 'A' && al && [...al.kex, ...al.cipher, ...al.mac, ...al.hostkey].every((a) => a.strength === 'strong')) g = 'A+';
  if (!al && !s.ssh1) g = '?';
  f.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity]);
  return { findings: f, grade: g, certStatus: null };
}

function rdpFindings(rdp, add) {
  const n = rdp.negotiation || {};
  if (rdp.legacyNoNegotiation) add('high', 'protocol', 'RDP server predates security negotiation', 'Only Standard RDP Security is possible (Windows Server 2003 era or older).');
  if (n.RDP?.supported) add('high', 'protocol', 'Standard RDP Security accepted', 'RC4-based legacy encryption without server authentication; man-in-the-middle is possible. Require TLS/NLA.');
  if (rdp.noEncryption) add('critical', 'cipher', 'RDP encryption level NONE', 'The server accepts connections with no encryption at all.');
  const m = rdp.encryptionMethods || [];
  if (m.some((x) => /40-bit|56-bit/.test(x))) add('critical', 'cipher', 'RDP 40/56-bit RC4 accepted', m.join(', '));
  else if (m.some((x) => /128-bit RC4/.test(x))) add('high', 'cipher', 'RDP RC4 encryption accepted', m.join(', '));
  if (rdp.standardSecurity?.levelCode === 1) add('high', 'cipher', 'RDP encryption level Low', 'Only client-to-server traffic is encrypted.');
  const k = rdp.standardSecurity?.serverKey;
  if (k && k.bits && k.bits <= 1024) add(k.bits <= 512 ? 'critical' : 'high', 'kx', `RDP server RSA key is ${k.bits} bits (${k.type})`, k.type === 'proprietary' && k.bits <= 512 ? 'The well-known proprietary 512-bit key: traffic can be decrypted by a man in the middle.' : '');
  if (!rdp.tls && !rdp.legacyNoNegotiation && Object.keys(n).length) add('high', 'protocol', 'RDP does not support TLS', '');
  if (rdp.tls && !rdp.nla) add('medium', 'feature', 'Network Level Authentication (CredSSP) not supported', 'Unauthenticated users reach the Windows logon screen (pre-auth attack surface, e.g. BlueKeep).');
  else if (rdp.nla && !rdp.nlaRequired) add('medium', 'feature', 'Network Level Authentication not enforced', 'The server also accepts TLS-only or Standard RDP Security connections.');
}

function gradeIKE(result) {
  const f = [];
  const add = (severity, category, title, detail) => f.push({ severity, category, title, detail });
  const { ikev1, ikev2 } = result.ike;
  const listBad = (items, label) => {
    const ins = items.filter((x) => x.strength === 'insecure'); const weak = items.filter((x) => x.strength === 'weak');
    if (ins.length) add('high', 'cipher', `Insecure IKEv2 ${label}`, ins.map((x) => `${x.name} (${x.reasons.join(', ')})`).join('; '));
    if (weak.length) add('medium', 'cipher', `Weak IKEv2 ${label}`, weak.map((x) => `${x.name} (${x.reasons.join(', ')})`).join('; '));
  };
  if (ikev2?.supported) {
    listBad(ikev2.encryption, 'encryption'); listBad(ikev2.prf, 'PRF'); listBad(ikev2.integrity, 'integrity');
    const g = ikev2.dhGroups.filter((x) => x.strength === 'insecure');
    if (g.length) add('critical', 'kx', 'IKEv2 accepts ≤1024-bit DH groups', g.map((x) => x.name).join(', '));
    const gw = ikev2.dhGroups.filter((x) => x.strength === 'weak');
    if (gw.length) add('medium', 'kx', 'Weak IKEv2 DH groups', gw.map((x) => `${x.name} (${x.reasons.join(', ')})`).join('; '));
  }
  if (ikev1?.supported) {
    add('medium', 'protocol', 'IKEv1 supported', 'IKEv1 is deprecated (RFC 9395); migrate to IKEv2.');
    const ins = (ikev1.transforms || []).filter((t) => t.strength === 'insecure');
    if (ins.length) add('high', 'cipher', 'Insecure IKEv1 transforms', ins.map((t) => `${t.enc}/${t.hash}/${t.auth}/${t.group} (${t.reasons.filter((r) => r !== 'IKEv1').join(', ')})`).join('; '));
    const weak = (ikev1.transforms || []).filter((t) => t.strength === 'weak');
    if (weak.length) add('medium', 'cipher', 'Weak IKEv1 transforms', weak.map((t) => `${t.enc}/${t.hash}/${t.auth}/${t.group}`).join('; '));
    if (ikev1.aggressiveMode?.supported) {
      add('high', 'feature', 'IKEv1 Aggressive Mode accepted', ikev1.aggressiveMode.returnsHash
        ? 'The server returned an authentication hash to an unauthenticated peer: the pre-shared key can be cracked offline.'
        : 'Aggressive Mode exposes identities and, with PSK, allows offline key cracking.');
    }
  }
  const worst = Math.max(0, ...f.map((x) => SEV_RANK[x.severity]));
  let gr = ({ 4: 'F', 3: 'C', 2: 'B', 1: 'A-', 0: 'A' })[worst];
  if (!ikev2?.supported && !ikev1?.supported) gr = '?';
  else if (gr === 'A' && ikev2?.supported && [...ikev2.encryption, ...ikev2.prf, ...ikev2.dhGroups].every((x) => x.strength === 'strong')) gr = 'A+';
  if (result.ike.vendorIds?.length) add('info', 'feature', 'Vendor IDs', result.ike.vendorIds.map((v) => v.name || v.hex).join(', '));
  f.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity]);
  return { findings: f, grade: gr, certStatus: null };
}

function grade(result) {
  if (result.ssh) return gradeSSH(result);
  if (result.ike) return gradeIKE(result);
  const f = [];
  const add = (severity, category, title, detail) => f.push({ severity, category, title, detail });
  const P = result.protocols || {};
  const sup = (p) => P[p] && P[p].supported;
  const allCiphers = [];
  for (const [proto, p] of Object.entries(P)) if (p.supported) for (const c of p.ciphers) allCiphers.push({ ...c, proto });
  const names = (list) => [...new Set(list.map((c) => c.name))].slice(0, 12).join(', ') + (list.length > 12 ? ', ...' : '');

  // --- protocols ---
  if (sup('SSLv2')) add('critical', 'protocol', 'SSL 2.0 supported', 'Fundamentally broken; enables DROWN against any service sharing the key.');
  if (sup('SSLv3')) add('high', 'protocol', 'SSL 3.0 supported', 'Vulnerable to POODLE; disable it.');
  if (sup('TLS1.0')) add('medium', 'protocol', 'TLS 1.0 supported', 'Deprecated by RFC 8996; BEAST-era CBC issues.');
  if (sup('TLS1.1')) add('medium', 'protocol', 'TLS 1.1 supported', 'Deprecated by RFC 8996.');
  const refused = result.sniRefused; // every handshake was refused over the server name: nothing is known about the protocols
  if (refused) {
    const tried = refused.tried?.length ? refused.tried.join(', ') : null;
    add('info', 'protocol', 'Not analysed: server name (SNI) required', refused.sni
      ? `The server refused every handshake for ${refused.sni} (unrecognized_name alert): it serves no site under that name${tried ? `, nor under this address's names (${tried})` : ''}. Scan it by a name it serves.`
      : `The server refuses handshakes without a server name it serves (unrecognized_name alert), and ${tried ? `accepted none of this address's names (${tried})` : 'no name is known for this address'}. Scan it by host name, or set a default SNI.`);
  } else if (result.sniAuto) {
    add('info', 'protocol', 'Server name (SNI) required', `The server refuses handshakes that do not name a site it serves (unrecognized_name alert). Analysed as ${result.sni}, a name of this address.`);
  }
  if (!refused && !sup('TLS1.2') && !sup('TLS1.3') && !(result.rdp && !result.tls)) add('high', 'protocol', 'No TLS 1.2 or TLS 1.3', 'Only obsolete protocols are offered.');
  if (!sup('TLS1.3') && (sup('TLS1.2'))) add('low', 'protocol', 'TLS 1.3 not supported', 'Enable TLS 1.3 for better security and performance.');

  // --- ciphers ---
  const by = (pred) => allCiphers.filter(pred);
  const nul = by((c) => c.cipher === 'NULL' || c.bits === 0);
  if (nul.length) add('critical', 'cipher', 'NULL (unencrypted) cipher suites', names(nul));
  const rsaExp = by((c) => c.export && c.kx === 'RSA');
  if (rsaExp.length) add('critical', 'cipher', 'RSA export ciphers (FREAK)', names(rsaExp));
  const dhExp = by((c) => c.export && c.kx !== 'RSA');
  if (dhExp.length) add('critical', 'cipher', 'DH/other export ciphers (Logjam)', names(dhExp));
  const anon = by((c) => c.auth === 'none' && c.bits > 0);
  if (anon.length) add('high', 'cipher', 'Anonymous (unauthenticated) cipher suites', names(anon));
  const rc4 = by((c) => c.cipher === 'RC4' && !c.export);
  if (rc4.length) add('high', 'cipher', 'RC4 cipher suites', names(rc4));
  const des = by((c) => (c.cipher === 'DES' || c.cipher === 'RC2') && !c.export);
  if (des.length) add('high', 'cipher', 'DES / RC2 cipher suites', names(des));
  const sw = by((c) => c.blockBits === 64 && c.strength !== 'insecure');
  if (sw.length) add('medium', 'cipher', '64-bit block ciphers (SWEET32)', names(sw));
  const nopfs = by((c) => !c.pfs && c.strength !== 'insecure' && !c.ssl2 && c.kx !== 'PSK');
  if (nopfs.length) add('low', 'cipher', 'Cipher suites without forward secrecy', names(nopfs));
  const md5 = by((c) => c.mac === 'MD5' && c.strength !== 'insecure');
  if (md5.length) add('medium', 'cipher', 'MD5-based MAC', names(md5));
  const obs = by((c) => ['IDEA', 'SEED', 'GOST28147'].includes(c.cipher) || ['KRB5', 'FORTEZZA'].includes(c.kx));
  if (obs.length) add('low', 'cipher', 'Obsolete cipher suites', names(obs));
  const beast = allCiphers.filter((c) => ['SSLv3', 'TLS1.0'].includes(c.proto) && c.mode === 'CBC');
  if (beast.length) add('low', 'cipher', 'CBC ciphers on SSL 3.0 / TLS 1.0 (BEAST)', 'Mitigated client-side in modern browsers.');
  for (const [proto, p] of Object.entries(P)) {
    if (p.supported && p.preference === 'client' && p.ciphers.length > 1 && proto !== 'TLS1.3') {
      add('low', 'cipher', `No server cipher order on ${proto}`, 'The server honors the client\'s preference, so a client may negotiate the weakest suite.');
    }
  }

  // --- key exchange ---
  const dhBits = allCiphers.filter((c) => c.kxDetail && c.kxDetail.type === 'DH').map((c) => c.kxDetail.bits);
  if (dhBits.length) {
    const min = Math.min(...dhBits);
    if (min < 1024) add('critical', 'kx', `Weak DH parameters (${min} bits)`, 'Logjam: breakable by well-funded attackers.');
    else if (min < 2048) add('medium', 'kx', `DH parameters below 2048 bits (${min})`, 'Use 2048-bit or larger groups (RFC 7919).');
  }
  const rsaTmp = allCiphers.filter((c) => c.kxDetail && c.kxDetail.type === 'RSA').map((c) => c.kxDetail.bits);
  if (rsaTmp.length && Math.min(...rsaTmp) <= 512) add('critical', 'kx', `512-bit export RSA key`, 'FREAK.');
  const weakGroups = [...(result.groups?.legacy || []), ...(result.groups?.tls13 || [])]
    .filter((g) => (GROUP_BITS[g.id] || 128) < 112);
  if (weakGroups.length) add('medium', 'kx', 'Weak elliptic curves offered', weakGroups.map((g) => g.name).join(', '));
  const ecdhCurves = allCiphers.filter((c) => c.kxDetail && c.kxDetail.group != null && (GROUP_BITS[c.kxDetail.group] || 128) < 112);
  if (ecdhCurves.length && !weakGroups.length) add('medium', 'kx', 'Weak ECDH curve negotiated', [...new Set(ecdhCurves.map((c) => GROUPS[c.kxDetail.group]))].join(', '));

  // --- features ---
  const ft = result.features || {};
  if (ft.compression) add('high', 'feature', 'TLS compression enabled (CRIME)', 'Disable DEFLATE compression.');
  if (ft.secureRenegotiation === false) add('medium', 'feature', 'Secure renegotiation not supported', 'RFC 5746 renegotiation_info missing (CVE-2009-3555).');
  if (ft.fallbackScsv === false) add('low', 'feature', 'TLS_FALLBACK_SCSV not supported', 'Downgrade attacks are not prevented.');
  if (ft.heartbeat) add('info', 'feature', 'Heartbeat extension enabled', 'Not a vulnerability by itself; make sure OpenSSL is patched against Heartbleed.');
  if (ft.extendedMasterSecret === false && (sup('TLS1.0') || sup('TLS1.1') || sup('TLS1.2'))) add('low', 'feature', 'Extended Master Secret not supported', 'RFC 7627 (triple handshake).');
  if (ft.extensionIntolerant && ft.extensionIntolerant.length) add('medium', 'feature', 'Extension-intolerant TLS stack', `Handshake fails with extensions on ${ft.extensionIntolerant.join(', ')}; very old implementation.`);

  if (result.rdp) rdpFindings(result.rdp, add);

  // --- certificate (reported separately; does not affect the cipher grade) ---
  const chain = result.cert?.chain || result.rdp?.standardSecurity?.serverKey?.chain || [];
  const leaf = chain[0];
  if (leaf && !leaf.parseError) {
    const now = Date.now();
    const na = Date.parse(leaf.notAfter); const nb = Date.parse(leaf.notBefore);
    if (na < now) add('high', 'certificate', 'Certificate expired', `Expired ${leaf.notAfter.slice(0, 10)}`);
    else if (na - now < 30 * 864e5) add('medium', 'certificate', 'Certificate expires within 30 days', leaf.notAfter.slice(0, 10));
    if (nb > now) add('high', 'certificate', 'Certificate not yet valid', leaf.notBefore.slice(0, 10));
    const trust = result.cert?.trust;
    if (trust) { if (trust.status !== 'self-signed' || !leaf.selfSigned) for (const x of trustFindings(trust)) f.push(x); }
    if (leaf.selfSigned) add('medium', 'certificate', 'Self-signed certificate', leaf.subject.text);
    if (result.cert?.hostMatch === false) add('medium', 'certificate', 'Certificate name mismatch', `${result.sni || result.host} not in ${(leaf.san || []).join(', ') || leaf.subject.CN}`);
    const k = leaf.key || {};
    if ((k.type === 'RSA' || k.type === 'DSA') && k.bits && k.bits < 2048) add(k.bits < 1024 ? 'critical' : 'high', 'certificate', `Weak ${k.type} key (${k.bits} bits)`, 'Use RSA 2048+ or ECDSA P-256+.');
    if (k.type === 'EC' && k.bits && k.bits < 224) add('high', 'certificate', `Weak EC key (${k.curve})`, '');
    chain.forEach((c, i) => {
      if (!c.signatureAlgorithm || (i > 0 && c.selfSigned)) return; // root signatures are not used
      if (/md2|md5/i.test(c.signatureAlgorithm)) add('critical', 'certificate', `MD5/MD2 signature (chain #${i})`, c.subject?.text);
      else if (/sha1/i.test(c.signatureAlgorithm)) add('medium', 'certificate', `SHA-1 signature (chain #${i})`, c.subject?.text);
    });
  }

  // --- letter grade from protocol/cipher/kx/feature findings ---
  const tech = f.filter((x) => x.category !== 'certificate');
  const worst = Math.max(0, ...tech.map((x) => SEV_RANK[x.severity]));
  let g = ({ 4: 'F', 3: 'C', 2: 'B', 1: 'A-', 0: 'A' })[worst];
  const onlyStrong = allCiphers.every((c) => c.pfs && (c.aead || c.strength === 'strong'));
  if (g === 'A' && sup('TLS1.3') && onlyStrong) g = 'A+';
  if (!allCiphers.length && !sup('TLS1.3') && !result.rdp) g = '?';

  const certWorst = Math.max(-1, ...f.filter((x) => x.category === 'certificate').map((x) => SEV_RANK[x.severity]));
  f.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity]);
  return { findings: f, grade: g, certStatus: !leaf ? 'unknown' : certWorst >= 3 ? 'bad' : certWorst >= 2 ? 'warn' : 'ok' };
}

/** Grade from a plain findings list (protocol modules, plaintext services). */
function gradeFindings(findings) {
  const tech = findings.filter((x) => x.category !== 'certificate');
  const worst = Math.max(0, ...tech.map((x) => SEV_RANK[x.severity] ?? 0));
  return ({ 4: 'F', 3: 'C', 2: 'B', 1: 'A-', 0: 'A' })[worst];
}
const GRADE_ORDER = ['A+', 'A', 'A-', 'B', 'C', 'F'];
const worseGrade = (a, b) => (!a || a === '?' ? b : !b || b === '?' ? a : GRADE_ORDER.indexOf(a) >= GRADE_ORDER.indexOf(b) ? a : b);
const sortFindings = (f) => f.sort((a, b) => (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0));

module.exports = { grade, gradeFindings, worseGrade, sortFindings, SEV_RANK };
