'use strict';
// Minimal DER / X.509 parser (no OpenSSL). Extracts what a TLS audit needs.
const crypto = require('crypto'); // fingerprints only
const { bitLength } = require('./tls/parser');

function readTLV(buf, off) {
  const tag = buf[off];
  let len = buf[off + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error('bad DER length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[off + 2 + i];
    hdr += n;
  }
  if (off + hdr + len > buf.length) throw new Error('DER overrun');
  return { tag, hdr, len, start: off, value: buf.subarray(off + hdr, off + hdr + len),
    raw: buf.subarray(off, off + hdr + len), end: off + hdr + len };
}
function children(node) {
  const out = [];
  let off = 0;
  while (off < node.value.length) { const c = readTLV(node.value, off); out.push(c); off = c.end; }
  return out;
}
function decodeOID(b) {
  const parts = [Math.floor(b[0] / 40), b[0] % 40];
  let v = 0;
  for (let i = 1; i < b.length; i++) {
    v = v * 128 + (b[i] & 0x7f);
    if (!(b[i] & 0x80)) { parts.push(v); v = 0; }
  }
  return parts.join('.');
}
function decodeString(node) {
  if (node.tag === 0x1e) { // BMPString
    let s = ''; for (let i = 0; i + 1 < node.value.length; i += 2) s += String.fromCharCode(node.value.readUInt16BE(i));
    return s;
  }
  return node.value.toString(node.tag === 0x0c ? 'utf8' : 'latin1');
}
function decodeTime(node) {
  const s = node.value.toString('ascii');
  let y, rest;
  if (node.tag === 0x17) { y = parseInt(s.slice(0, 2), 10); y += y < 50 ? 2000 : 1900; rest = s.slice(2); }
  else { y = parseInt(s.slice(0, 4), 10); rest = s.slice(4); }
  const [mo, d, h, mi, se] = [0, 2, 4, 6, 8].map((i) => parseInt(rest.slice(i, i + 2) || '0', 10));
  return new Date(Date.UTC(y, mo - 1, d, h, mi, se)).toISOString();
}

const NAME_OIDS = {
  '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.10': 'O',
  '2.5.4.11': 'OU', '2.5.4.5': 'serialNumber', '1.2.840.113549.1.9.1': 'emailAddress',
  '0.9.2342.19200300.100.1.25': 'DC',
};
const SIG_OIDS = {
  '1.2.840.113549.1.1.2': 'md2WithRSA', '1.2.840.113549.1.1.4': 'md5WithRSA',
  '1.2.840.113549.1.1.5': 'sha1WithRSA', '1.2.840.113549.1.1.14': 'sha224WithRSA',
  '1.2.840.113549.1.1.11': 'sha256WithRSA', '1.2.840.113549.1.1.12': 'sha384WithRSA',
  '1.2.840.113549.1.1.13': 'sha512WithRSA', '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1', '1.2.840.10045.4.3.1': 'ecdsa-with-SHA224',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256', '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512', '1.2.840.10040.4.3': 'dsa-with-SHA1',
  '2.16.840.1.101.3.4.3.2': 'dsa-with-SHA256', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448',
  '1.2.643.2.2.3': 'GOST R 34.11-94 with 34.10-2001', '1.2.156.10197.1.501': 'SM2-with-SM3',
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
};
const KEY_OIDS = {
  '1.2.840.113549.1.1.1': 'RSA', '1.2.840.113549.1.1.10': 'RSA-PSS', '1.2.840.10045.2.1': 'EC',
  '1.2.840.10040.4.1': 'DSA', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448',
  '1.3.101.110': 'X25519', '1.3.101.111': 'X448', '1.2.840.10046.2.1': 'DH',
};
const CURVE_OIDS = {
  '1.2.840.10045.3.1.7': ['P-256', 256], '1.3.132.0.34': ['P-384', 384], '1.3.132.0.35': ['P-521', 521],
  '1.3.132.0.10': ['secp256k1', 256], '1.2.840.10045.3.1.1': ['P-192', 192], '1.3.132.0.33': ['P-224', 224],
  '1.3.36.3.3.2.8.1.1.7': ['brainpoolP256r1', 256], '1.3.36.3.3.2.8.1.1.11': ['brainpoolP384r1', 384],
  '1.3.36.3.3.2.8.1.1.13': ['brainpoolP512r1', 512], '1.2.156.10197.1.301': ['SM2', 256],
};

function parseName(node) {
  const parts = [];
  for (const rdn of children(node)) {
    for (const atv of children(rdn)) {
      const [oid, val] = children(atv);
      parts.push([NAME_OIDS[decodeOID(oid.value)] || decodeOID(oid.value), decodeString(val)]);
    }
  }
  return { parts, text: parts.map(([k, v]) => `${k}=${v}`).join(', '),
    CN: (parts.find(([k]) => k === 'CN') || [])[1] || null };
}

function parseSPKI(node) {
  const [alg, bits] = children(node);
  const algKids = children(alg);
  const oid = decodeOID(algKids[0].value);
  const type = KEY_OIDS[oid] || oid;
  const key = { type, bits: 0 };
  const keyBytes = bits.value.subarray(1); // skip unused-bits byte
  try {
    if (type === 'RSA' || type === 'RSA-PSS') {
      const seq = readTLV(keyBytes, 0);
      const [mod, exp] = children(seq);
      key.bits = bitLength(mod.value);
      key.exponent = exp.value.length <= 6 ? parseInt(exp.value.toString('hex'), 16) : null;
    } else if (type === 'EC') {
      const curve = CURVE_OIDS[decodeOID(algKids[1].value)];
      key.curve = curve ? curve[0] : decodeOID(algKids[1].value);
      key.bits = curve ? curve[1] : (keyBytes.length - 1) * 4;
    } else if (type === 'DSA' || type === 'DH') {
      const params = children(algKids[1]);
      key.bits = bitLength(params[0].value);
    } else if (type === 'Ed25519' || type === 'X25519') key.bits = 256;
    else if (type === 'Ed448' || type === 'X448') key.bits = 448;
  } catch { /* leave bits 0 */ }
  return key;
}

function parseExtensions(node, cert) {
  for (const ext of children(children(node)[0])) {
    const kids = children(ext);
    const oid = decodeOID(kids[0].value);
    const valNode = kids[kids.length - 1];
    try {
      if (oid === '2.5.29.17') {
        cert.san = [];
        for (const gn of children(readTLV(valNode.value, 0))) {
          if (gn.tag === 0x82) cert.san.push(`DNS:${gn.value.toString('latin1')}`);
          else if (gn.tag === 0x87) {
            const ip = gn.value.length === 4 ? [...gn.value].join('.')
              : gn.value.toString('hex').match(/.{4}/g).join(':');
            cert.san.push(`IP:${ip}`);
          } else if (gn.tag === 0x81) cert.san.push(`email:${gn.value.toString('latin1')}`);
          else if (gn.tag === 0x86) cert.san.push(`URI:${gn.value.toString('latin1')}`);
        }
      } else if (oid === '2.5.29.19') {
        const seq = children(readTLV(valNode.value, 0));
        cert.isCA = seq.length > 0 && seq[0].tag === 0x01 && seq[0].value[0] !== 0;
      } else if (oid === '1.3.6.1.4.1.11129.2.4.2') {
        cert.embeddedSCTs = true;
      } else if (oid === '1.3.6.1.5.5.7.1.24') {
        cert.mustStaple = true;
      } else if (oid === '2.5.29.37') {
        const map = { '1.3.6.1.5.5.7.3.1': 'serverAuth', '1.3.6.1.5.5.7.3.2': 'clientAuth' };
        cert.eku = children(readTLV(valNode.value, 0)).map((o) => map[decodeOID(o.value)] || decodeOID(o.value));
      }
    } catch { /* skip malformed extension */ }
  }
}

function parseCertificate(der) {
  const cert = { fingerprintSHA256: crypto.createHash('sha256').update(der).digest('hex') };
  try {
    const top = children(readTLV(der, 0));
    const tbs = children(top[0]);
    let i = 0;
    cert.version = 1;
    if (tbs[0].tag === 0xa0) { cert.version = children(tbs[0])[0].value[0] + 1; i++; }
    cert.serial = tbs[i++].value.toString('hex');
    i++; // inner signature alg
    cert.issuer = parseName(tbs[i++]);
    const [nb, na] = children(tbs[i++]);
    cert.notBefore = decodeTime(nb); cert.notAfter = decodeTime(na);
    cert.subject = parseName(tbs[i++]);
    cert.key = parseSPKI(tbs[i++]);
    for (; i < tbs.length; i++) if (tbs[i].tag === 0xa3) parseExtensions(tbs[i], cert);
    const sigOid = decodeOID(children(top[1])[0].value);
    cert.signatureAlgorithm = SIG_OIDS[sigOid] || sigOid;
    cert.selfSigned = cert.issuer.text === cert.subject.text;
  } catch (e) { cert.parseError = e.message; }
  return cert;
}

function hostMatches(cert, host) {
  if (!host || !cert) return null;
  host = host.toLowerCase();
  const isIP = /^[\d.]+$/.test(host) || host.includes(':');
  const names = (cert.san || []).filter((s) => s.startsWith(isIP ? 'IP:' : 'DNS:')).map((s) => s.slice(s.indexOf(':') + 1).toLowerCase());
  if (!names.length && !isIP && cert.subject && cert.subject.CN) names.push(cert.subject.CN.toLowerCase());
  return names.some((n) => {
    if (n === host) return true;
    if (n.startsWith('*.')) {
      const rest = n.slice(2);
      const dot = host.indexOf('.');
      return dot > 0 && host.slice(dot + 1) === rest;
    }
    return false;
  });
}

module.exports = { parseCertificate, hostMatches };
