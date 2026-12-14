'use strict';
// SSH algorithm ratings: strong | acceptable | weak | insecure, with reasons.
// Unknown names are rated 'unknown' and listed as-is.

const R = (strength, ...reasons) => ({ strength, reasons });

const KEX = {
  'curve25519-sha256': R('strong'), 'curve25519-sha256@libssh.org': R('strong'),
  'curve448-sha512': R('strong'),
  'sntrup761x25519-sha512@openssh.com': R('strong', 'post-quantum hybrid'), 'sntrup761x25519-sha512': R('strong', 'post-quantum hybrid'),
  'mlkem768x25519-sha256': R('strong', 'post-quantum hybrid'), 'mlkem768nistp256-sha256': R('strong', 'post-quantum hybrid'),
  'mlkem1024nistp384-sha384': R('strong', 'post-quantum hybrid'),
  'diffie-hellman-group16-sha512': R('strong'), 'diffie-hellman-group18-sha512': R('strong'),
  'diffie-hellman-group17-sha512': R('strong'), 'diffie-hellman-group15-sha512': R('strong'),
  'diffie-hellman-group-exchange-sha256': R('acceptable', 'strength depends on the modulus the server picks'),
  'ecdh-sha2-nistp256': R('acceptable', 'NIST P-curve'), 'ecdh-sha2-nistp384': R('acceptable', 'NIST P-curve'),
  'ecdh-sha2-nistp521': R('acceptable', 'NIST P-curve'),
  'diffie-hellman-group14-sha256': R('acceptable', '2048-bit modulus'),
  'diffie-hellman-group14-sha1': R('weak', 'SHA-1 exchange hash'),
  'diffie-hellman-group-exchange-sha1': R('weak', 'SHA-1 exchange hash'),
  'diffie-hellman-group1-sha1': R('insecure', '1024-bit Oakley group 2 (Logjam)', 'SHA-1'),
  'rsa1024-sha1': R('insecure', '1024-bit RSA key exchange', 'SHA-1'),
  'rsa2048-sha256': R('acceptable', 'no forward secrecy'),
};
const KEX_PREFIX = [
  [/^gss-.*-sha1-/, R('weak', 'GSSAPI with SHA-1')], [/^gss-group1-sha1-/, R('insecure', 'GSSAPI 1024-bit group')],
  [/^gss-(curve25519|group14-sha256|group16|nistp256)/, R('acceptable', 'GSSAPI key exchange')],
];
// Pseudo-algorithms that signal features, not real key exchanges.
const KEX_SIGNALS = new Set(['ext-info-s', 'ext-info-c', 'kex-strict-s-v00@openssh.com', 'kex-strict-c-v00@openssh.com', 'kex-strict-s', 'kex-strict-c']);

const HOSTKEY = {
  'ssh-ed25519': R('strong'), 'ssh-ed448': R('strong'), 'sk-ssh-ed25519@openssh.com': R('strong', 'FIDO-backed key'),
  'rsa-sha2-512': R('strong', 'strength depends on RSA key size'), 'rsa-sha2-256': R('strong', 'strength depends on RSA key size'),
  'ecdsa-sha2-nistp256': R('acceptable', 'NIST P-curve'), 'ecdsa-sha2-nistp384': R('acceptable', 'NIST P-curve'),
  'ecdsa-sha2-nistp521': R('acceptable', 'NIST P-curve'), 'sk-ecdsa-sha2-nistp256@openssh.com': R('acceptable', 'NIST P-curve'),
  'ssh-rsa': R('weak', 'SHA-1 signatures'),
  'ssh-dss': R('insecure', 'DSA limited to 1024 bits', 'SHA-1'), 'x509v3-sign-dss': R('insecure', 'DSA'),
  'x509v3-sign-rsa': R('weak', 'SHA-1 signatures'), 'null': R('insecure', 'no host authentication'),
};

const CIPHER = {
  'chacha20-poly1305@openssh.com': R('strong'), 'aes256-gcm@openssh.com': R('strong'), 'aes128-gcm@openssh.com': R('strong'),
  'aes256-gcm': R('strong'), 'aes128-gcm': R('strong'),
  'aes256-ctr': R('strong'), 'aes192-ctr': R('strong'), 'aes128-ctr': R('strong'),
  'camellia256-ctr': R('acceptable'), 'camellia128-ctr': R('acceptable'), 'twofish256-ctr': R('acceptable'),
  'aes256-cbc': R('weak', 'CBC mode (plaintext recovery attacks)'), 'aes192-cbc': R('weak', 'CBC mode'), 'aes128-cbc': R('weak', 'CBC mode'),
  'rijndael-cbc@lysator.liu.se': R('weak', 'CBC mode'), 'twofish-cbc': R('weak', 'CBC mode'), 'twofish128-cbc': R('weak', 'CBC mode'),
  'twofish256-cbc': R('weak', 'CBC mode'), 'serpent256-cbc': R('weak', 'CBC mode'), 'serpent128-cbc': R('weak', 'CBC mode'),
  'camellia256-cbc': R('weak', 'CBC mode'), 'camellia128-cbc': R('weak', 'CBC mode'),
  '3des-cbc': R('weak', '64-bit block (SWEET32)', 'CBC mode'), '3des-ctr': R('weak', '64-bit block (SWEET32)'),
  'blowfish-cbc': R('weak', '64-bit block', 'CBC mode'), 'blowfish-ctr': R('weak', '64-bit block'),
  'cast128-cbc': R('weak', '64-bit block', 'CBC mode'), 'idea-cbc': R('weak', '64-bit block'),
  'arcfour': R('insecure', 'RC4'), 'arcfour128': R('insecure', 'RC4'), 'arcfour256': R('insecure', 'RC4'),
  'des-cbc': R('insecure', 'single DES'), 'des-cbc@ssh.com': R('insecure', 'single DES'), 'none': R('insecure', 'no encryption'),
};

const MAC = {
  'hmac-sha2-256-etm@openssh.com': R('strong'), 'hmac-sha2-512-etm@openssh.com': R('strong'), 'umac-128-etm@openssh.com': R('strong'),
  'hmac-sha2-256': R('acceptable', 'encrypt-and-MAC'), 'hmac-sha2-512': R('acceptable', 'encrypt-and-MAC'),
  'umac-128@openssh.com': R('acceptable', 'encrypt-and-MAC'),
  'hmac-sha1-etm@openssh.com': R('weak', 'SHA-1'), 'hmac-sha1': R('weak', 'SHA-1', 'encrypt-and-MAC'),
  'umac-64-etm@openssh.com': R('weak', '64-bit tag'), 'umac-64@openssh.com': R('weak', '64-bit tag', 'encrypt-and-MAC'),
  'hmac-ripemd160': R('weak', 'RIPEMD-160'), 'hmac-ripemd160@openssh.com': R('weak', 'RIPEMD-160'),
  'hmac-ripemd160-etm@openssh.com': R('weak', 'RIPEMD-160'), 'hmac-sha2-256-96': R('weak', 'truncated'),
  'hmac-sha2-512-96': R('weak', 'truncated'),
  'hmac-sha1-96': R('insecure', 'SHA-1, truncated'), 'hmac-sha1-96-etm@openssh.com': R('insecure', 'SHA-1, truncated'),
  'hmac-md5': R('insecure', 'MD5'), 'hmac-md5-96': R('insecure', 'MD5'), 'hmac-md5-etm@openssh.com': R('insecure', 'MD5'),
  'hmac-md5-96-etm@openssh.com': R('insecure', 'MD5'), 'none': R('insecure', 'no integrity protection'),
};

const COMPRESSION = {
  none: R('strong'), 'zlib@openssh.com': R('strong', 'compression after authentication'),
  zlib: R('acceptable', 'compression before authentication'),
};

function rate(table, name, prefixes = []) {
  if (table[name]) return { name, ...table[name] };
  for (const [re, r] of prefixes) if (re.test(name)) return { name, ...r };
  // certificate host key types rate like their base key
  const base = name.replace(/-cert-v0[01]@openssh\.com$/, '');
  if (base !== name && table[base]) return { name, ...table[base], reasons: [...table[base].reasons, 'OpenSSH certificate'] };
  if (/^ssh-rsa-cert|rsa-sha2-(256|512)-cert/.test(name)) return { name, ...table['rsa-sha2-256'] };
  return { name, strength: 'unknown', reasons: ['not in rating table'] };
}

// Every algorithm we know, for the broad client KEXINIT.
const ALL = {
  kex: [...Object.keys(KEX)],
  hostkey: [...Object.keys(HOSTKEY).filter((n) => n !== 'null'),
    'ssh-ed25519-cert-v01@openssh.com', 'rsa-sha2-512-cert-v01@openssh.com', 'rsa-sha2-256-cert-v01@openssh.com',
    'ecdsa-sha2-nistp256-cert-v01@openssh.com', 'ecdsa-sha2-nistp384-cert-v01@openssh.com', 'ecdsa-sha2-nistp521-cert-v01@openssh.com',
    'ssh-rsa-cert-v01@openssh.com', 'ssh-dss-cert-v01@openssh.com'],
  cipher: Object.keys(CIPHER),
  mac: Object.keys(MAC),
  compression: ['none', 'zlib@openssh.com', 'zlib'],
};

module.exports = { KEX, KEX_PREFIX, KEX_SIGNALS, HOSTKEY, CIPHER, MAC, COMPRESSION, rate, ALL };
