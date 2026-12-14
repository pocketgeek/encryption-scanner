'use strict';
// Wire-level constants for SSL 2.0 through TLS 1.3. Everything here is plain data;
// no protocol handling is delegated to Node's tls module or OpenSSL.

const PROTOCOLS = {
  SSLv2:   { id: 'SSLv2',   name: 'SSL 2.0', version: 0x0002 },
  SSLv3:   { id: 'SSLv3',   name: 'SSL 3.0', version: 0x0300 },
  'TLS1.0': { id: 'TLS1.0', name: 'TLS 1.0', version: 0x0301 },
  'TLS1.1': { id: 'TLS1.1', name: 'TLS 1.1', version: 0x0302 },
  'TLS1.2': { id: 'TLS1.2', name: 'TLS 1.2', version: 0x0303 },
  'TLS1.3': { id: 'TLS1.3', name: 'TLS 1.3', version: 0x0304 },
};
const PROTOCOL_ORDER = ['SSLv2', 'SSLv3', 'TLS1.0', 'TLS1.1', 'TLS1.2', 'TLS1.3'];

function versionName(v) {
  for (const p of Object.values(PROTOCOLS)) if (p.version === v) return p.id;
  if ((v & 0xff00) === 0x7f00) return `TLS1.3-draft${v & 0xff}`;
  return `0x${v.toString(16).padStart(4, '0')}`;
}

const CONTENT = { CHANGE_CIPHER_SPEC: 20, ALERT: 21, HANDSHAKE: 22, APPLICATION_DATA: 23, HEARTBEAT: 24 };

const HS = {
  HELLO_REQUEST: 0, CLIENT_HELLO: 1, SERVER_HELLO: 2, NEW_SESSION_TICKET: 4,
  END_OF_EARLY_DATA: 5, ENCRYPTED_EXTENSIONS: 8, CERTIFICATE: 11, SERVER_KEY_EXCHANGE: 12,
  CERTIFICATE_REQUEST: 13, SERVER_HELLO_DONE: 14, CERTIFICATE_VERIFY: 15,
  CLIENT_KEY_EXCHANGE: 16, FINISHED: 20, CERTIFICATE_STATUS: 22,
};

const ALERTS = {
  0: 'close_notify', 10: 'unexpected_message', 20: 'bad_record_mac', 21: 'decryption_failed',
  22: 'record_overflow', 30: 'decompression_failure', 40: 'handshake_failure',
  41: 'no_certificate', 42: 'bad_certificate', 43: 'unsupported_certificate',
  44: 'certificate_revoked', 45: 'certificate_expired', 46: 'certificate_unknown',
  47: 'illegal_parameter', 48: 'unknown_ca', 49: 'access_denied', 50: 'decode_error',
  51: 'decrypt_error', 60: 'export_restriction', 70: 'protocol_version',
  71: 'insufficient_security', 80: 'internal_error', 86: 'inappropriate_fallback',
  90: 'user_canceled', 100: 'no_renegotiation', 109: 'missing_extension',
  110: 'unsupported_extension', 111: 'certificate_unobtainable', 112: 'unrecognized_name',
  113: 'bad_certificate_status_response', 114: 'bad_certificate_hash_value',
  115: 'unknown_psk_identity', 116: 'certificate_required', 120: 'no_application_protocol',
};

const EXT = {
  SERVER_NAME: 0, MAX_FRAGMENT_LENGTH: 1, STATUS_REQUEST: 5, SUPPORTED_GROUPS: 10,
  EC_POINT_FORMATS: 11, SIGNATURE_ALGORITHMS: 13, HEARTBEAT: 15, ALPN: 16,
  SCT: 18, PADDING: 21, ENCRYPT_THEN_MAC: 22, EXTENDED_MASTER_SECRET: 23,
  COMPRESS_CERTIFICATE: 27, RECORD_SIZE_LIMIT: 28, SESSION_TICKET: 35,
  PRE_SHARED_KEY: 41, EARLY_DATA: 42, SUPPORTED_VERSIONS: 43, COOKIE: 44,
  PSK_KEY_EXCHANGE_MODES: 45, SIGNATURE_ALGORITHMS_CERT: 50, KEY_SHARE: 51,
  RENEGOTIATION_INFO: 0xff01,
};

const EXT_NAMES = Object.fromEntries(Object.entries(EXT).map(([k, v]) => [v, k.toLowerCase()]));

// Named groups (curves + finite-field + hybrid PQ). Values from the IANA registry.
const GROUPS = {
  1: 'sect163k1', 2: 'sect163r1', 3: 'sect163r2', 4: 'sect193r1', 5: 'sect193r2',
  6: 'sect233k1', 7: 'sect233r1', 8: 'sect239k1', 9: 'sect283k1', 10: 'sect283r1',
  11: 'sect409k1', 12: 'sect409r1', 13: 'sect571k1', 14: 'sect571r1', 15: 'secp160k1',
  16: 'secp160r1', 17: 'secp160r2', 18: 'secp192k1', 19: 'secp192r1', 20: 'secp224k1',
  21: 'secp224r1', 22: 'secp256k1', 23: 'secp256r1', 24: 'secp384r1', 25: 'secp521r1',
  26: 'brainpoolP256r1', 27: 'brainpoolP384r1', 28: 'brainpoolP512r1',
  29: 'x25519', 30: 'x448', 31: 'brainpoolP256r1tls13', 32: 'brainpoolP384r1tls13',
  33: 'brainpoolP512r1tls13', 34: 'GC256A', 35: 'GC256B', 36: 'GC256C', 37: 'GC256D',
  38: 'GC512A', 39: 'GC512B', 40: 'GC512C', 41: 'curveSM2',
  256: 'ffdhe2048', 257: 'ffdhe3072', 258: 'ffdhe4096', 259: 'ffdhe6144', 260: 'ffdhe8192',
  512: 'MLKEM512', 513: 'MLKEM768', 514: 'MLKEM1024',
  4587: 'SecP256r1MLKEM768', 4588: 'X25519MLKEM768', 4589: 'SecP384r1MLKEM1024',
  25497: 'X25519Kyber768Draft00', 25498: 'SecP256r1Kyber768Draft00',
  0xff01: 'arbitrary_explicit_prime_curves', 0xff02: 'arbitrary_explicit_char2_curves',
};
// Approximate symmetric-equivalent security bits, used for grading key exchange.
const GROUP_BITS = {
  1: 80, 2: 80, 3: 80, 4: 96, 5: 96, 6: 112, 7: 112, 8: 112, 9: 128, 10: 128, 11: 192,
  12: 192, 13: 256, 14: 256, 15: 80, 16: 80, 17: 80, 18: 96, 19: 96, 20: 112, 21: 112,
  22: 128, 23: 128, 24: 192, 25: 256, 26: 128, 27: 192, 28: 256, 29: 128, 30: 224,
  31: 128, 32: 192, 33: 256, 41: 128, 256: 112, 257: 128, 258: 152, 259: 176, 260: 192,
  512: 128, 513: 192, 514: 256, 4587: 192, 4588: 192, 4589: 256, 25497: 192, 25498: 192,
};

// Signature algorithms (TLS 1.2 SignatureAndHashAlgorithm + TLS 1.3 SignatureScheme).
const SIGALGS = {
  0x0101: 'rsa_md5', 0x0102: 'dsa_md5', 0x0103: 'ecdsa_md5',
  0x0201: 'rsa_pkcs1_sha1', 0x0202: 'dsa_sha1', 0x0203: 'ecdsa_sha1',
  0x0301: 'rsa_sha224', 0x0302: 'dsa_sha224', 0x0303: 'ecdsa_sha224',
  0x0401: 'rsa_pkcs1_sha256', 0x0402: 'dsa_sha256', 0x0403: 'ecdsa_secp256r1_sha256',
  0x0501: 'rsa_pkcs1_sha384', 0x0502: 'dsa_sha384', 0x0503: 'ecdsa_secp384r1_sha384',
  0x0601: 'rsa_pkcs1_sha512', 0x0602: 'dsa_sha512', 0x0603: 'ecdsa_secp521r1_sha512',
  0x0804: 'rsa_pss_rsae_sha256', 0x0805: 'rsa_pss_rsae_sha384', 0x0806: 'rsa_pss_rsae_sha512',
  0x0807: 'ed25519', 0x0808: 'ed448',
  0x0809: 'rsa_pss_pss_sha256', 0x080a: 'rsa_pss_pss_sha384', 0x080b: 'rsa_pss_pss_sha512',
  0x081a: 'ecdsa_brainpoolP256r1tls13_sha256', 0x081b: 'ecdsa_brainpoolP384r1tls13_sha384',
  0x081c: 'ecdsa_brainpoolP512r1tls13_sha512',
  0x0904: 'mldsa44', 0x0905: 'mldsa65', 0x0906: 'mldsa87',
};

const COMPRESSION = { 0: 'null', 1: 'DEFLATE', 64: 'LZS' };

// RFC 8446 4.1.3: ServerHello.random of a HelloRetryRequest.
const HRR_RANDOM = Buffer.from(
  'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c', 'hex');

module.exports = {
  PROTOCOLS, PROTOCOL_ORDER, versionName, CONTENT, HS, ALERTS, EXT, EXT_NAMES,
  GROUPS, GROUP_BITS, SIGALGS, COMPRESSION, HRR_RANDOM,
};
