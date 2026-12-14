'use strict';
// "Missing encryption" checks: services that are reachable without any encryption.
// Also HTTP -> HTTPS redirect and HSTS for web servers.
const https = require('https');
const { connect, IO } = require('./tls/conn');

// Service -> what is exposed when it runs without TLS
const PLAINTEXT = {
  telnet: ['critical', 'Telnet: remote login in plaintext', 'Usernames, passwords and the whole session are readable on the network. Use SSH.'],
  rlogin: ['critical', 'rlogin open: plaintext remote login', 'r-services send credentials in clear and trust source addresses. Disable; use SSH.'],
  rsh: ['critical', 'rsh open: plaintext remote shell', 'r-services send commands in clear and trust source addresses. Disable; use SSH.'],
  rexec: ['critical', 'rexec open: plaintext remote execution', 'rexec sends the password in clear text. Disable; use SSH.'],
  ftp: ['high', 'FTP without TLS (no AUTH TLS)', 'Logins and files are sent in plaintext. Enable explicit FTPS (AUTH TLS) or move to SFTP.'],
  smtp: ['medium', 'SMTP without STARTTLS', 'Mail and any SMTP AUTH credentials are sent in plaintext; other servers cannot encrypt mail to this host.'],
  imap: ['high', 'IMAP without STARTTLS', 'Mailbox passwords and mail are sent in plaintext. Enable STARTTLS or use IMAPS (993).'],
  pop3: ['high', 'POP3 without STARTTLS (STLS)', 'Mailbox passwords and mail are sent in plaintext. Enable STLS or use POP3S (995).'],
  ldap: ['high', 'LDAP without StartTLS', 'Directory binds (passwords) and queries travel in plaintext. Enable StartTLS / LDAPS and require it.'],
  xmpp: ['medium', 'XMPP without STARTTLS', 'Chat traffic and logins in plaintext.'],
  nntp: ['low', 'NNTP without STARTTLS', 'News reader logins in plaintext.'],
  sieve: ['medium', 'ManageSieve without STARTTLS', 'Mail filter management logins in plaintext.'],
  postgres: ['high', 'PostgreSQL does not offer SSL', 'Database passwords (unless SCRAM) and all query data in plaintext.'],
  mysql: ['high', 'MySQL/MariaDB does not offer SSL', 'Query data in plaintext; older auth plugins leak password hashes.'],
  redis: ['high', 'Redis without TLS', 'Commands, data and AUTH passwords in plaintext.'],
  mongodb: ['high', 'MongoDB without TLS', 'Queries, data and SCRAM exchanges in plaintext.'],
  'syslog-tls': ['medium', 'Syslog-TLS port without TLS', 'Log records (often sensitive) in plaintext.'],
  'vmware-authd': ['high', 'VMware authd without SSL', 'The ESXi authentication daemon (console, NFC file copies) accepts logins in plaintext. Require SSL.'],
  slp: ['high', 'SLP (Service Location Protocol) exposed', 'Unauthenticated plaintext service discovery. On VMware ESXi it was the entry point for the ESXiArgs ransomware (CVE-2021-21974, CVE-2020-3992); disable slpd unless it is needed.'],
  wbem: ['medium', 'CIM/WBEM over plain HTTP', 'Hardware management (CIM-XML) requests and credentials in plaintext. Use 5989 (HTTPS) and disable 5988.'],
  http: null, // handled by checkHTTP
};

const PORT_SERVICE = { 23: 'telnet', 513: 'rlogin', 514: 'rsh', 512: 'rexec', 6379: 'redis',
  80: 'http', 8080: 'http', 8000: 'http', 8008: 'http', 8888: 'http', 81: 'http', 9200: 'http', 27017: 'mongodb',
  427: 'slp', 5988: 'wbem' };

/** Identify a plaintext service from its port, hint and first bytes. */
function identify(port, known, bannerBuf) {
  const b = bannerBuf ? bannerBuf.toString('latin1') : '';
  if (bannerBuf && bannerBuf[0] === 0xff && bannerBuf.length >= 3 && bannerBuf[1] >= 0xfb) return 'telnet'; // IAC WILL/WONT/DO/DONT
  if (/^HTTP\/1\.[01] \d{3}/.test(b)) return 'http';
  if (/^-NOAUTH|^-ERR .*(unknown command|wrong number)|^\+PONG/i.test(b)) return 'redis';
  if (/^220 VMware Authentication Daemon/i.test(b)) return 'vmware-authd';
  if (known && (known in PLAINTEXT)) return known;
  if (PORT_SERVICE[port]) return PORT_SERVICE[port];
  if (/login:\s*$|username:\s*$/i.test(b)) return 'telnet';
  return null;
}

/** Findings for an open port that offered no encryption. */
function plaintextFindings(service) {
  const p = PLAINTEXT[service];
  if (!p) return [];
  return [{ severity: p[0], category: 'plaintext', title: p[1], detail: p[2] }];
}

/** Plain HTTP: does it redirect to HTTPS? */
async function checkHTTP(target) {
  const out = { status: null, location: null, redirectsToHttps: false, server: null };
  let io;
  try {
    const sock = await connect(target.ip || target.host, target.port, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats);
    io = new IO(sock, target.readTimeout || 6000);
    const hostHdr = target.hostIsName ? target.host : (target.ip || target.host).includes(':') ? `[${target.ip || target.host}]` : (target.ip || target.host);
    io.write(`GET / HTTP/1.1\r\nHost: ${hostHdr}${target.port === 80 ? '' : `:${target.port}`}\r\nUser-Agent: encryption-scanner\r\nConnection: close\r\n\r\n`);
    const r = await io.read((d) => d.includes('\r\n\r\n'), target.readTimeout || 6000);
    const head = r.data.toString('latin1').split('\r\n\r\n')[0];
    const m = head.match(/^HTTP\/\d\.\d (\d{3})/);
    if (!m) return { ...out, error: 'not an HTTP response' };
    out.status = Number(m[1]);
    out.location = (head.match(/\r\nlocation:\s*([^\r\n]+)/i) || [])[1] || null;
    out.server = (head.match(/\r\nserver:\s*([^\r\n]+)/i) || [])[1] || null;
    out.redirectsToHttps = out.status >= 300 && out.status < 400 && /^https:\/\//i.test(out.location || '');
    return out;
  } catch (e) { return { ...out, error: e.message }; } finally { if (io) io.close(); }
}

function httpFindings(h) {
  if (!h || h.status == null) return [];
  if (h.redirectsToHttps) return [{ severity: 'info', category: 'plaintext', title: 'HTTP redirects to HTTPS', detail: `${h.status} → ${h.location}` }];
  return [{ severity: 'medium', category: 'plaintext', title: 'Plain HTTP served without redirect to HTTPS',
    detail: `GET / returned ${h.status}${h.location ? ` → ${h.location}` : ''}. Content and any logins can be read or altered in transit.` }];
}

/**
 * HTTPS: fetch the response headers to read Strict-Transport-Security.
 * Uses Node's TLS here only to read an HTTP header (cipher analysis is done by the scanner's own TLS code).
 */
function checkHSTS(target) {
  return new Promise((resolve) => {
    const servername = target.sni || (target.hostIsName ? target.host : undefined);
    const req = https.request({
      host: target.ip || target.host, port: target.port, path: '/', method: 'GET', servername,
      headers: { Host: servername || target.ip || target.host, 'User-Agent': 'encryption-scanner' },
      rejectUnauthorized: false, timeout: target.readTimeout || 6000, ciphers: 'ALL:@SECLEVEL=0', minVersion: 'TLSv1', agent: false,
    }, (res) => {
      const hsts = res.headers['strict-transport-security'] || null;
      const maxAge = hsts ? Number((hsts.match(/max-age\s*=\s*"?(\d+)/i) || [])[1] ?? NaN) : null;
      resolve({ status: res.statusCode, hsts, maxAge, includeSubDomains: !!hsts && /includesubdomains/i.test(hsts), preload: !!hsts && /preload/i.test(hsts) });
      res.destroy();
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e) => resolve({ error: e.message }));
    req.end();
  });
}

function hstsFindings(h) {
  if (!h || h.error || h.status == null) return [];
  if (!h.hsts) return [{ severity: 'low', category: 'feature', title: 'No HSTS header', detail: 'Browsers may be downgraded to plain HTTP (SSL stripping). Send Strict-Transport-Security.' }];
  if (!(h.maxAge >= 15552000)) return [{ severity: 'low', category: 'feature', title: `HSTS max-age is short (${h.maxAge}s)`, detail: 'Use at least 180 days (15552000), ideally a year.' }];
  return [];
}

module.exports = { identify, plaintextFindings, checkHTTP, httpFindings, checkHSTS, hstsFindings, PORT_SERVICE, PLAINTEXT };
