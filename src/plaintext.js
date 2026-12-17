'use strict';
// "Missing encryption" checks: services that are reachable without any encryption.
// Also HTTP -> HTTPS redirect and HSTS for web servers.
const https = require('https');
const zlib = require('zlib');
const { connect, IO } = require('./tls/conn');
const { hubOfPage } = require('./hubs');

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
  // Storage and management services of NAS systems. Named only when a probe confirms them (plainprobes.js).
  rsync: ['high', 'rsync daemon without encryption', 'Files are sent in plaintext, and module passwords are protected only by a weak challenge hash that can be cracked offline. Run rsync over SSH instead.'],
  nfs: ['high', 'NFS without transport encryption', 'File contents travel in plaintext, and with the usual AUTH_SYS security the server trusts whatever user ID the client claims. Keep NFS on a trusted storage network, or require Kerberos privacy (krb5p) or RPC-with-TLS on every export.'],
  rpcbind: ['low', 'RPC portmapper (rpcbind) reachable', 'Tells anyone which RPC services the host runs (NFS, mountd, lock manager) and on which ports. Reachable from the internet it is also abused for amplification attacks. Limit it to the hosts that mount shares.'],
  iscsi: ['high', 'iSCSI without encryption', 'Whole disk volumes travel in plaintext; iSCSI has no encryption of its own, and CHAP logins can be cracked offline. Keep iSCSI on an isolated storage network or inside IPsec.'],
  afp: ['high', 'AFP (Apple Filing Protocol) without encryption', 'File contents are sent in plaintext; only the login is protected, and weakly. AFP is deprecated: use SMB 3 with encryption.'],
  nut: ['medium', 'Network UPS Tools without TLS', 'UPS status is readable by anyone, and monitoring logins are sent in plaintext; a login can order a shutdown. Limit the UPS server to the hosts that need it, or configure a certificate for STARTTLS.'],
  apcupsd: ['low', 'apcupsd status server reachable', 'UPS model, serial number, load and event history are readable by anyone, in plaintext and without a login. Limit it to the hosts that need it.'],
  libvirt: ['high', 'libvirt over plain TCP', 'Hypervisor management (virtual machines, their disks and consoles) without transport encryption. Use the TLS port (16514) or SSH.'],
  // IP cameras and video recorders, named only when a probe confirms them (plainprobes.js)
  rtsp: ['high', 'RTSP without encryption', 'Video and audio are sent unencrypted, and the login can be captured: read directly with Basic authentication, cracked offline with Digest. Use RTSP over TLS (RTSPS/SRTP) where the camera supports it, and keep cameras on a network of their own.'],
  rtmp: ['high', 'RTMP without encryption', 'The video stream and its stream key or login travel in plaintext. Use RTMPS.'],
  dahua: ['high', 'Dahua private protocol without encryption', 'The port the vendor\'s apps and recorders use (Dahua, Amcrest and other rebrands): video is unencrypted, the login is protected only by a weak hash, and the port has a long history of authentication-bypass flaws. Keep it off untrusted networks and the firmware current.'],
  dhip: ['high', 'Dahua DHIP without encryption', 'Device management of Dahua and Amcrest cameras in plain JSON: settings and commands are readable on the network, and the login is protected only by an MD5 challenge that can be cracked offline. Keep it off untrusted networks.'],
  reolink: ['medium', 'Reolink private protocol without TLS', 'The port the Reolink app and recorders use has an encryption of its own instead of TLS: the camera does not prove its identity, and the key comes from the password and a nonce that is sent readable, so a captured login can be cracked offline. Keep it off untrusted networks and use a long password.'],
  // Corporate networks: brokers, caches, databases, SAP, Windows management and network gear, named only when a probe confirms them (corpprobes.js)
  amqp: ['high', 'AMQP broker without TLS', 'Messages are sent in plaintext, and so are the passwords of PLAIN and AMQPLAIN logins. Use AMQPS (5671).'],
  kafka: ['high', 'Kafka without TLS', 'Messages are sent in plaintext. Use an SSL or SASL_SSL listener.'],
  mqtt: ['high', 'MQTT without TLS', 'Messages, and the username and password of every client, are sent in plaintext. Use MQTT over TLS (8883).'],
  memcached: ['high', 'Memcached without TLS', 'Cached data, often sessions and query results, is sent in plaintext.'],
  zookeeper: ['high', 'ZooKeeper without TLS', 'Configuration data and digest logins are sent in plaintext, and by default clients need no login. Use the secure client port, and limit this one to the cluster.'],
  cassandra: ['high', 'Cassandra without TLS', 'Queries, data and passwords are sent in plaintext. Enable client_encryption_options.'],
  oracle: ['medium', 'Oracle listener without TLS', 'Queries and data are readable on the network unless the server requires Oracle\'s native network encryption (SQLNET.ENCRYPTION_SERVER=REQUIRED), which cannot be seen from outside. Require it, or use TCPS.'],
  sap: ['medium', 'SAP protocol without TLS', 'SAP GUI (DIAG) and RFC only compress their traffic, passwords included, unless Secure Network Communications (SNC) is in use, which cannot be seen from outside. Require SNC.'],
  db2: ['medium', 'Db2 without TLS', 'Queries and data, and with the default SERVER authentication also passwords, are readable on the network, unless the server encrypts them itself, which cannot be seen from outside. Use the TLS port.'],
  winrm: ['low', 'WinRM over HTTP', 'Messages are encrypted with the Kerberos or NTLM session key, but the server does not prove its identity with a certificate, and NTLM logins can be captured or relayed. Use HTTPS (5986), or allow Kerberos only.'],
  smartinstall: ['critical', 'Cisco Smart Install client reachable', 'The protocol has no login: anyone who can reach the port can read and replace the switch\'s configuration, replace its software, and on unpatched versions run code (CVE-2018-0171). It is widely attacked. Switch it off with "no vstack".'],
  tacacs: ['medium', 'TACACS+ without TLS', 'Administrators\' logins are only obfuscated with MD5 and a shared secret, which can be cracked offline from captured traffic. Keep it on a management network, and use a long random secret.'],
  socks: ['medium', 'SOCKS proxy without encryption', 'SOCKS has no encryption of its own: the username and password of a login are sent in plaintext, and so is which addresses are visited. Limit it to the hosts that need it, or reach it through SSH or a VPN.'],
  http: null, // handled by checkHTTP
};

const PORT_SERVICE = { 23: 'telnet', 513: 'rlogin', 514: 'rsh', 512: 'rexec', 6379: 'redis',
  80: 'http', 8080: 'http', 8000: 'http', 8008: 'http', 8888: 'http', 81: 'http', 9200: 'http', 27017: 'mongodb',
  427: 'slp', 5988: 'wbem',
  // NAS: Synology DSM (5000), WebDAV (5005) and Surveillance Station (9900) over HTTP; TrueNAS S3 API and console (9000, 9001)
  5000: 'http', 5005: 'http', 9900: 'http', 9000: 'http', 9001: 'http',
  873: 'rsync', 2049: 'nfs', 111: 'rpcbind', 3260: 'iscsi', 548: 'afp', 3493: 'nut', 3551: 'apcupsd', 16509: 'libvirt',
  // IP cameras: RTSP (554, alternates 8554 and 10554, UniFi Protect 7447), RTMP, the Dahua private protocol,
  // and ONVIF over HTTP where it is not on 80 or 8000 (TP-Link Tapo 2020, generic firmware 8899)
  554: 'rtsp', 8554: 'rtsp', 10554: 'rtsp', 7447: 'rtsp', 1935: 'rtmp', 37777: 'dahua', 2020: 'http', 8899: 'http',
  // Corporate networks. The TLS ports of these protocols are listed too: without TLS there, the plain protocol is asked for
  6380: 'redis', 5672: 'amqp', 5671: 'amqp', 9092: 'kafka', 9093: 'kafka', 9094: 'kafka', 1883: 'mqtt', 8883: 'mqtt', 11211: 'memcached', 2181: 'zookeeper',
  9042: 'cassandra', 9142: 'cassandra', 1521: 'oracle', 2484: 'oracle', 3200: 'sap', 3299: 'sap', 3300: 'sap', 50000: 'db2', 5985: 'winrm', 4786: 'smartinstall', 49: 'tacacs', 1080: 'socks',
  36669: 'mqtt' }; // Hisense TVs

// Protocols that never share a port with their TLS form: asked for before a TLS hello is sent, and nothing else is sent when they answer
const ASK_FIRST = new Set(['sap', 'smartinstall', 'tacacs', 'oracle', 'db2', 'amqp', 'kafka', 'mqtt', 'memcached', 'socks']);

// What private protocols that cannot be confirmed usually have on a port: said in the note of an
// unrecognised port, never used as its name. Home control, solar and battery systems, the management
// controllers of servers, and NICE Uptivity (call recording) by its port tables; and syslog, whose receivers never answer.
const PORT_USE = { 514: 'a syslog receiver, or rsh (remote shell)', 51515: 'a JURA coffee machine', 6444: 'a Midea air conditioner or other appliance', 36669: 'the remote control of a Hisense TV', 6668: 'a Tuya smart device (protocol 3.4 or later)', 5020: 'the Control4 director', 5021: 'the Control4 director (TLS)',
  5033: 'an E3/DC home battery (RSCP)', 8899: 'a solar logger or inverter (Solarman, RCT Power, APsystems)', 10081: 'a Hoymiles solar gateway',
  623: 'virtual media of a server management controller (Supermicro)', 2068: 'the remote console of a server management controller (Cisco CIMC)', 3520: 'the remote console of a server management controller (Supermicro)',
  3900: 'the remote console of a server management controller (Lenovo, IBM)', 7578: 'the remote console of a server management controller (AMI)', 7582: 'the remote console of a server management controller (AMI, encrypted)',
  ...Object.fromEntries([5120, 5122, 5123].map((p) => [p, 'virtual media of a server management controller (AMI)'])), ...Object.fromEntries([5124, 5126, 5127].map((p) => [p, 'virtual media of a server management controller (AMI, encrypted)'])),
  16994: 'Intel AMT redirection (remote console and media)', 16995: 'Intel AMT redirection (TLS)', 17988: 'virtual media of HPE iLO', 17990: 'the remote console of HPE iLO',
  41794: 'Crestron control (CIP)', 41795: 'the Crestron console (CTP)', 41796: 'Crestron control (secure CIP)', 41797: 'the Crestron console (secure CTP)', 2007: 'NICE Uptivity On-Demand', 2013: 'NICE Uptivity CTI Core', 5620: 'the NICE Uptivity API server', 5621: 'the NICE Uptivity API server (events)',
  5630: 'NICE Uptivity live monitoring', 5633: 'NICE Uptivity screen recording', 5634: 'the NICE Uptivity desktop analytics script server', 5638: 'the NICE Uptivity logger service',
  5650: 'the NICE Uptivity web socket server (playback)', 6505: 'the NICE Uptivity service manager', 25002: 'NICE Uptivity speech analytics', 50817: 'the NICE Uptivity info broker' };

// Ports that cameras share with web servers: asked for this protocol when no HTTP answers
const SECOND_SERVICE = { 5000: 'dhip', 9000: 'reolink' };

/** Identify a plaintext service from its port, hint and first bytes. */
function identify(port, known, bannerBuf) {
  const b = bannerBuf ? bannerBuf.toString('latin1') : '';
  if (bannerBuf && bannerBuf[0] === 0xff && bannerBuf.length >= 3 && bannerBuf[1] >= 0xfb) return 'telnet'; // IAC WILL/WONT/DO/DONT
  if (/^HTTP\/1\.[01] \d{3}/.test(b)) return 'http';
  if (/^-NOAUTH|^-ERR .*(unknown command|wrong number)|^\+PONG/i.test(b)) return 'redis';
  if (/^220 VMware Authentication Daemon/i.test(b)) return 'vmware-authd';
  if (/^@RSYNCD: \d/.test(b)) return 'rsync'; // the daemon greets with its protocol version, on any port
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

const MAX_BODY = 256 * 1024;

/** One plain-HTTP GET (or POST of `post`: { type, body, headers }) on a new connection: { status, headers: {name: [values]}, body } or { error }. */
async function httpRequest(target, path, post) {
  let io;
  try {
    const sock = await connect(target.ip || target.host, target.port, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats);
    io = new IO(sock, target.readTimeout || 6000);
    const entity = post ? `Content-Type: ${post.type}\r\nContent-Length: ${Buffer.byteLength(post.body)}\r\n${Object.entries(post.headers || {}).map(([k, v]) => `${k}: ${v}\r\n`).join('')}` : '';
    io.write(Buffer.from(`${post ? 'POST' : 'GET'} ${path} HTTP/1.1\r\nHost: ${hostHeader(target)}\r\nUser-Agent: encryption-scanner\r\nAccept: ${post ? '*/*' : 'text/html,*/*'}\r\n${entity}Connection: close\r\n\r\n${post ? post.body : ''}`));
    // Stop at the end of the body when its length is known, instead of waiting for the close
    const complete = (d) => {
      const t = d.toString('latin1'); const i = t.indexOf('\r\n\r\n');
      if (i < 0) return d.length > MAX_BODY;
      const head = t.slice(0, i); const bodyLen = d.length - i - 4;
      if (/^HTTP\/\d\.\d (1\d\d|204|304)/.test(head)) return true;
      const cl = head.match(/\r\ncontent-length:\s*(\d+)/i);
      if (cl) return bodyLen >= Number(cl[1]) || bodyLen > MAX_BODY;
      if (/\r\ntransfer-encoding:\s*chunked/i.test(head) && /\r\n0\r\n\r\n$/.test(t)) return true;
      return /<\/html>|<\/(\w+:)?Envelope>\s*$/i.test(t.slice(i)) || bodyLen > MAX_BODY;
    };
    const r = await io.read(complete, target.readTimeout || 6000);
    const t = r.data.toString('latin1'); const i = t.indexOf('\r\n\r\n');
    const head = i < 0 ? t : t.slice(0, i);
    const m = head.match(/^HTTP\/\d\.\d (\d{3})/);
    if (!m) return { error: 'not an HTTP response' };
    const headers = {};
    for (const line of head.split('\r\n').slice(1)) {
      const k = line.indexOf(':'); if (k < 1) continue;
      const name = line.slice(0, k).trim().toLowerCase(); (headers[name] = headers[name] || []).push(line.slice(k + 1).trim());
    }
    const raw = i < 0 ? Buffer.alloc(0) : r.data.subarray(i + 4, i + 4 + MAX_BODY);
    const body = unzip(/chunked/i.test((headers['transfer-encoding'] || []).join()) ? dechunk(raw) : raw, headers['content-encoding']).toString('utf8');
    return { status: Number(m[1]), headers, body };
  } catch (e) { return { error: e.message }; } finally { if (io) io.close(); }
}

/** Small devices store their pages compressed, and send them so without being asked to. */
function unzip(b, encoding) {
  if (!/\bgzip\b/i.test((encoding || []).join())) return b;
  try { return zlib.gunzipSync(b, { finishFlush: zlib.constants.Z_SYNC_FLUSH, maxOutputLength: 4 * MAX_BODY }); } catch { return b; }
}

/** The content of a body sent with "Transfer-Encoding: chunked", as far as it was received. */
function dechunk(b) {
  const out = [];
  for (let o = 0; o < b.length;) {
    const eol = b.indexOf('\r\n', o); if (eol < 0) break;
    const size = parseInt(b.toString('latin1', o, eol), 16);
    if (!(size > 0)) break;
    out.push(b.subarray(eol + 2, eol + 2 + size)); o = eol + 2 + size + 2;
  }
  return Buffer.concat(out);
}

function hostHeader(target) {
  const h = target.hostIsName ? target.host : (target.ip || target.host).includes(':') ? `[${target.ip || target.host}]` : (target.ip || target.host);
  return `${h}${target.port === 80 ? '' : `:${target.port}`}`;
}

/** HTTP authentication schemes offered in WWW-Authenticate, e.g. ['Basic'], with the realm. */
function authChallenge(headers) {
  const all = (headers['www-authenticate'] || []).join(', ');
  const schemes = [...new Set([...all.matchAll(/(?:^|,)\s*(Basic|Digest|NTLM|Negotiate|Bearer|Kerberos|Form)\b/gi)].map((m) => m[1][0].toUpperCase() + m[1].slice(1).toLowerCase()))];
  const realm = (all.match(/realm\s*=\s*"([^"]*)"/i) || [])[1] || null;
  return schemes.length ? { schemes: schemes.map((x) => (x === 'Ntlm' ? 'NTLM' : x)), realm } : null;
}

/** A login form in the HTML: a password field, and whether its form posts to HTTPS. */
function loginForm(html, pageUrl) {
  const pw = /<input\b[^>]*\btype\s*=\s*["']?password\b/i;
  if (pw.test(html)) {
    let postsToHttps = false;
    for (const f of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
      if (!pw.test(f[2])) continue;
      const action = (f[1].match(/\baction\s*=\s*["']?([^"'\s>]+)/i) || [])[1];
      try { postsToHttps = !!action && new URL(action, pageUrl).protocol === 'https:'; } catch { /* ignore */ }
      break;
    }
    return { kind: 'form', postsToHttps };
  }
  // Script-rendered login pages (no password field in the HTML yet): go by the page title,
  // or by the page's own scripts referring to a login (gotoLogin(), 'login.html', ...).
  // Links in the page content (<a href="/login">) do not count.
  const title = ((html.match(/<title[^>]*>([^<]{0,200})<\/title>/i) || [])[1] || '').trim();
  const LOGIN = /(log\s?-?in|log\s?on|sign\s?-?in|authenticat|anmeld|connexion|iniciar sesi|accedi|inloggen)/i;
  if (LOGIN.test(title)) return { kind: 'title', title };
  const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m) => `${(m[1].match(/\bsrc\s*=\s*["']?([^"'\s>]+)/i) || [])[1] || ''} ${m[2]}`).join('\n');
  const hit = scripts.match(/\b\w*(?:login|logon|signin)\w*(?:\.(?:html?|cgi|php|asp|jsp)\b|\s*\()/i);
  if (hit) return { kind: 'script', title: title || null, hint: hit[0].replace(/\s*\($/, '()') };
  return null;
}

/** A client-side redirect on a stub page: <meta http-equiv="refresh" content="0; url=..."> or location = "...". */
function clientRedirect(html) {
  for (const m of html.matchAll(/<meta\b[^>]*>/gi)) {
    if (!/http-equiv\s*=\s*["']?refresh/i.test(m[0])) continue;
    const c = (m[0].match(/\bcontent\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i) || []);
    const u = ((c[2] ?? c[3] ?? c[4] ?? '').match(/url\s*=\s*['"]?([^'"]+)/i) || [])[1];
    if (u) return { url: u.trim(), via: 'meta refresh' };
  }
  // Script redirects only on pages with almost no visible text, so a location change inside a
  // real application's code (on a button click, say) is not mistaken for a redirect
  const visible = html.replace(/<script\b[\s\S]*?<\/script>|<style\b[\s\S]*?<\/style>|<[^>]+>/gi, ' ').replace(/\s+/g, ' ').trim();
  if (visible.length > 200) return null;
  const js = html.match(/(?:(?:window|document|top|self|parent)\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']/) || html.match(/location\.(?:replace|assign)\(\s*["']([^"']+)["']\s*\)/);
  return js ? { url: js[1], via: 'script' } : null;
}

/**
 * Plain HTTP: does it redirect to HTTPS, and does it ask for a login over plain HTTP?
 * Follows up to 5 redirects that stay on this host and port over HTTP (e.g. / -> /login).
 */
async function checkHTTP(target) {
  const out = { status: null, location: null, redirectsToHttps: false, server: null, path: '/', auth: null, login: null };
  const base = `http://${hostHeader(target)}`;
  let path = '/';
  for (let hop = 0; hop < 6; hop++) {
    const r = await httpRequest(target, path);
    if (r.error) return hop === 0 ? { ...out, error: r.error } : out;
    if (hop === 0) {
      out.status = r.status; out.location = (r.headers.location || [])[0] || null; out.server = (r.headers.server || [])[0] || null;
    }
    out.path = path; out.finalStatus = r.status;
    let loc = (r.headers.location || [])[0];
    const isRedirect = r.status >= 300 && r.status < 400 && loc;
    const client = !isRedirect && r.status === 200 ? clientRedirect(r.body) : null;
    if (client) { loc = client.url; out.clientRedirect = client.via; }
    if (isRedirect || client) {
      let u; try { u = new URL(loc, base + path); } catch { break; }
      if (u.protocol === 'https:') { out.redirectsToHttps = true; if (hop || client) out.httpsAfter = `${path}${client ? ` by ${client.via}` : ''}`; if (client && !hop) out.location = loc; break; }
      const samePort = Number(u.port || 80) === target.port;
      const sameHost = [hostHeader(target).replace(/:\d+$/, ''), target.ip, target.host].filter(Boolean).map((x) => x.replace(/^\[|\]$/g, '').toLowerCase()).includes(u.hostname.replace(/^\[|\]$/g, '').toLowerCase());
      if (u.protocol !== 'http:' || !samePort || !sameHost || hop === 5) break;
      path = u.pathname + u.search;
      continue;
    }
    if (r.status === 401) out.auth = authChallenge(r.headers);
    if (!out.auth) out.login = loginForm(r.body, base + path);
    const hub = hubOfPage({ server: (r.headers.server || [])[0], body: r.body });
    if (hub) out.hub = hub;
    if (/application\/hap\+json/i.test((r.headers['content-type'] || [])[0] || '') || (r.status >= 400 && !r.headers.server && !r.headers['www-authenticate'] && !/<html/i.test(r.body))) out.bare = true;
    break;
  }
  return out;
}

function httpFindings(h) {
  if (!h || h.status == null) return [];
  const out = [];
  const at = h.path && h.path !== '/' ? ` at ${h.path}` : '';
  if (h.auth) {
    const sc = h.auth.schemes; const realm = h.auth.realm ? ` (realm "${h.auth.realm}")` : '';
    if (sc.includes('Basic')) {
      out.push({ severity: 'critical', category: 'plaintext', title: 'HTTP Basic authentication over plain HTTP',
        detail: `The server asks for a username and password${at}${realm}. Basic auth only base64-encodes them, so anyone on the network path can read the credentials. Serve it over HTTPS.` });
    } else {
      out.push({ severity: 'high', category: 'plaintext', title: `${sc.join('/')} authentication over plain HTTP`,
        detail: `The server asks for a login${at}${realm}. ${sc.some((x) => x === 'NTLM' || x === 'Negotiate') ? 'NTLM challenge-responses can be captured for offline cracking or relayed' : 'The exchange can be captured for offline password cracking'}, and the session after login is unencrypted. Serve it over HTTPS.` });
    }
  } else if (h.login?.kind === 'form') {
    out.push(h.login.postsToHttps
      ? { severity: 'high', category: 'plaintext', title: 'Login page served over plain HTTP',
        detail: `The page${at} has a password field. Its form posts to HTTPS, but the page itself can be altered in transit to send the password elsewhere. Serve the page over HTTPS.` }
      : { severity: 'critical', category: 'plaintext', title: 'Login form over plain HTTP',
        detail: `The page${at} has a password field that is submitted over plain HTTP, so usernames and passwords can be read on the network. Serve it over HTTPS.` });
  } else if (h.login?.kind === 'service') {
    out.push({ severity: 'critical', category: 'plaintext', title: `${h.login.title} login over plain HTTP`,
      detail: `${h.login.title} asks for a username and password, which are sent over plain HTTP and can be read on the network, as can the session after the login. Serve it over HTTPS.` });
  } else if (h.login?.kind === 'title' || h.login?.kind === 'script') {
    const why = h.login.kind === 'title' ? `is titled "${h.login.title}"` : `runs a login script (${h.login.hint})`;
    out.push({ severity: 'high', category: 'plaintext', title: 'Login page over plain HTTP (likely)',
      detail: `The page${at} ${why}. Its login form is built by script, so the password field could not be confirmed, but it would be sent over plain HTTP. Serve it over HTTPS.` });
  }
  if (h.redirectsToHttps && !out.length) return [{ severity: 'info', category: 'plaintext', title: 'HTTP redirects to HTTPS', detail: `${h.status} → ${h.location}${h.httpsAfter ? ` (from ${h.httpsAfter})` : ''}` }];
  if (!h.redirectsToHttps) {
    out.push({ severity: 'medium', category: 'plaintext', title: 'Plain HTTP served without redirect to HTTPS',
      detail: `GET / returned ${h.status}${h.location ? ` → ${h.location}` : ''}. Content and any logins can be read or altered in transit.` });
  }
  return out;
}

/**
 * ONVIF, the management interface of IP cameras and recorders, at its fixed path. Asks for
 * the clock, which the standard has every device answer without a login, then for the
 * device information, which needs one. Resolves to null when the port is not ONVIF, else to
 * { open, manufacturer, model, firmware }: `open` when the second request was answered too.
 */
async function checkONVIF(target) {
  const call = (name) => httpRequest(target, '/onvif/device_service', { type: 'application/soap+xml; charset=utf-8',
    body: `<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><${name} xmlns="http://www.onvif.org/ver10/device/wsdl"/></s:Body></s:Envelope>` });
  const clock = await call('GetSystemDateAndTime');
  if (clock.error || !/GetSystemDateAndTimeResponse/.test(clock.body)) return null;
  const info = await call('GetDeviceInformation');
  const open = !info.error && /GetDeviceInformationResponse/.test(info.body);
  const tag = (n) => (open && (info.body.match(new RegExp(`<(?:[\\w-]+:)?${n}>([^<]{1,80})<`)) || [])[1] || '').trim() || null;
  return { open, manufacturer: tag('Manufacturer'), model: tag('Model'), firmware: tag('FirmwareVersion') };
}

function onvifBanner(o) {
  const device = [o.manufacturer, o.model].filter(Boolean).join(' ');
  return `ONVIF device service${device ? `: ${device}` : ''}${o.firmware ? ` (firmware ${o.firmware})` : ''}${o.open ? '; answers without a login' : ''}`.slice(0, 300);
}

function onvifFindings(o) {
  const out = [{ severity: 'high', category: 'plaintext', title: 'ONVIF camera control over plain HTTP',
    detail: 'The ONVIF device service (/onvif/device_service) is reachable without TLS. ONVIF logins (WS-UsernameToken or HTTP Digest) can be captured and cracked offline, and commands, settings and stream addresses travel in plaintext. Use ONVIF over HTTPS, and keep cameras on a network of their own.' }];
  if (o.open) out.push({ severity: 'high', category: 'authentication', title: 'ONVIF answers device queries without a login',
    detail: 'The device returned its make, model and firmware version to a request without credentials, which the ONVIF standard reserves for logged-in users. ONVIF authentication is switched off or not enforced; stream addresses and settings may be open the same way.' });
  return out;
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
      const out = { status: res.statusCode, server: res.headers['server'] || null, hsts, maxAge, includeSubDomains: !!hsts && /includesubdomains/i.test(hsts), preload: !!hsts && /preload/i.test(hsts) };
      // the start of the page, for what it looks like (hubs.js)
      let page = Buffer.alloc(0); let timer = null;
      const done = () => {
        clearTimeout(timer);
        const hub = hubOfPage({ server: out.server, body: unzip(page, [res.headers['content-encoding'] || '']).toString('utf8') });
        resolve(hub ? { ...out, hub } : out); res.destroy();
      };
      if (res.statusCode !== 200 || !/html/i.test(res.headers['content-type'] || 'html')) { done(); return; }
      timer = setTimeout(done, 2000);
      res.on('data', (d) => { page = Buffer.concat([page, d]); if (page.length > 65536) done(); });
      res.on('end', done); res.on('error', done); res.on('close', done);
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

module.exports = { ASK_FIRST, PORT_USE, httpRequest, hostHeader, identify, plaintextFindings, checkHTTP, httpFindings, checkONVIF, onvifBanner, onvifFindings, authChallenge, loginForm, clientRedirect, checkHSTS, hstsFindings, PORT_SERVICE, SECOND_SERVICE, PLAINTEXT };
