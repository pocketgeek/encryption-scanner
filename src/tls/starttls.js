'use strict';
// Plaintext preambles that upgrade a connection to TLS (STARTTLS and friends).

const DEFAULT_SERVICES = {
  443: 'https', 8443: 'https', 4443: 'https', 9443: 'https', 10443: 'https', 1443: 'https',
  2083: 'https', 2087: 'https', 2096: 'https', 5986: 'winrm-https', 853: 'dns-over-tls',
  465: 'smtps', 993: 'imaps', 995: 'pop3s', 636: 'ldaps', 989: 'ftps-data', 990: 'ftps',
  992: 'telnets', 994: 'ircs', 5061: 'sips', 8883: 'mqtts', 5223: 'xmpps', 6697: 'ircs',
  3269: 'ldaps-gc', 5671: 'amqps', 6443: 'kube-api', 2376: 'docker-tls', 8834: 'https',
  25: 'smtp', 587: 'smtp', 2525: 'smtp', 110: 'pop3', 143: 'imap', 21: 'ftp', 389: 'ldap',
  3268: 'ldap', 5432: 'postgres', 3306: 'mysql', 3389: 'rdp', 5222: 'xmpp', 119: 'nntp',
  4190: 'sieve', 22: 'ssh', 2222: 'ssh', 830: 'ssh',
  9093: 'kafka-tls', 2379: 'etcd', 2380: 'etcd-peer', 10250: 'kubelet', 9200: 'elasticsearch', 6514: 'syslog-tls',
  4460: 'nts-ke', 27017: 'mongodb',
  // Virtualization management
  8006: 'https', 8007: 'https',                       // Proxmox VE web UI/API, Proxmox Backup Server
  902: 'vmware-authd', 5989: 'wbem-https',            // ESXi authentication daemon (console/NFC), CIM over HTTPS
  5480: 'https', 7444: 'https', 1514: 'syslog-tls',   // vCenter appliance management (VAMI), legacy SSO, syslog
  8971: 'https',                                      // Frigate, the port with a login
  22443: 'https', 4172: 'pcoip',                      // VMware Horizon Blast Extreme, PCoIP
  // NAS: Synology DSM, TrueNAS, Unraid
  5001: 'https', 5006: 'https', 9901: 'https',        // Synology DSM, WebDAV and Surveillance Station over HTTPS
  8081: 'https',                                      // TrueNAS WebDAV over HTTPS
  3493: 'nut', 16514: 'libvirt-tls',                  // Network UPS Tools (STARTTLS), libvirt over TLS (Synology Virtual Machine Manager)
  322: 'rtsps', 7441: 'rtsps',                        // IP cameras: RTSP over TLS (UniFi Protect on 7441)
  // Corporate networks: web consoles and APIs, databases and brokers over TLS
  4848: 'https', 5601: 'https', 7002: 'https', 8089: 'https', 8140: 'https', 8172: 'https', 8200: 'https', // GlassFish, Kibana, WebLogic, Splunk, Puppet, IIS Web Deploy, Vault
  8501: 'consul', 8531: 'https', 9419: 'https', 15671: 'https', 44300: 'https', 50001: 'https',            // Consul, WSUS, Veeam, RabbitMQ, SAP
  30010: 'https', 5065: 'sips', // NICE Uptivity (metrics for tickers), NICE CXone (SIP with mutual TLS)
  2484: 'oracle-tls', 6380: 'redis-tls', 9094: 'kafka-tls', 9142: 'cassandra-tls',
  4431: 'https', 8142: 'https', 8143: 'https', 8170: 'https', 32400: 'https', // Puppet Enterprise (console login, orchestrator, code manager), Plex
  // Less common web ports that usually have TLS: Dell OpenManage (1311), Aruba (4343), Sophos (4444), UniFi (8843), WSO2 (8243, 9444),
  // Matrix (8448), Jellyfin (8920), Cockpit (9090), Webmin (10000); Intel AMT and DASH (664, 16993)
  ...Object.fromEntries([444, 664, 981, 1311, 3443, 4343, 4433, 4434, 4444, 4445, 5443, 7443, 8243, 8444, 8445, 8448, 8843, 8920, 9090, 9444, 9445, 10000, 12443, 16993, 18443].map((p) => [p, 'https'])),
};

// Which services need a STARTTLS preamble (others are direct TLS).
const STARTTLS = new Set(['smtp', 'pop3', 'imap', 'ftp', 'ldap', 'postgres', 'mysql', 'rdp', 'xmpp', 'nntp', 'sieve', 'vmware-authd', 'nut']);

/**
 * Runs the preamble on a connected socket. `io` provides readUntil(predicate, timeout)
 * and write(buf). Throws if the server refuses to upgrade.
 */
async function negotiate(service, io, host) {
  const text = (b) => b.toString('latin1');
  const expect = (buf, re, what) => { if (!re.test(text(buf))) throw new Error(`${what} refused: ${text(buf).trim().slice(0, 120)}`); };

  switch (service) {
    case 'smtp': {
      // Banner may be multi-line ("220-...")
      let b = await io.readUntil((x) => /(^|\r\n)220 [^\r\n]*\r\n$/.test(text(x)) || /(^|\r\n)[45]\d\d [^\r\n]*\r\n$/.test(text(x)));
      expect(b, /^220/, 'SMTP banner');
      io.write('EHLO encryption-scanner.local\r\n');
      b = await io.readUntil((x) => /(^|\r\n)\d{3} [^\r\n]*\r\n$/.test(text(x)));
      if (!/STARTTLS/i.test(text(b))) throw new Error('SMTP server does not advertise STARTTLS');
      io.write('STARTTLS\r\n');
      b = await io.readUntil((x) => /\d{3} [^\r\n]*\r\n$/.test(text(x)));
      expect(b, /^220/m, 'SMTP STARTTLS');
      return;
    }
    case 'pop3': {
      let b = await io.readUntil((x) => /\r\n$/.test(text(x)));
      expect(b, /^\+OK/, 'POP3 banner');
      io.write('STLS\r\n');
      b = await io.readUntil((x) => /\r\n$/.test(text(x)));
      expect(b, /^\+OK/, 'POP3 STLS');
      return;
    }
    case 'imap': {
      let b = await io.readUntil((x) => /\r\n$/.test(text(x)));
      expect(b, /^\* (OK|PREAUTH)/i, 'IMAP banner');
      io.write('a1 STARTTLS\r\n');
      b = await io.readUntil((x) => /(^|\r\n)a1 [^\r\n]*\r\n$/i.test(text(x)));
      expect(b, /a1 OK/i, 'IMAP STARTTLS');
      return;
    }
    case 'ftp': {
      let b = await io.readUntil((x) => /(^|\r\n)\d{3} [^\r\n]*\r\n$/.test(text(x)));
      expect(b, /^220/, 'FTP banner');
      io.write('AUTH TLS\r\n');
      b = await io.readUntil((x) => /(^|\r\n)\d{3} [^\r\n]*\r\n$/.test(text(x)));
      expect(b, /^234/m, 'FTP AUTH TLS');
      return;
    }
    case 'nntp': {
      let b = await io.readUntil((x) => /\r\n$/.test(text(x)));
      expect(b, /^20[01]/, 'NNTP banner');
      io.write('STARTTLS\r\n');
      b = await io.readUntil((x) => /\r\n$/.test(text(x)));
      expect(b, /^382/, 'NNTP STARTTLS');
      return;
    }
    case 'sieve': {
      let b = await io.readUntil((x) => /(^|\r\n)OK[^\r\n]*\r\n$/i.test(text(x)));
      if (!/STARTTLS/i.test(text(b))) throw new Error('Sieve server does not advertise STARTTLS');
      io.write('STARTTLS\r\n');
      b = await io.readUntil((x) => /\r\n$/.test(text(x)));
      expect(b, /^OK/i, 'Sieve STARTTLS');
      return;
    }
    case 'ldap': {
      // ExtendedRequest { requestName = 1.3.6.1.4.1.1466.20037 }
      const oid = Buffer.from('1.3.6.1.4.1.1466.20037');
      const req = Buffer.concat([Buffer.from([0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16]), oid]);
      io.write(req);
      const b = await io.readUntil((x) => x.length >= 2 && x.length >= 2 + x[1]);
      // ExtendedResponse (0x78) ... resultCode ENUMERATED 0x0a 0x01 <code>
      const i = b.indexOf(Buffer.from([0x78]));
      const rc = b.indexOf(Buffer.from([0x0a, 0x01]), i);
      if (i < 0 || rc < 0 || b[rc + 2] !== 0) throw new Error('LDAP StartTLS refused');
      return;
    }
    case 'postgres': {
      io.write(Buffer.from([0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]));
      const b = await io.readUntil((x) => x.length >= 1);
      if (b[0] !== 0x53) throw new Error('PostgreSQL server refused SSLRequest');
      return;
    }
    case 'mysql': {
      const b = await io.readUntil((x) => x.length >= 4 && x.length >= 4 + x.readUIntLE(0, 3));
      const payload = b.subarray(4);
      if (payload[0] === 0xff) throw new Error('MySQL server returned error on connect');
      // Find capability flags: protocol(1) version\0 thread(4) salt(8) filler(1) caps_lo(2)
      const nul = payload.indexOf(0, 1);
      const capsLo = payload.readUInt16LE(nul + 1 + 4 + 8 + 1);
      if (!(capsLo & 0x0800)) throw new Error('MySQL server does not support SSL');
      const caps = 0x0800 | 0x0200 | 0x8000 | 0x00080000; // SSL | PROTOCOL_41 | SECURE_CONN | PLUGIN_AUTH
      const pkt = Buffer.alloc(32);
      pkt.writeUInt32LE(caps, 0); pkt.writeUInt32LE(16777216, 4); pkt[8] = 33;
      const hdr = Buffer.from([32, 0, 0, b[3] + 1]);
      io.write(Buffer.concat([hdr, pkt]));
      return;
    }
    case 'vmware-authd': {
      // "220 VMware Authentication Daemon Version 1.10: SSL Required, ServerDaemonProtocol:SOAP, ..."
      // then the client starts TLS straight away; without "SSL Required" the daemon talks in plaintext
      const b = await io.readUntil((x) => /\r?\n/.test(text(x)));
      expect(b, /^220 VMware Authentication Daemon/i, 'VMware authd banner');
      if (!/SSL Required/i.test(text(b))) throw new Error('VMware authd does not require SSL');
      return;
    }
    case 'nut': {
      // Network UPS Tools: "OK STARTTLS", or "ERR FEATURE-NOT-CONFIGURED" when upsd has no certificate
      io.write('STARTTLS\n');
      expect(await io.readUntil((x) => /\n/.test(text(x))), /^OK STARTTLS/i, 'NUT STARTTLS');
      return;
    }
    case 'rdp': {
      // X.224 Connection Request with RDP_NEG_REQ requesting TLS | CredSSP
      io.write(Buffer.from('030000130ee000000000000100080003000000', 'hex'));
      const b = await io.readUntil((x) => x.length >= 4 && x.length >= x.readUInt16BE(2));
      if (b.length < 19 || b[11] !== 0x02) throw new Error('RDP server did not accept TLS negotiation');
      return;
    }
    case 'xmpp': {
      io.write(`<?xml version='1.0'?><stream:stream to='${host}' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`);
      const b = await io.readUntil((x) => /<\/stream:features>/.test(text(x)));
      if (!/starttls/.test(text(b))) throw new Error('XMPP server does not offer starttls');
      io.write("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
      const p = await io.readUntil((x) => /<proceed|<failure/.test(text(x)));
      if (!/<proceed/.test(text(p))) throw new Error('XMPP starttls refused');
      return;
    }
    default:
      return; // direct TLS
  }
}

/** Guess a STARTTLS service from a plaintext banner. */
function serviceFromBanner(banner) {
  const t = banner.toString('latin1');
  if (/^220[ -].*(SMTP|ESMTP|mail|Postfix|Exim|Sendmail)/i.test(t)) return 'smtp';
  if (/^220 VMware Authentication Daemon/i.test(t)) return 'vmware-authd';
  if (/^220[ -].*FTP/i.test(t) || /^220[ -]/.test(t) && /ftp/i.test(t)) return 'ftp';
  if (/^\* OK/i.test(t)) return 'imap';
  if (/^\+OK/.test(t)) return 'pop3';
  if (/^20[01] .*(NNTP|news)/i.test(t)) return 'nntp';
  if (/^"IMPLEMENTATION"/i.test(t)) return 'sieve';
  if (/^220[ -]/.test(t)) return 'smtp';
  return null;
}

module.exports = { negotiate, serviceFromBanner, DEFAULT_SERVICES, STARTTLS };
