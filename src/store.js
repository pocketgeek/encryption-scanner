'use strict';
// JSON-file persistence for config and scan history.
const fs = require('fs');
const path = require('path');

const DATA = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
const SCANS = path.join(DATA, 'scans');
const CONFIG = path.join(DATA, 'config.json');
fs.mkdirSync(SCANS, { recursive: true });

const DEFAULT_CONFIG = {
  targets: '# One per line: 10.0.0.0/24, 10.0.0.5, 10.0.1.10-50, host.example.com, 10.0.0.9:8443\n127.0.0.1\n',
  exclude: '',
  ports: '22, 2222, 443, 8443, 4443, 9443, 10443, 465, 993, 995, 636, 990, 992, 994, 853, 5061, 5986, 8883, 5223, 6697, 25, 587, 110, 143, 21, 389, 3389, 5432, 3306, 5222, '
    + '23, 80, 8080, 88, 139, 445, 1433, 1194, 1723, 5900-5903, 2083, 2379, 4460, 6514, 9093, 9200, 10250, 27017, '
    // virtualization: Proxmox VE/Backup Server; VMware ESXi (authd, CIM, SLP), vCenter (VAMI, SSO, syslog), Horizon
    + '8006, 8007, 902, 5988, 5989, 427, 5480, 7444, 1514, 22443, 4172, '
    // NAS. Synology DSM: web UI, WebDAV, Drive, Hyper Backup Vault, Active Backup, Surveillance Station, Virtual Machine
    // Manager (libvirt). TrueNAS: WebDAV, S3. Unraid: VM consoles over WebSocket (57xx). And the storage services they
    // share: rsync, rpcbind, NFS, iSCSI, AFP, UPS servers (NUT, apcupsd).
    + '5000, 5001, 5005, 5006, 6690, 6281, 5510, 9900, 9901, 16509, 16514, 8081, 9000, 9001, 5700-5703, 873, 111, 2049, 3260, 548, 3493, 3551, '
    // IP cameras and recorders: RTSP (and its alternates, RTSP over TLS, UniFi Protect), RTMP, web and ONVIF ports
    // beyond 80/443/8080 (81, 8000, 8899, 2020), and the private ports of Dahua (37777; also 5000)
    // and XMEye/Sofia firmware (34567). Reolink's is 9000, listed above.
    + '554, 8554, 10554, 322, 7441, 7447, 1935, 81, 8000, 8899, 2020, 37777, 34567',
  // UDP endpoints: a port counts as open only when the protocol answers
  udpPorts: '500/ike, 4500/ike, 623/ipmi, 161/snmp, 1194/udp/openvpn, 443/quic, 3391/dtls, 4433/dtls, 22443/dtls',
  modules: { smb: true, mssql: true, kerberos: true, vnc: true, pptp: true, openvpn: true, ipmi: true, snmp: true, dtls: true, quic: true, wireguard: true },
  checkPlaintext: true,         // flag services reachable without encryption (telnet, FTP/IMAP/... without STARTTLS)
  checkHTTP: true,              // HTTP->HTTPS redirect, HSTS
  checkTrust: true,             // validate certificate chains against the system CA store
  tlsThroughWrappers: true,     // full TLS analysis inside SQL Server / VNC / OpenVPN
  extraCAs: '',                 // PEM certificates of private CAs to trust
  snmpCommunities: 'public, private', // SNMPv1/v2c community strings to try (comma-separated; blank = none)
  wireguardPublicKey: '',       // optional server public key (base64) for WireGuard probes
  kerberosRealm: '',            // blank = derive from host name
  protocols: { SSLv2: true, SSLv3: true, 'TLS1.0': true, 'TLS1.1': true, 'TLS1.2': true, 'TLS1.3': true },
  enumerateCiphers: true,
  serverPreference: true,
  enumerateGroups: true,
  checkCompression: true,
  checkFallback: true,
  checkSSH: true,
  checkRDP: true,
  checkIKE: true,
  ikePorts: '500',              // UDP; add 4500 for NAT-T listeners
  dnsServers: '',               // blank = system upstream servers (local DNS cache bypassed)
  scanAllAddresses: true,       // scan every A/AAAA record of a hostname
  reverseDns: true,             // look up PTR names of scanned addresses
  dnsQueryAll: true,            // configured DNS servers: ask every one, not just the first that answers
  ipv6: true,
  tls13Cert: 'auto',            // auto | always | never
  defaultSni: '',
  connectTimeoutMs: 3000,
  connectRetries: 3,            // extra fresh-connection attempts when a connect times out
  discoveryRetries: 2,          // extra attempts before a silent port is called closed
  readTimeoutMs: 6000,
  portConcurrency: 200,
  hostConcurrency: 8,           // addresses analysed at the same time
  portsPerHost: 4,              // open ports of one address analysed at the same time
  probeDelayMs: 0,
  cipherChunkSize: 128,
  maxHosts: 65536,
  scheduleMinutes: 0,
  keepScans: 50,
};

const NUM_LIMITS = {
  connectTimeoutMs: [200, 60000], connectRetries: [0, 10], discoveryRetries: [0, 10], readTimeoutMs: [500, 120000], portConcurrency: [1, 2000],
  hostConcurrency: [1, 128], portsPerHost: [1, 64], probeDelayMs: [0, 10000], cipherChunkSize: [8, 512],
  maxHosts: [1, 16777216], scheduleMinutes: [0, 525600], keepScans: [1, 10000],
};

function sanitize(input) {
  const c = { ...DEFAULT_CONFIG, ...input };
  for (const [k, [lo, hi]] of Object.entries(NUM_LIMITS)) {
    const n = Number(c[k]);
    c[k] = Number.isFinite(n) ? Math.min(hi, Math.max(lo, Math.round(n))) : DEFAULT_CONFIG[k];
  }
  for (const k of ['enumerateCiphers', 'serverPreference', 'enumerateGroups', 'checkCompression', 'checkFallback', 'checkSSH', 'checkRDP', 'checkIKE', 'scanAllAddresses', 'reverseDns', 'dnsQueryAll', 'ipv6',
    'checkPlaintext', 'checkHTTP', 'checkTrust', 'tlsThroughWrappers']) c[k] = !!c[k];
  c.modules = Object.fromEntries(Object.keys(DEFAULT_CONFIG.modules).map((m) => [m, (c.modules || {})[m] !== false]));
  c.protocols = Object.fromEntries(Object.keys(DEFAULT_CONFIG.protocols).map((p) => [p, !!(c.protocols || {})[p]]));
  if (!['auto', 'always', 'never'].includes(c.tls13Cert)) c.tls13Cert = 'auto';
  for (const k of ['targets', 'exclude', 'ports', 'udpPorts', 'defaultSni', 'ikePorts', 'dnsServers', 'extraCAs', 'snmpCommunities', 'wireguardPublicKey', 'kerberosRealm']) c[k] = String(c[k] ?? '');
  return Object.fromEntries(Object.keys(DEFAULT_CONFIG).map((k) => [k, c[k]]));
}

function loadConfig() {
  try { return sanitize(JSON.parse(fs.readFileSync(CONFIG, 'utf8'))); } catch { return { ...DEFAULT_CONFIG }; }
}
function saveConfig(cfg) {
  const c = sanitize(cfg);
  fs.writeFileSync(CONFIG, JSON.stringify(c, null, 2));
  return c;
}

const scanFile = (id) => path.join(SCANS, `${id.replace(/[^\w-]/g, '')}.json`);

function saveScan(scan) {
  const doc = { ...scan.state, config: scan.cfg, results: scan.results };
  fs.writeFileSync(scanFile(scan.id), JSON.stringify(doc));
}
function loadScan(id) {
  try { return JSON.parse(fs.readFileSync(scanFile(id), 'utf8')); } catch { return null; }
}
function deleteScan(id) { try { fs.unlinkSync(scanFile(id)); return true; } catch { return false; } }

/**
 * Scans saved as "running" belong to a dashboard process that is gone (stopped or restarted
 * mid-scan): mark them interrupted, keeping the results gathered so far. Returns their ids.
 */
function markInterrupted() {
  const ids = [];
  for (const f of fs.readdirSync(SCANS).filter((x) => x.endsWith('.json'))) {
    try {
      const file = path.join(SCANS, f);
      const d = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (d.status !== 'running' && d.status !== 'pending') continue;
      d.status = 'interrupted';
      d.phase = null;
      d.finishedAt = d.finishedAt || fs.statSync(file).mtime.toISOString();
      d.errors = [...(d.errors || []), 'Interrupted: the dashboard was stopped or restarted while this scan was running. Results gathered before then are kept.'];
      fs.writeFileSync(file, JSON.stringify(d));
      ids.push(d.id);
    } catch { /* unreadable scan file: leave it */ }
  }
  return ids;
}

function listScans() {
  return fs.readdirSync(SCANS).filter((f) => f.endsWith('.json')).map((f) => {
    try {
      const d = JSON.parse(fs.readFileSync(path.join(SCANS, f), 'utf8'));
      const tls = d.results.filter((r) => r.encrypted ?? (r.tls || r.ssh));
      const grades = {};
      for (const r of tls) grades[r.grade] = (grades[r.grade] || 0) + 1;
      return { id: d.id, status: d.status, startedAt: d.startedAt, finishedAt: d.finishedAt, trigger: d.trigger,
        endpoints: d.results.length, tlsEndpoints: tls.length, grades, changes: (d.changes || []).filter((c) => c.severity !== 'info').length,
        targetsKey: `${d.config?.targets}|${d.config?.ports}|${d.config?.udpPorts}` };
    } catch { return null; }
  }).filter(Boolean).sort((a, b) => String(b.startedAt).localeCompare(String(a.startedAt)));
}

function prune(keep) {
  const list = listScans();
  for (const s of list.slice(keep)) deleteScan(s.id);
}

module.exports = { markInterrupted, loadConfig, saveConfig, saveScan, loadScan, deleteScan, listScans, prune, DEFAULT_CONFIG, sanitize };
