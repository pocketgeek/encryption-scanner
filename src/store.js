'use strict';
// JSON-file persistence for config and scan history.
const fs = require('fs');
const path = require('path');
const { parsePorts, formatPorts, portKey } = require('./targets');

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
    + '554, 8554, 10554, 322, 7441, 7447, 1935, 81, 8000, 8899, 2020, 37777, 34567, '
    // Corporate networks. Directory: global catalog. Databases and caches: Redis, Oracle, Db2, Cassandra, CouchDB, Memcached. Brokers:
    // AMQP (RabbitMQ and its console), Kafka, MQTT, ZooKeeper. Containers: Docker, etcd peers, Kubernetes API, kubelet read-only.
    // Management: WinRM, IIS Web Deploy, WSUS, Puppet, Vault, Consul, Splunk, Kibana, Veeam, GlassFish, WebLogic. SAP: dispatcher,
    // gateway, router, web. Network: SIP, Cisco Smart Install, TACACS+.
    + '3268, 3269, 6379, 6380, 1521, 2484, 50000, 9042, 9142, 5984, 11211, 5671, 5672, 15671, 15672, 9092, 9094, 1883, 2181, 2375, 2376, 2380, 6443, 10255, '
    + '5985, 8172, 8530, 8531, 8140, 8200, 8500, 8501, 8089, 5601, 9401, 9419, 4848, 7001, 7002, 3200, 3299, 3300, 44300, 50001, 5060, 4786, 49, '
    // NICE contact centre: the Uptivity recording servers (by NICE's port tables), SIP with mutual TLS (CXone)
    + '2007, 2012-2014, 3113, 5620, 5621, 5630, 5633, 5634, 5638, 5650, 6505, 20010, 25002, 30010, 50817, 5065, '
    // Home automation. Hubs: Home Assistant, Node-RED, Homebridge, Z-Wave JS (UI and server), Matter server, ESPHome dashboard, go2rtc, Frigate, Homematic
    // (2001, 2010 and their TLS ports); Hubitat, openHAB, Domoticz, Zigbee2MQTT and Hue are on 80, 443 and 8080. Devices: ESPHome, Kasa, Yeelight, Tuya,
    // HomeKit. Installers' systems: Lutron (8083, TLS), Control4, Crestron.
    + '8123, 1880, 8581, 8091, 3000, 5580, 6052, 1984, 8971, 2001, 2010, 42001, 42010, 6053, 9999, 55443, 6668, 51826, 21063-21065, 8083, 5020, 5021, 41794-41797, '
    // Solar and battery systems: E3/DC (5033), sonnen (7979; also 8080), APsystems (8050), Sungrow (8082), OpenEMS and FENECON (8084, 8085), KACO and
    // Solplanet (8484), Hoymiles (10081), evcc (7070). Solarman, RCT Power and APsystems are on 8899, listed above; Modbus is with the industrial ports (guard.js).
    + '5033, 7979, 8050, 8082, 8084, 8085, 8484, 10081, 7070, '
    // Management controllers of servers (BMC), beyond 22, 80, 443 and 5900-5901, which are all that Dell iDRAC has: HPE iLO (17988, 17990), Supermicro
    // (623, 3520), Lenovo (3900), Cisco (2068), AMI and the boards that use it (555, 5120, 5122-5124, 5126, 5127, 7578, 7582), Intel AMT and DASH (623, 664, 16992-16995)
    + '555, 623, 664, 2068, 3520, 3900, 5120, 5122-5124, 5126, 5127, 7578, 7582, 16992-16995, 17988, 17990, '
    // Less common web ports, HTTP and HTTPS: those found open most often, and the defaults of well-known products
    + '82-85, 280, 444, 800, 808, 888, 981, 1311, 2082, 2086, 2087, 2095, 2096, 3001, 3128, 3443, 4000, 4040, 4200, 4343, 4433, 4434, 4444, 4445, 5050, 5080, 5443, 5800, 6080, '
    + '7000, 7080, 7443, 7547, 7777, 8001, 8002, 8008, 8010, 8042, 8069, 8086-8088, 8090, 8096, 8180, 8181, 8243, 8280, 8444, 8445, 8448, 8800, 8834, 8843, 8880, 8888, 8889, 8920, '
    + '9080, 9090, 9091, 9444, 9445, 9981, 10000, 12443, 18080, 18443, '
    // Media: Seerr (5055), Radarr (7878), Lidarr (8686), Sonarr (8989), Prowlarr (9696), Plex (32400), HEOS (1255), Google Cast (8009), Android TV remote
    // control (6466, 6467), Amazon Echo (55442). Printers: IPP (631), Bambu Lab 3D printers (3002, 6000). Kiosks and web terminals: Fully Kiosk (2323),
    // GoTTY (8222). Puppet Enterprise (4431, 8142, 8143, 8170). SOCKS proxies (1080).
    + '5055, 7878, 8686, 8989, 9696, 32400, 1255, 8009, 6466, 6467, 55442, 631, 3002, 6000, 2323, 8222, 4431, 8142, 8143, 8170, 1080, '
    // TVs: Android debugging (5555), Roku (8060), Philips (1925, 1926), Vizio (7345), Sony (20060), Hisense (36669), Panasonic (55000); Samsung and LG are on
    // 8001, 8002, 3000 and 3001, listed above. Appliances: Smarter (2081), JURA (51515), Midea (6444), WeMo (49153). Garage door openers are on 80 and 443.
    + '5555, 8060, 1925, 1926, 7345, 20060, 36669, 55000, 2081, 51515, 6444, 49153',
  // UDP endpoints: a port counts as open only when the protocol answers
  udpPorts: '500/ike, 4500/ike, 623/ipmi, 664/ipmi, 161/snmp, 1194/udp/openvpn, 443/quic, 3391/dtls, 4433/dtls, 22443/dtls, 1434/sqlbrowser, 5060/sip, 1701/l2tp, 3671/knx, 20002/kasa, 56700/lifx, 38899/wiz, 9522/sma, 8899/goodwe, 51515/jura, 54321/miio, 6445/midea, 7000/gree',
  modules: { smb: true, mssql: true, kerberos: true, vnc: true, pptp: true, openvpn: true, ipmi: true, snmp: true, dtls: true, quic: true, wireguard: true, sqlbrowser: true, sip: true, l2tp: true },
  checkIndustrial: false,       // Modbus (also of solar inverters, and over TLS), Siemens S7, OPC UA and BACnet, and their ports: off, as old controllers can fault on any scan
  checkPlaintext: true,         // flag services reachable without encryption (telnet, FTP/IMAP/... without STARTTLS)
  checkHTTP: true,              // HTTP->HTTPS redirect, HSTS
  checkAdminAPIs: true,         // admin APIs that answer without a login (Docker, kubelet, etcd, Elasticsearch, Consul), WinRM logins, AD CS web enrolment
  checkHomeAutomation: true,    // home automation: hubs that answer without a login (hubs.js), and the devices with protocols of their own (src/home)
  checkLDAPBinding: true,       // LDAPS channel binding of domain controllers; leaves up to two failed logins of a made-up user in their log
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
    'checkPlaintext', 'checkHTTP', 'checkAdminAPIs', 'checkHomeAutomation', 'checkLDAPBinding', 'checkIndustrial', 'checkTrust', 'tlsThroughWrappers']) c[k] = !!c[k];
  c.modules = Object.fromEntries(Object.keys(DEFAULT_CONFIG.modules).map((m) => [m, (c.modules || {})[m] !== false]));
  c.protocols = Object.fromEntries(Object.keys(DEFAULT_CONFIG.protocols).map((p) => [p, !!(c.protocols || {})[p]]));
  if (!['auto', 'always', 'never'].includes(c.tls13Cert)) c.tls13Cert = 'auto';
  for (const k of ['targets', 'exclude', 'ports', 'udpPorts', 'defaultSni', 'ikePorts', 'dnsServers', 'extraCAs', 'snmpCommunities', 'wireguardPublicKey', 'kerberosRealm']) c[k] = String(c[k] ?? '');
  return Object.fromEntries(Object.keys(DEFAULT_CONFIG).map((k) => [k, c[k]]));
}

// ---- New default ports ----
// A saved configuration has port lists of its own. So that it gets ports that later versions add
// to the defaults, config.json also holds the default lists it has seen (defaultPortsSeen): what
// is in the defaults but not there is new and gets added. Ports that were removed from the lists
// stay out, because they have been seen. What was added is kept as portsAdded until dismissed.
const PORT_LISTS = { ports: 'tcp', udpPorts: 'udp' };
const seenNow = () => Object.fromEntries(Object.entries(PORT_LISTS).map(([k, transport]) => [k, formatPorts(parsePorts(DEFAULT_CONFIG[k], transport))]));

// Files from before defaultPortsSeen: the ports that versions after the first one added, by version.
const LATER_DEFAULTS = [
  { ports: '8006, 8007, 902, 5988, 5989, 427, 5480, 7444, 1514, 22443, 4172', udpPorts: '22443/dtls' },
  { ports: '5000, 5001, 5005, 5006, 6690, 6281, 5510, 9900, 9901, 16509, 16514, 8081, 9000, 9001, 5700-5703, 873, 111, 2049, 3260, 548, 3493, 3551' },
  { ports: '554, 8554, 10554, 322, 7441, 7447, 1935, 81, 8000, 8899, 2020, 37777, 34567' },
];
const keys = (spec, transport) => parsePorts(spec || '', transport).map(portKey);
/** The default ports such a file can have seen: a version's ports count as seen when it has any of them, or when its list is not based on the defaults at all. */
function guessSeen(saved, k, transport) {
  const has = new Set(keys(saved[k], transport));
  const later = LATER_DEFAULTS.map((v) => keys(v[k], transport));
  const added = new Set(later.flat());
  const all = keys(DEFAULT_CONFIG[k], transport);
  const first = all.filter((x) => !added.has(x) && FIRST_DEFAULTS[k].has(x));
  const based = first.filter((x) => has.has(x)).length >= first.length / 2;
  return new Set([...first, ...later.filter((v) => !based || v.some((x) => has.has(x))).flat()]);
}
const FIRST_DEFAULTS = {
  ports: new Set(keys('22, 2222, 443, 8443, 4443, 9443, 10443, 465, 993, 995, 636, 990, 992, 994, 853, 5061, 5986, 8883, 5223, 6697, 25, 587, 110, 143, 21, 389, 3389, 5432, 3306, 5222, '
    + '23, 80, 8080, 88, 139, 445, 1433, 1194, 1723, 5900-5903, 2083, 2379, 4460, 6514, 9093, 9200, 10250, 27017', 'tcp')),
  udpPorts: new Set(keys('500/ike, 4500/ike, 623/ipmi, 161/snmp, 1194/udp/openvpn, 443/quic, 3391/dtls, 4433/dtls', 'udp')),
};

/** Default ports that are new to a saved configuration: { ports, udpPorts } as text, '' for none. An empty list means "none of these" and stays empty; one with mistakes is left alone. */
function newDefaultPorts(saved) {
  const out = {};
  for (const [k, transport] of Object.entries(PORT_LISTS)) {
    out[k] = '';
    if (typeof saved[k] !== 'string' || !saved[k].trim()) continue;
    try {
      const seen = saved.defaultPortsSeen?.[k] != null ? new Set(keys(saved.defaultPortsSeen[k], transport)) : guessSeen(saved, k, transport);
      const has = new Set(keys(saved[k], transport));
      out[k] = formatPorts(parsePorts(DEFAULT_CONFIG[k], transport).filter((p) => !seen.has(portKey(p)) && !has.has(portKey(p)))).split(',').filter(Boolean).join(', ');
    } catch { /* a mistake in the list: reported when it is used */ }
  }
  return out;
}

function readSaved() { try { const c = JSON.parse(fs.readFileSync(CONFIG, 'utf8')); return c && typeof c === 'object' ? c : null; } catch { return null; } }
function writeSaved(cfg, portsAdded) {
  const c = sanitize(cfg);
  fs.writeFileSync(CONFIG, JSON.stringify({ ...c, defaultPortsSeen: seenNow(), ...(portsAdded && { portsAdded }) }, null, 2));
  return c;
}

/** The saved configuration, with default ports added that are new since it was last saved. */
function loadConfig() {
  const saved = readSaved();
  if (!saved) return { ...DEFAULT_CONFIG };
  const c = sanitize(saved);
  const added = newDefaultPorts(saved);
  if (!added.ports && !added.udpPorts) return c;
  const previous = { ports: c.ports, udpPorts: c.udpPorts };
  for (const k of Object.keys(PORT_LISTS)) if (added[k]) c[k] = `${c[k].replace(/[\s,]+$/, '')}, ${added[k]}`;
  console.log(`New default ports were added to the saved configuration: ${[added.ports && `TCP ${added.ports}`, added.udpPorts && `UDP ${added.udpPorts}`].filter(Boolean).join('; ')}`);
  try { writeSaved(c, { at: new Date().toISOString(), ...added, previous, updated: { ports: c.ports, udpPorts: c.udpPorts } }); }
  catch (e) { console.error(`Could not save them (${e.message}): they are used, and will be added again at the next start`); }
  return c;
}
const saveConfig = (cfg) => writeSaved(cfg, readSaved()?.portsAdded);

/** The ports loadConfig() added, until that is dismissed or undone: { at, ports, udpPorts }, else null. */
function portsAdded() {
  const a = readSaved()?.portsAdded;
  return a ? { at: a.at, ports: a.ports, udpPorts: a.udpPorts } : null;
}
/** Take note of the added ports; with `undo`, also take them out of the lists again. Returns the configuration. */
function settlePortsAdded(cfg, undo) {
  const a = readSaved()?.portsAdded; const c = { ...cfg };
  if (a && undo) {
    for (const k of Object.keys(PORT_LISTS)) {
      const drop = new Set(String(a[k] || '').split(/[\s,]+/).filter(Boolean));
      if (c[k] === a.updated?.[k]) c[k] = a.previous[k]; // unchanged since: exactly the text it was
      else c[k] = c[k].split(/[\s,]+/).filter((x) => x && !drop.has(x)).join(', ');
    }
  }
  return writeSaved(c, null);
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

/** What a scan covers. Scans are only compared with each other when this is the same. */
const targetsKey = (c) => `${c?.targets}|${c?.ports}|${c?.udpPorts}${c?.checkIndustrial ? '|industrial' : ''}`;

function listScans() {
  return fs.readdirSync(SCANS).filter((f) => f.endsWith('.json')).map((f) => {
    try {
      const d = JSON.parse(fs.readFileSync(path.join(SCANS, f), 'utf8'));
      const tls = d.results.filter((r) => r.encrypted ?? (r.tls || r.ssh));
      const grades = {};
      for (const r of tls) grades[r.grade] = (grades[r.grade] || 0) + 1;
      return { id: d.id, status: d.status, startedAt: d.startedAt, finishedAt: d.finishedAt, trigger: d.trigger,
        endpoints: d.results.length, tlsEndpoints: tls.length, grades, changes: (d.changes || []).filter((c) => c.severity !== 'info').length,
        targetsKey: targetsKey(d.config) };
    } catch { return null; }
  }).filter(Boolean).sort((a, b) => String(b.startedAt).localeCompare(String(a.startedAt)));
}

function prune(keep) {
  const list = listScans();
  for (const s of list.slice(keep)) deleteScan(s.id);
}

module.exports = { markInterrupted, loadConfig, saveConfig, portsAdded, settlePortsAdded, newDefaultPorts, targetsKey, saveScan, loadScan, deleteScan, listScans, prune, DEFAULT_CONFIG, sanitize };
