'use strict';
// Probe: a stand-alone port scan of one host (TCP connect + UDP with protocol payloads),
// separate from the main scanner. Open ports are identified (banner / TLS / HTTP) and can
// be added to the scanner's targets as "host:ports".
const net = require('net');
const dgram = require('dgram');
const crypto = require('crypto');
const { EventEmitter } = require('events');
const { parsePorts, buildTargets } = require('./targets');
const { resolveFresh, hostNames } = require('./dns');
const { probe: tlsProbe } = require('./tls/conn');
const { DEFAULT_SERVICES } = require('./tls/starttls');
const modules = require('./modules');
const { detectIKE } = require('./ike/ike');
const { pool, udpDetect, resolveExclusions } = require('./scanner');
const { checkHTTP, ASK_FIRST, PORT_SERVICE, SECOND_SERVICE, PORT_USE } = require('./plaintext');
const { PROBES: PLAIN_PROBES } = require('./plainprobes');
const { isRDP } = require('./rdp/rdp');
const { holdBack } = require('./guard');
const webchecks = require('./webchecks');

// Curated well-known TCP ports (services worth knowing about on a typical network).
const COMMON_TCP = '1,7,9,13,17,19,20-23,25,26,37,42,43,49,53,69,70,79-90,99,100,102,106,109-111,113,119,123,135,137-139,143,144,161,179,199,'
  + '264,389,402,407,427,443-445,464,465,497,500,502,512-515,520,523,524,541,543,544,548,554,563,587,593,623,631,636,646,666,749,750,771,789,'
  + '802,808,830,853,873,880,888,898,900-903,989-995,999,1000,1010,1022,1025-1030,1080,1099,1194,1211,1311,1337,1352,1400,1433,1434,1443,1494,1500,'
  + '1521,1583,1604,1688,1701,1723,1755,1801,1812,1883,1900,1911,1944,2000,2001,2002,2049,2082,2083,2086,2087,2095,2096,2100,2121,2181,2222,'
  + '2323,2375,2376,2379,2380,2401,2525,2598,2967,3000,3001,3128,3260,3268,3269,3283,3299,3306,3310,3333,3389,3390,3478,3632,3689,3690,3702,'
  + '4000,4040,4045,4064,4369,4433,4443,4444,4445,4460,4500,4567,4664,4730,4786,4840,4848,4899,5000,5001,5004,5005,5009,5060,5061,5222,5223,'
  + '5269,5280,5353,5357,5432,5555,5560,5601,5631,5666,5671,5672,5683,5800,5801,5900-5910,5938,5984,5985,5986,6000-6002,6379,6443,6514,6646,'
  + '6660-6669,6697,7000,7001,7070,7077,7199,7443,7474,7547,7680,7777,8000,8001,8008,8009,8010,8020,8042,8069,8080-8091,8123,8180,8181,8200,'
  + '8222,8291,8333,8384,8443,8444,8500,8530,8531,8545,8834,8880,8883,8888,8899,9000,9001,9042,9043,9080,9090,9091,9092,9093,9100,9200,9300,'
  + '9418,9443,9500,9600,9800,9876,9898,9999,10000,10001,10050,10051,10250,10255,10443,11211,11371,15672,16992,16993,17000,18080,20000,'
  + '1514,4172,5480,5988,5989,7444,8006,8007,22443,'
  + '3493,3551,5006,5510,5700-5703,6281,6690,8081,9900,9901,16509,16514,' // NAS: Synology DSM, TrueNAS, Unraid
  + '322,1935,2020,7441,7447,8554,8899,10554,34567,' // IP cameras: RTSP and its alternates, RTMP, ONVIF, XMEye
  + '2484,3200,3300,5065,6380,7002,8140,8172,8501,9094,9142,9401,9419,15671,44300,50001,' // corporate: Oracle, SAP, WebLogic, Puppet, Web Deploy, Consul, Kafka, Cassandra, Veeam, RabbitMQ
  + '1880,1984,2010,5020,5021,5580,6052,6053,8581,8971,21063-21065,41794-41797,42001,42010,51826,' // home automation: hubs, ESPHome, HomeKit, Homematic, Control4, Crestron
  + '2007,2012-2014,3113,5620,5621,5630,5633,5634,5638,5650,6505,20010,25002,30010,50817,' // NICE Uptivity call recording
  + '1502,5033,6607,7979,8050,8484,10081,' // solar and battery systems: Modbus of inverters, E3/DC, sonnen, APsystems, KACO, Hoymiles
  + '1925,1926,2081,6444,7345,8060,20060,36669,' // TVs: Philips, Vizio, Roku, Sony, Hisense; appliances: Smarter, Midea
  + '555,664,2068,3520,3900,5120,5122-5124,5126,5127,7578,7582,16994,16995,17988,17990,' // management controllers of servers: Cisco, Supermicro, Lenovo, AMI, Intel AMT, HPE iLO
  + '280,800,981,3443,4200,4343,4434,5050,5080,5443,6080,7080,8002,8096,8243,8280,8445,8448,8800,8843,8889,8920,9444,9445,9981,12443,18443,' // less common web ports
  + '1255,3002,4431,5055,6466,6467,7878,8142,8143,8170,8686,8989,9696,55442,' // media apps and players, Bambu Lab printers, Puppet Enterprise
  + '25565,27015,27017,27018,28017,30000,32400,37777,44818,47808,49152-49157,50000,50070,51515,51820,55000,55443,60000,61616,62078';

// UDP ports with a payload that makes the service answer.
const UDP_PAYLOADS = {
  53: () => Buffer.from('12340100000100000000000007766572' + '73696f6e0462696e640000100003', 'hex'), // version.bind CH TXT
  69: () => Buffer.concat([Buffer.from([0, 1]), Buffer.from('encryption-scanner-probe\0octet\0')]), // TFTP RRQ (expects error)
  123: () => { const b = Buffer.alloc(48); b[0] = 0x23; return b; }, // NTP v4 client
  137: () => Buffer.from('80f00010000100000000000020434b4141414141414141414141414141414141414141414141414141414141410000210001', 'hex'), // NBSTAT *
  389: () => Buffer.from('3025020101632004000a01000a0100020100020100010100870b6f626a656374636c6173733000', 'hex'), // CLDAP rootDSE
  520: () => Buffer.from('01010000000000000000000000000000000000000000000010', 'hex').subarray(0, 24),
  1900: () => Buffer.from('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n'),
  3702: () => Buffer.from(`<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"><soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action><wsa:MessageID>urn:uuid:${crypto.randomUUID()}</wsa:MessageID></soap:Header><soap:Body><Probe xmlns="http://schemas.xmlsoap.org/ws/2005/04/discovery"/></soap:Body></soap:Envelope>`),
  5353: () => Buffer.from('000000000001000000000000095f7365727669636573075f646e732d7364045f756470056c6f63616c00000c0001', 'hex'),
  5683: () => Buffer.from('40017d706104636f7265', 'hex').length ? Buffer.from('4001' + '7d70' + 'bb2e77656c6c2d6b6e6f776e04636f7265', 'hex') : null, // CoAP GET /.well-known/core
  11211: () => Buffer.from('000100000001000073746174730d0a', 'hex'), // memcached UDP "stats"
};
const UDP_NAMES = { 53: 'dns', 69: 'tftp', 88: 'kerberos', 123: 'ntp', 137: 'netbios-ns', 161: 'snmp', 389: 'cldap', 443: 'quic', 500: 'ike',
  520: 'rip', 623: 'ipmi', 664: 'ipmi', 1194: 'openvpn', 1900: 'ssdp', 3391: 'rdp-udp (dtls)', 3702: 'ws-discovery', 4433: 'dtls', 4500: 'ike-natt',
  5353: 'mdns', 5683: 'coap', 5684: 'coap-dtls', 11211: 'memcached', 51820: 'wireguard', 1434: 'sqlbrowser', 1701: 'l2tp', 5060: 'sip',
  3671: 'knx', 20002: 'kasa', 38899: 'wiz', 56700: 'lifx', 8899: 'goodwe', 9522: 'sma', 51515: 'jura', 54321: 'miio', 6445: 'midea', 7000: 'gree' };
const COMMON_UDP = [53, 69, 88, 123, 137, 161, 389, 443, 500, 520, 623, 664, 1194, 1434, 1701, 1900, 3391, 3702, 4433, 4500, 5060, 5353, 5683, 5684, 11211, 47808, 51820, 3671, 9999, 20002, 38899, 56700, 8899, 9522, 51515, 54321, 6445, 7000];

// UDP sweeps larger than this count silent ports instead of listing each one.
const LIST_SILENT_MAX = 1024;
// ...but if at most this many stay silent, each gets the full set of protocol handshakes.
const SECOND_PASS_MAX = 64;
/** Parallel UDP probes: modest for short lists, wider for big sweeps (each is one socket). */
const udpConcurrency = (requested, count) => Math.min(requested, count > LIST_SILENT_MAX ? 256 : 64);
const udpTimeout = (timeoutMs) => Math.max(timeoutMs, 1500);
/**
 * Worst-case duration in seconds (every port silent, every retry used): what the dashboard shows
 * before a probe starts. TCP closed ports answer at once, so real TCP times are usually much shorter.
 */
function estimateSeconds({ tcpCount = 0, udpCount = 0, timeoutMs = 1500, concurrency = 400, retries = 1 }) {
  const tcp = Math.ceil(tcpCount / Math.max(1, concurrency)) * (timeoutMs / 1000) * (retries + 1);
  // short lists also run protocol handshakes (IKE, SNMP, QUIC, ...) on each port before the plain payload
  const perPort = retries + 1 + (udpCount <= LIST_SILENT_MAX ? 1 : 0);
  let udp = Math.ceil(udpCount / udpConcurrency(concurrency, udpCount)) * (udpTimeout(timeoutMs) / 1000) * perPort;
  // big sweeps: second pass over up to 64 silent ports, 16 at a time, 6 protocol handshakes each
  if (udpCount > LIST_SILENT_MAX) udp += Math.ceil(SECOND_PASS_MAX / 16) * 6 * (udpTimeout(timeoutMs) / 1000);
  return Math.round(tcp + udp);
}

/** One UDP exchange on a connected socket: open (reply) | closed (ICMP unreachable) | open|filtered. */
function udpOnce(ip, port, payload, timeout) {
  return new Promise((resolve) => {
    const s = dgram.createSocket(net.isIPv6(ip) ? 'udp6' : 'udp4');
    let done = false;
    const finish = (state, data) => { if (done) return; done = true; clearTimeout(t); try { s.close(); } catch { /* */ } resolve({ state, data }); };
    const t = setTimeout(() => finish('open|filtered'), timeout);
    s.on('message', (m) => finish('open', m));
    s.on('error', (e) => finish(e.code === 'ECONNREFUSED' ? 'closed' : 'open|filtered'));
    s.connect(port, ip, (err) => {
      if (err) return finish('open|filtered');
      s.send(payload, (e) => { if (e) finish(e.code === 'ECONNREFUSED' ? 'closed' : 'open|filtered'); });
    });
  });
}

function tcpOnce(ip, port, timeout) {
  return new Promise((resolve) => {
    const s = net.connect({ host: ip, port });
    const done = (state, sock) => { clearTimeout(t); if (!sock) s.destroy(); resolve({ state, sock }); };
    const t = setTimeout(() => done('filtered'), timeout);
    s.once('connect', () => done('open', s));
    s.once('error', (e) => done(e.code === 'ECONNREFUSED' ? 'closed' : 'filtered'));
  });
}

/** Read whatever the server says first (banner), then identify. */
function grabBanner(sock, ms) {
  return new Promise((resolve) => {
    let buf = Buffer.alloc(0);
    const fin = () => { clearTimeout(t); sock.removeAllListeners('data'); sock.destroy(); resolve(buf); };
    const t = setTimeout(fin, ms);
    sock.on('data', (d) => { buf = Buffer.concat([buf, d]); if (buf.length > 512 || /\n/.test(d.toString('latin1'))) fin(); });
    sock.on('error', fin); sock.on('close', fin);
  });
}

function fromBanner(b) {
  const s = b.toString('latin1');
  if (/^SSH-/.test(s)) return { service: 'ssh', detail: s.trim() };
  if (/^RFB \d{3}\.\d{3}/.test(s)) return { service: 'vnc', detail: s.trim() };
  if (/^220[ -].*(ftp|filezilla|vsftpd|proftpd)/i.test(s)) return { service: 'ftp', detail: s.trim() };
  if (/^220[ -].*(smtp|mail|postfix|exim|sendmail|esmtp)/i.test(s)) return { service: 'smtp', detail: s.trim() };
  if (/^220[ -]/.test(s)) return { service: 'smtp', detail: s.trim() };
  if (/^\* OK/i.test(s)) return { service: 'imap', detail: s.trim() };
  if (/^\+OK/.test(s)) return { service: 'pop3', detail: s.trim() };
  if (/^200 .*(nntp|news)/i.test(s)) return { service: 'nntp', detail: s.trim() };
  if (/^"IMPLEMENTATION"/.test(s)) return { service: 'sieve', detail: s.trim() };
  if (b.length > 5 && b[4] === 0x0a && b.readUIntLE(0, 3) === b.length - 4) return { service: 'mysql', detail: s.slice(5, s.indexOf('\0', 5)) };
  if (b[0] === 0xff && b.length >= 3 && b[1] >= 0xfb) return { service: 'telnet', detail: 'telnet option negotiation' };
  if (/^HTTP\/1\.[01]/.test(s)) return { service: 'http', detail: s.split('\r\n')[0] };
  if (/^<stream:/.test(s)) return { service: 'xmpp', detail: '' };
  return { service: null, detail: s.replace(/[^\x20-\x7e]/g, '.').trim().slice(0, 120) };
}

class Probe extends EventEmitter {
  constructor(id, opts, cfg) {
    super();
    this.id = id; this.cfg = cfg;
    this.signal = { aborted: false };
    this.opts = {
      host: String(opts.host || '').trim(),
      tcp: opts.tcp ?? 'common', udp: opts.udp ?? 'common',
      timeoutMs: Math.min(10000, Math.max(200, Number(opts.timeoutMs) || 1500)),
      concurrency: Math.min(2000, Math.max(1, Number(opts.concurrency) || 400)),
      retries: Math.min(5, Math.max(0, Number(opts.retries ?? 1))),
      identify: opts.identify !== false,
    };
    this.state = { id, host: this.opts.host, status: 'pending', phase: null, startedAt: null, finishedAt: null,
      addresses: [], ip: null, tcp: { total: 0, done: 0, open: [], closed: 0, filtered: 0 },
      udp: { total: 0, done: 0, open: [], openFiltered: [], closed: 0, silent: 0 }, error: null, options: this.opts };
  }

  stop() { this.signal.aborted = true; }
  update(force) { const now = Date.now(); if (force || now - (this._last || 0) > 250) { this._last = now; this.emit('update', this.state); } }

  /** Port counts and worst-case time for the options, without running anything. */
  estimate() {
    const tcpCount = this.portList(this.opts.tcp, 'tcp').length;
    const udpCount = this.portList(this.opts.udp, 'udp').length;
    return { tcpCount, udpCount, seconds: estimateSeconds({ tcpCount, udpCount, ...this.opts }), listsSilentUdp: udpCount <= LIST_SILENT_MAX };
  }

  portList(spec, transport) {
    if (spec === 'none' || spec === '') return [];
    if (spec === 'common') return transport === 'tcp' ? parsePorts(COMMON_TCP).map((p) => p.port) : COMMON_UDP;
    if (spec === 'all') return Array.from({ length: 65535 }, (_, i) => i + 1);
    if (spec === '1-1024') return Array.from({ length: 1024 }, (_, i) => i + 1);
    return parsePorts(spec, transport).map((p) => p.port);
  }

  async run() {
    const st = this.state;
    st.status = 'running'; st.startedAt = new Date().toISOString();
    this.update(true);
    try {
      const host = this.opts.host.replace(/^\[|\]$/g, '');
      if (!host) throw new Error('Enter an IP address or host name');
      if (net.isIP(host)) { st.ip = host; st.addresses = [host]; }
      else {
        if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.?$/i.test(host)) throw new Error(`"${host}" is not an IP address or host name`);
        const r = await resolveFresh(host, this.cfg);
        if (!r.addresses.length) throw new Error(`DNS: ${host} did not resolve (${r.error})`);
        st.addresses = r.addresses; st.ip = r.addresses[0]; st.dnsSource = r.source;
      }
      const ip = st.ip;
      // The Exclude list of the scan configuration holds here too
      const { exclusions } = buildTargets(this.cfg.targets, this.cfg.exclude, [], this.cfg.maxHosts);
      if (exclusions.size) {
        await resolveExclusions(exclusions, this.cfg);
        if (exclusions.has(host) || exclusions.hasAddress(ip)) throw new Error(`${host} is excluded from scanning (Exclude list)`);
      }
      if (this.cfg.reverseDns !== false) {
        hostNames(ip, this.cfg).then((r) => { st.ptr = r.names; st.ptrSource = r.source; if (r.mac) st.mac = r.mac; this.update(true); }, () => {});
      }
      const tcpPorts = this.portList(this.opts.tcp, 'tcp');
      const udpPorts = this.portList(this.opts.udp, 'udp');
      st.tcp.total = tcpPorts.length; st.udp.total = udpPorts.length; this.udpCount = udpPorts.length;
      st.phase = 'tcp'; this.update(true);

      // ---- TCP connect scan ----
      const openTcp = [];
      await pool(tcpPorts, this.opts.concurrency, async (port) => {
        let r;
        for (let i = 0; i <= this.opts.retries; i++) {
          r = await tcpOnce(ip, port, this.opts.timeoutMs);
          if (r.state !== 'filtered') break;
        }
        st.tcp.done++;
        if (r.state === 'open') {
          const entry = { port, transport: 'tcp', service: null, detail: '', tls: false };
          st.tcp.open.push(entry); openTcp.push({ entry, sock: r.sock });
          if (this.opts.identify) {
            const b = await grabBanner(r.sock, 2000);
            Object.assign(entry, fromBanner(b), { bannerSeen: b.length > 0 });
          } else r.sock.destroy();
        } else if (r.state === 'closed') st.tcp.closed++; else st.tcp.filtered++;
        this.update();
      }, this.signal);
      st.tcp.open.sort((a, b) => a.port - b.port);

      // ---- identify silent TCP ports: TLS? HTTP? ----
      if (this.opts.identify && !this.signal.aborted) {
        st.phase = 'identify'; this.update(true);
        const hello = { version: 0x0303, tls13: true, supportedVersions: [0x0304, 0x0303, 0x0302, 0x0301],
          ciphers: [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035, 0x000a],
          keyShares: [{ group: 29, key: crypto.randomBytes(32) }] };
        await pool(st.tcp.open.filter((e) => !e.service), 16, async (e) => {
          const held = holdBack('tcp', e.port, null, this.cfg);
          if (held) { e.detail = held; e.notProbed = true; this.update(); return; }
          const t = { host, ip, port: e.port, sni: net.isIP(host) ? null : host, connectTimeout: this.opts.timeoutMs * 2, readTimeout: 4000, connectRetries: 2 };
          const first = PORT_SERVICE[e.port]; // protocols that are never TLS on their port: asked before a TLS hello is sent
          if (ASK_FIRST.has(first) && !DEFAULT_SERVICES[e.port]) {
            const answer = await PLAIN_PROBES[first]({ ...t, connectRetries: 1 }).catch(() => null);
            if (answer) { e.service = first; e.detail = answer.banner; this.update(); return; }
          }
          const home = modules.TCP_PORTS[e.port];
          if (modules.REGISTRY[home]?.industrial) { // nothing but its own protocol, and no TLS hello to a controller that does not know it
            e.service = home;
            if (await modules.load(home).detect({ ...t, connectRetries: 1, transport: 'tcp' }).catch(() => false)) { e.detail = `${modules.labelOf(home)} responded`; e.tls = !!modules.REGISTRY[home].overTLS; } else e.guess = true;
            this.update(); return;
          }
          // smart home devices: asked before a TLS hello is sent, too
          if (modules.REGISTRY[home]?.home && modules.isEnabled(home, this.cfg) && await modules.load(home).detect({ ...t, connectRetries: 1, transport: 'tcp' }).catch(() => false)) {
            e.service = home; e.detail = `${modules.labelOf(home)} responded`; this.update(); return;
          }
          const r = await tlsProbe(t, hello, { stopAtServerHello: true }).catch(() => ({}));
          if (r.tls) {
            e.tls = true;
            const known = DEFAULT_SERVICES[e.port];
            e.service = known && !/^(smtp|imap|pop3|ftp|ldap|postgres|mysql|xmpp|nntp|sieve|rdp)$/.test(known) ? known : 'tls';
            e.detail = r.serverHello ? `TLS server hello (version 0x${(r.serverHello.selectedVersion || r.serverHello.version).toString(16)})` : 'TLS alert response';
          } else {
            // client-speaks-first protocols: ask each one
            const found = await this.identifySilent(t);
            if (found) Object.assign(e, found);
            else { e.service = (!modules.REGISTRY[home]?.home && home) || DEFAULT_SERVICES[e.port] || null; e.guess = !!e.service; if (!e.service && PORT_USE[e.port]) e.detail = `by its number, possibly ${PORT_USE[e.port]}`; }
          }
          this.update();
        }, this.signal);
      }

      // ---- UDP ----
      if (udpPorts.length && !this.signal.aborted) {
        st.phase = 'udp'; this.update(true);
        const big = udpPorts.length > LIST_SILENT_MAX;
        const silentPorts = [];
        await pool(udpPorts, udpConcurrency(this.opts.concurrency, udpPorts.length), async (port) => {
          const r = await this.udpPort(host, ip, port);
          st.udp.done++;
          if (r.state === 'open') st.udp.open.push({ port, transport: 'udp', service: r.service, detail: r.detail || '' });
          else if (r.state === 'closed') st.udp.closed++;
          else if (big && !r.service && !r.held && !UDP_NAMES[port]) { st.udp.silent++; silentPorts.push(port); } // big sweeps: count, don't list
          else st.udp.openFiltered.push({ port, transport: 'udp', service: r.service || UDP_NAMES[port] || null, detail: r.detail || '' });
          this.update();
        }, this.signal);
        // Second pass: when closed ports answered (typical on a LAN) only a few ports stay silent;
        // try every encryption protocol on those, since they ignore the empty probe datagram.
        if (big && silentPorts.length && silentPorts.length <= SECOND_PASS_MAX && !this.signal.aborted) {
          st.phase = 'udp-identify'; this.update(true);
          const timeout = udpTimeout(this.opts.timeoutMs);
          await pool(silentPorts, 16, async (port) => {
            const svc = await udpDetect({ ip: st.ip, host: st.host, port, isName: !net.isIP(st.host), service: null }, { ...this.cfg, connectTimeoutMs: timeout }).catch(() => null);
            if (svc) { st.udp.silent--; st.udp.open.push({ port, transport: 'udp', service: svc, detail: `${modules.labelOf(svc)} responded (second pass)` }); }
            else st.udp.openFiltered.push({ port, transport: 'udp', service: null, detail: 'no reply (open and silent, or filtered)' });
            this.update();
          }, this.signal);
          st.udp.silent = 0;
        }
        st.udp.open.sort((a, b) => a.port - b.port); st.udp.openFiltered.sort((a, b) => a.port - b.port);
      }
      st.status = this.signal.aborted ? 'stopped' : 'completed';
    } catch (e) {
      st.status = 'failed'; st.error = e.message;
    }
    st.phase = null; st.finishedAt = new Date().toISOString();
    this.update(true);
    this.emit('done', st);
    return this;
  }

  /** Silent TCP port that isn't TLS: HTTP, SMB, SQL Server, RDP, PPTP, Kerberos, OpenVPN? */
  async identifySilent(t) {
    const tryHTTP = async () => {
      const askAPI = async (names) => {
        for (const api of names) { const r = await webchecks.checkAPI(api, { ...t, connectRetries: 1 }, false); if (r) return { service: api, detail: r.banner }; }
        return null;
      };
      const own = webchecks.apisFor(t.port, null, this.cfg);
      const admin = await askAPI(own); if (admin) return admin;
      const h = await checkHTTP({ ...t, connectRetries: 1 }).catch(() => ({}));
      const hub = await askAPI(webchecks.apisFor(t.port, null, this.cfg, h).filter((x) => !own.includes(x))); if (hub) return hub;
      const login = h.auth ? ` · asks for ${h.auth.schemes.join('/')} login` : h.login?.kind === 'form' ? ' · login form over HTTP' : h.login ? ' · login page (likely)' : '';
      return h.status != null ? { service: 'http', detail: `HTTP ${h.status}${h.server ? ` · ${h.server}` : ''}${h.location ? ` → ${h.location}` : ''}${login}` } : null;
    };
    // The port's well-known protocol first (fewest odd packets to the server), then HTTP, then the rest
    const order = ['smb', 'mssql', 'pptp', 'kerberos', 'openvpn'];
    if (modules.TCP_PORTS[t.port] && !modules.REGISTRY[modules.TCP_PORTS[t.port]].home && !order.includes(modules.TCP_PORTS[t.port]) && modules.isEnabled(modules.TCP_PORTS[t.port], this.cfg)) order.unshift(modules.TCP_PORTS[t.port]); // SIP
    // A storage, management or camera protocol on its own port (NFS, iSCSI, AFP, RTSP ...): ask it first
    const ask = async (service) => {
      if (!PLAIN_PROBES[service]) return null;
      const answer = await PLAIN_PROBES[service]({ ...t, connectRetries: 1 }).catch(() => null);
      return answer && { service, detail: answer.banner };
    };
    const own = await ask(PORT_SERVICE[t.port]); if (own) return own;
    const known = modules.REGISTRY[modules.TCP_PORTS[t.port]]?.home ? undefined : modules.TCP_PORTS[t.port]; // those have been asked already, and share their ports
    if (known) order.sort((a, b) => (b === known) - (a === known));
    if (!known) { const r = await tryHTTP() || await ask(SECOND_SERVICE[t.port]); if (r) return r; }
    for (const name of order) {
      if (this.signal.aborted) return null;
      const mod = modules.load(name);
      if (!mod || typeof mod.detect !== 'function') continue;
      if (await mod.detect({ ...t, transport: 'tcp' }).catch(() => false)) return { service: name, detail: `${modules.labelOf(name)} responded` };
    }
    if (await isRDP(t).catch(() => false)) return { service: 'rdp', detail: 'RDP (X.224) responded' };
    return known ? tryHTTP() : null;
  }

  /** UDP port: protocol-aware payload when we know one, else an empty datagram. */
  async udpPort(host, ip, port) {
    const held = holdBack('udp', port, null, this.cfg);
    if (held) return { state: 'open|filtered', service: null, detail: held, held: true };
    const timeout = udpTimeout(this.opts.timeoutMs);
    const t = { host, ip, port, transport: 'udp', connectTimeout: timeout, readTimeout: timeout, sni: net.isIP(host) ? null : host };
    const name = modules.UDP_PORTS[port];
    if (name === 'ike') {
      if (await detectIKE(t, { timeout }).catch(() => false)) return { state: 'open', service: 'ike', detail: 'IKE responded' };
    } else if (name && name !== 'wireguard' && modules.isEnabled(name, this.cfg)) {
      const mod = modules.load(name);
      if (mod && typeof mod.detect === 'function' && await mod.detect(t, modules.moduleOpts(this.cfg)).catch(() => false)) {
        return { state: 'open', service: name, detail: `${modules.labelOf(name)} responded` };
      }
    }
    // Unknown port: try every encryption protocol we can talk (IKE, DTLS, QUIC, OpenVPN, SNMP, IPMI)
    // (only for short custom lists: six handshakes per port would make large ranges take hours)
    if (!name && !UDP_PAYLOADS[port] && this.udpCount <= 64) {
      const svc = await udpDetect({ ip, host, port, isName: !net.isIP(host), service: null }, { ...this.cfg, connectTimeoutMs: timeout }).catch(() => null);
      if (svc) return { state: 'open', service: svc, detail: `${modules.labelOf(svc)} responded` };
    }
    const mk = UDP_PAYLOADS[port];
    const payload = (mk && mk()) || Buffer.alloc(0);
    let r;
    for (let i = 0; i <= this.opts.retries; i++) {
      r = await udpOnce(ip, port, payload, timeout);
      if (r.state !== 'open|filtered') break;
    }
    if (r.state === 'open') {
      const txt = r.data.toString('latin1').replace(/[^\x20-\x7e]/g, '.').slice(0, 100);
      return { state: 'open', service: name || UDP_NAMES[port] || null, detail: `${r.data.length}-byte reply: ${txt}` };
    }
    return { state: r.state, service: name || UDP_NAMES[port] || null,
      detail: name === 'wireguard' ? 'WireGuard never answers unauthenticated probes' : r.state === 'open|filtered' ? 'no reply (open and silent, or filtered)' : '' };
  }
}

/**
 * Add "host:ports" to the targets text. An existing line for exactly the same host
 * (with or without ports) is replaced; otherwise the line is appended.
 */
function applyToTargets(targetsText, host, ports, formatPorts) {
  const spec = host.includes(':') ? `[${host}]` : host;
  const line = `${spec}:${formatPorts(ports)}`;
  const lines = String(targetsText || '').replace(/\n+$/, '').split('\n');
  const same = (l) => {
    const t = l.replace(/#.*/, '').trim();
    if (!t) return false;
    const h = t.startsWith('[') ? t.slice(1, t.indexOf(']')) : (t.includes(':') && !net.isIPv6(t) ? t.slice(0, t.indexOf(':')) : t);
    return h.trim().toLowerCase() === host.toLowerCase();
  };
  const idx = lines.findIndex(same);
  let replaced = null;
  if (idx >= 0) { replaced = lines[idx]; lines[idx] = line; } else lines.push(line);
  return { text: lines.join('\n') + '\n', line, replaced };
}

module.exports = { Probe, applyToTargets, estimateSeconds, udpConcurrency, COMMON_TCP, COMMON_UDP, fromBanner, LIST_SILENT_MAX };
