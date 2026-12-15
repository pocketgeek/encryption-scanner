'use strict';
// Registry of non-TLS protocol modules. Each module exports
//   detect(target) -> bool
//   analyze(target, opts) -> { service, encrypted, protocolList, details, findings, tls?, error?, inconclusive? }
//     (inconclusive: why the protocol answered but its security could not be seen; such a result gets no grade, or '?' when it is encrypted)
// and optionally wrap(sock, target) so the TLS engine can run through the protocol
// (SQL Server TDS, VNC VeNCrypt, OpenVPN control channel).
// Modules are loaded lazily; a missing module is reported, never fatal.

const range = (a, b) => Array.from({ length: b - a + 1 }, (_, i) => a + i);

const REGISTRY = {
  smb:       { path: './smb/smb', label: 'SMB', tcp: [445, 139] },
  mssql:     { path: './mssql/mssql', label: 'SQL Server', tcp: [1433] },
  kerberos:  { path: './kerberos/kerberos', label: 'Kerberos', tcp: [88], udp: [] },
  vnc:       { path: './vnc/vnc', label: 'VNC', tcp: range(5900, 5910) },
  pptp:      { path: './pptp/pptp', label: 'PPTP', tcp: [1723] },
  openvpn:   { path: './openvpn/openvpn', label: 'OpenVPN', tcp: [1194], udp: [1194] },
  ipmi:      { path: './ipmi/ipmi', label: 'IPMI', udp: [623] },
  snmp:      { path: './snmp/snmp', label: 'SNMP', udp: [161] },
  dtls:      { path: './dtls/dtls', label: 'DTLS', udp: [3391, 4433, 5684] },
  quic:      { path: './quic/quic', label: 'QUIC', udp: [443] },
  wireguard: { path: './wireguard/wireguard', label: 'WireGuard', udp: [51820] },
};

const TCP_PORTS = {}; const UDP_PORTS = {};
for (const [name, m] of Object.entries(REGISTRY)) {
  for (const p of m.tcp || []) TCP_PORTS[p] = name;
  for (const p of m.udp || []) UDP_PORTS[p] = name;
}
UDP_PORTS[500] = 'ike'; UDP_PORTS[4500] = 'ike';

const cache = new Map();
function load(name) {
  if (cache.has(name)) return cache.get(name);
  const m = REGISTRY[name];
  let mod = null;
  if (m) {
    try { mod = require(m.path); } catch (e) { if (e.code !== 'MODULE_NOT_FOUND') throw e; }
  }
  cache.set(name, mod);
  return mod;
}

/** Which module (if any) handles this endpoint: explicit hint first, then well-known port. */
function moduleFor(transport, port, hint, cfg = {}) {
  const enabled = (n) => n && REGISTRY[n] && cfg.modules?.[n] !== false;
  if (hint && REGISTRY[hint]) return enabled(hint) ? hint : null;
  if (hint) return null; // some other explicit service (https, smtp ...)
  const n = transport === 'udp' ? UDP_PORTS[port] : TCP_PORTS[port];
  return n !== 'ike' && enabled(n) ? n : null;
}

/** Options passed to every module's analyze(). */
function moduleOpts(cfg, ctx = {}) {
  const list = (s) => String(s || '').split(/[\s,]+/).filter(Boolean);
  // community strings may contain spaces: split on commas and new lines only
  const communities = (s) => String(s || '').split(/[,\n]/).map((x) => x.trim()).filter(Boolean);
  return {
    signal: ctx.signal, timeout: Math.min(cfg.readTimeoutMs || 4000, 6000), delay: cfg.probeDelayMs || 0,
    enumerate: cfg.enumerateCiphers !== false,
    snmpCommunities: communities(cfg.snmpCommunities),
    wireguardPublicKey: cfg.wireguardPublicKey || undefined,
    realm: cfg.kerberosRealm || undefined,
  };
}

const labelOf = (name) => REGISTRY[name]?.label || (name === 'ike' ? 'IKE' : name);

module.exports = { REGISTRY, TCP_PORTS, UDP_PORTS, load, moduleFor, moduleOpts, labelOf };
