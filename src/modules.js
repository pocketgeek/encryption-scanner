'use strict';
// Registry of non-TLS protocol modules. Each module exports
//   detect(target) -> bool
//   analyze(target, opts) -> { service, encrypted, protocolList, details, findings, tls?, error?, inconclusive? }
//     (inconclusive: why the protocol answered but its security could not be seen; such a result gets no grade, or '?' when it is encrypted)
// and optionally wrap(sock, target) so the TLS engine can run through the protocol
// (SQL Server TDS, VNC VeNCrypt, OpenVPN control channel). A protocol that starts with TLS right
// away has overTLS in the registry instead, and analyze() sets otherTLS (why) when the port speaks
// TLS but not that protocol.
// Modules are loaded lazily; a missing module is reported, never fatal.

const range = (a, b) => Array.from({ length: b - a + 1 }, (_, i) => a + i);

const REGISTRY = {
  smb:       { path: './smb/smb', label: 'SMB', tcp: [445, 139] },
  mssql:     { path: './mssql/mssql', label: 'SQL Server', tcp: [1433] },
  kerberos:  { path: './kerberos/kerberos', label: 'Kerberos', tcp: [88], udp: [] },
  vnc:       { path: './vnc/vnc', label: 'VNC', tcp: range(5900, 5910) },
  pptp:      { path: './pptp/pptp', label: 'PPTP', tcp: [1723] },
  openvpn:   { path: './openvpn/openvpn', label: 'OpenVPN', tcp: [1194], udp: [1194] },
  ipmi:      { path: './ipmi/ipmi', label: 'IPMI', udp: [623, 664] },
  snmp:      { path: './snmp/snmp', label: 'SNMP', udp: [161] },
  dtls:      { path: './dtls/dtls', label: 'DTLS', udp: [3391, 4433, 5684] },
  quic:      { path: './quic/quic', label: 'QUIC', udp: [443] },
  wireguard: { path: './wireguard/wireguard', label: 'WireGuard', udp: [51820] },
  sqlbrowser: { path: './mssql/browser', label: 'SQL Server Browser', udp: [1434] },
  sip:       { path: './sip/sip', label: 'SIP', tcp: [5060], udp: [5060] },
  l2tp:      { path: './l2tp/l2tp', label: 'L2TP', udp: [1701] },
  // Industrial and building control: only with the option checkIndustrial, which is off by default (see guard.js)
  modbus:    { path: './industrial/modbus', label: 'Modbus', tcp: [502, 1502, 6607], industrial: true },
  'modbus-tls': { path: './industrial/modbustls', label: 'Modbus Security', tcp: [802], industrial: true, overTLS: true },
  s7:        { path: './industrial/s7', label: 'Siemens S7', tcp: [102], industrial: true },
  opcua:     { path: './industrial/opcua', label: 'OPC UA', tcp: [4840], industrial: true },
  bacnet:    { path: './industrial/bacnet', label: 'BACnet', udp: [47808], industrial: true },
  // Home automation devices (the hubs are in hubs.js): one option for all, checkHomeAutomation, which is on by default.
  // Their TCP ports are not theirs alone: without a service hint they are asked first, and the port is examined like any other when they do not answer.
  esphome:   { path: './home/esphome', label: 'ESPHome', tcp: [6053], home: true },
  homekit:   { path: './home/homekit', label: 'HomeKit', tcp: [51826, 21063, 21064, 21065], home: true },
  kasa:      { path: './home/kasa', label: 'TP-Link Kasa/Tapo', tcp: [9999], udp: [9999, 20002], home: true },
  tuya:      { path: './home/tuya', label: 'Tuya', tcp: [6668], home: true },
  yeelight:  { path: './home/yeelight', label: 'Yeelight', tcp: [55443], home: true },
  lifx:      { path: './home/lifx', label: 'LIFX', udp: [56700], home: true },
  wiz:       { path: './home/wiz', label: 'WiZ', udp: [38899], home: true },
  heos:      { path: './home/heos', label: 'HEOS', tcp: [1255], home: true },
  adb:       { path: './home/adb', label: 'Android debugging (ADB)', tcp: [5555], home: true },
  smarter:   { path: './home/smarter', label: 'Smarter kettle or coffee machine', tcp: [2081], home: true },
  bravia:    { path: './home/bravia', label: 'Sony Simple IP control', tcp: [20060], home: true },
  jura:      { path: './home/jura', label: 'JURA coffee machine', udp: [51515], home: true },
  miio:      { path: './home/miio', label: 'Xiaomi miIO', udp: [54321], home: true },
  midea:     { path: './home/midea', label: 'Midea', udp: [6445], home: true },
  gree:      { path: './home/gree', label: 'Gree', udp: [7000], home: true },
  knx:       { path: './home/knx', label: 'KNX', udp: [3671], home: true },
  sma:       { path: './home/sma', label: 'SMA Speedwire', udp: [9522], home: true },
  goodwe:    { path: './home/goodwe', label: 'GoodWe', udp: [8899], home: true },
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

/** Is this module switched on? Industrial ones share one option, which must be set, and those of home automation another; the others are on unless switched off. */
const isEnabled = (name, cfg = {}) => (REGISTRY[name]?.industrial ? cfg.checkIndustrial === true : REGISTRY[name]?.home ? cfg.checkHomeAutomation !== false : cfg.modules?.[name] !== false);

/** Which module (if any) handles this endpoint: explicit hint first, then well-known port. */
function moduleFor(transport, port, hint, cfg = {}) {
  const enabled = (n) => n && REGISTRY[n] && isEnabled(n, cfg);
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

module.exports = { REGISTRY, TCP_PORTS, UDP_PORTS, load, isEnabled, moduleFor, moduleOpts, labelOf };
