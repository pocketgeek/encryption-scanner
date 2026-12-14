'use strict';
// Target and port list parsing.
const net = require('net');

const ipToInt = (ip) => ip.split('.').reduce((a, o) => a * 256 + Number(o), 0);
const intToIp = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');

// Services that only exist over UDP: "161/snmp" means UDP without writing "/udp".
const UDP_SERVICES = new Set(['ike', 'ipmi', 'snmp', 'quic', 'dtls', 'wireguard', 'ntp', 'dns-udp']);

/**
 * Parse ports like "443, 8443, 1000-1010, 2525/smtp, 161/udp, 500/udp/ike, 623/ipmi, 1194/tcp/openvpn".
 * Returns [{ port, service|null, transport: 'tcp'|'udp' }] (deduplicated per transport+port).
 * `defaultTransport` applies to entries without /tcp or /udp (and without a UDP-only service).
 */
function parsePorts(spec, defaultTransport = 'tcp') {
  const out = new Map();
  // tolerate spaces around "-" and "/" ("80 - 443", "25 / smtp")
  const norm = String(spec || '').replace(/\s*([-/])\s*/g, '$1');
  for (const raw of norm.split(/[\s,]+/).filter(Boolean)) {
    const [range, ...rest] = raw.split('/');
    let transport = null; let service = null;
    for (const r of rest) {
      const v = r.toLowerCase();
      if (v === 'tcp' || v === 'udp') transport = v;
      else if (/^[a-z0-9][a-z0-9-]*$/.test(v)) service = v;
      else throw new Error(`Bad port spec "${raw}"`);
    }
    if (!transport) transport = service && UDP_SERVICES.has(service) ? 'udp' : defaultTransport;
    const m = range.match(/^(\d+)(?:-(\d+))?$/);
    if (!m) throw new Error(`Bad port spec "${raw}"`);
    const a = Number(m[1]); const b = Number(m[2] || m[1]);
    if (a < 1 || b > 65535 || a > b) throw new Error(`Bad port range "${raw}"`);
    for (let p = a; p <= b; p++) {
      const key = `${transport}/${p}`;
      out.set(key, { port: p, transport, service: service || out.get(key)?.service || null });
    }
  }
  return [...out.values()];
}
const portKey = (p) => `${p.transport || 'tcp'}/${p.port}`;
/** Format a port list compactly: "22,80-82,443,161/udp" (service hints kept). */
function formatPorts(list) {
  const parts = [];
  const sorted = [...list].sort((a, b) => (a.transport === b.transport ? a.port - b.port : a.transport === 'tcp' ? -1 : 1));
  for (let i = 0; i < sorted.length; i++) {
    const p = sorted[i];
    let j = i;
    while (!p.service && j + 1 < sorted.length && !sorted[j + 1].service && sorted[j + 1].transport === p.transport && sorted[j + 1].port === sorted[j].port + 1) j++;
    const range = j > i + 1 ? `${p.port}-${sorted[j].port}` : String(p.port);
    if (j === i + 1) j = i; // two in a row: list separately
    parts.push(range + (p.transport === 'udp' ? '/udp' : '') + (p.service ? `/${p.service}` : ''));
    i = j;
  }
  return parts.join(',');
}

/**
 * Parse one target line. Forms:
 *   10.0.0.0/24   10.0.0.5   10.0.0.10-10.0.0.40   10.0.0.10-40
 *   host.example.com   [2001:db8::1]   2001:db8::1
 * Optional suffix ":443,8443" (or "]:443" for IPv6) restricts ports for that entry.
 */
function parseTargetLine(line) {
  line = line.replace(/#.*/, '').trim();
  if (!line) return null;
  let hostPart = line; let ports = null;
  const v6 = line.match(/^\[([^\]]+)\]\s*(?::(.*))?$/);
  if (v6) { hostPart = v6[1]; ports = v6[2] ?? null; }
  else if (!net.isIPv6(line)) {
    const i = line.indexOf(':');
    if (i >= 0) { hostPart = line.slice(0, i); ports = line.slice(i + 1); }
  }
  hostPart = hostPart.trim().replace(/\s*-\s*/g, '-'); // "10.0.0.1 - 50"
  if (!hostPart) throw new Error(`missing host before ":"`);
  if (ports !== null) {
    if (!ports.trim()) throw new Error(`no ports after ":" (use e.g. ${hostPart}:443, ${hostPart}:80-443 or ${hostPart}:22,80-90,443)`);
    ports = parsePorts(ports);
  }
  return { spec: hostPart, ports };
}

function expandSpec(spec, maxHosts) {
  if (net.isIPv6(spec)) return [{ host: spec, isName: false }];
  let m = spec.match(/^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/);
  if (m) {
    if (!net.isIPv4(m[1])) throw new Error(`Bad IP in ${spec}`);
    const bits = Number(m[2]);
    if (bits > 32) throw new Error(`Bad prefix in ${spec}`);
    const size = 2 ** (32 - bits);
    if (size > maxHosts) throw new Error(`${spec} has ${size} addresses; limit is ${maxHosts} (raise "maxHosts" in config)`);
    const base = Math.floor(ipToInt(m[1]) / size) * size;
    const out = [];
    // Skip network/broadcast for /30 and larger
    const first = size > 2 ? 1 : 0; const last = size > 2 ? size - 1 : size;
    for (let i = first; i < last; i++) out.push({ host: intToIp(base + i), isName: false });
    return out;
  }
  m = spec.match(/^(\d+\.\d+\.\d+\.\d+)-(\d+\.\d+\.\d+\.\d+|\d{1,3})$/);
  if (m) {
    const a = ipToInt(m[1]);
    const b = m[2].includes('.') ? ipToInt(m[2]) : Math.floor(a / 256) * 256 + Number(m[2]);
    if (b < a) throw new Error(`Bad range ${spec}`);
    if (b - a + 1 > maxHosts) throw new Error(`${spec} exceeds host limit ${maxHosts}`);
    const out = [];
    for (let i = a; i <= b; i++) out.push({ host: intToIp(i), isName: false });
    return out;
  }
  if (net.isIPv4(spec)) return [{ host: spec, isName: false }];
  if (/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.?$/i.test(spec)) return [{ host: spec.replace(/\.$/, ''), isName: true }];
  throw new Error(`Unrecognised target "${spec}"`);
}

/** Build the endpoint list. Returns { hosts: [{host,isName,ports}], errors: [] }. */
function buildTargets(targetsText, excludeText, defaultPorts, maxHosts = 65536) {
  const errors = [];
  const exclude = new Set();
  for (const line of String(excludeText || '').split('\n')) {
    try { const t = parseTargetLine(line); if (t) for (const h of expandSpec(t.spec, maxHosts)) exclude.add(h.host); }
    catch (e) { errors.push(e.message); }
  }
  const hosts = new Map();
  const lines = String(targetsText || '').split('\n');
  for (let ln = 0; ln < lines.length; ln++) {
    const line = lines[ln];
    const where = `Targets line ${ln + 1} ("${line.trim()}")`;
    let t;
    try { t = parseTargetLine(line); } catch (e) { errors.push(`${where}: ${e.message}`); continue; }
    if (!t) continue;
    let list;
    try { list = expandSpec(t.spec, maxHosts); } catch (e) { errors.push(`${where}: ${e.message}`); continue; }
    for (const h of list) {
      if (exclude.has(h.host)) continue;
      const cur = hosts.get(h.host) || { ...h, ports: new Map() };
      for (const p of t.ports || defaultPorts) {
        const k = portKey(p);
        cur.ports.set(k, { port: p.port, transport: p.transport || 'tcp', service: p.service || cur.ports.get(k)?.service || null });
      }
      if (t.ports) cur.explicit = true;
      hosts.set(h.host, cur);
    }
    if (hosts.size > maxHosts) { errors.push(`Host limit ${maxHosts} exceeded`); break; }
  }
  return {
    hosts: [...hosts.values()].map((h) => ({ host: h.host, isName: h.isName, explicit: !!h.explicit, ports: [...h.ports.values()] })),
    errors,
  };
}

module.exports = { parsePorts, formatPorts, portKey, buildTargets, parseTargetLine, expandSpec, UDP_SERVICES };
