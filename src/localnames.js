'use strict';
// Names of devices on the local network that have no DNS PTR record:
//  * NetBIOS node status (UDP 137): the name Windows machines, Samba servers and many NAS
//    devices announce.
//  * mDNS (UDP 5353): a PTR query for the address sent straight to the device, which
//    Bonjour/Avahi responders (Macs, Linux, printers, phones, IoT devices) answer by unicast.
// Only used for private, link-local and loopback addresses; no dependencies.
const net = require('net');
const crypto = require('crypto');
const { udpExchange } = require('./udp');

/** RFC 1918 / CGNAT / link-local / loopback / IPv6 ULA and link-local. */
function isLocalAddress(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
  }
  if (net.isIPv6(ip)) return /^(fc|fd|fe8|fe9|fea|feb)/i.test(ip) || ip === '::1';
  return false;
}

// ---- NetBIOS node status (RFC 1002 4.2.17/18)
function nbstatQuery(id) {
  const name = Buffer.alloc(34);
  name[0] = 32;
  const raw = Buffer.alloc(16, 0); raw[0] = 0x2a; // "*" padded with NULs
  for (let i = 0; i < 16; i++) { name[1 + i * 2] = 0x41 + (raw[i] >> 4); name[2 + i * 2] = 0x41 + (raw[i] & 0xf); }
  // name[33] = 0 terminator already
  const hdr = Buffer.alloc(12); hdr.writeUInt16BE(id, 0); hdr.writeUInt16BE(1, 4);
  return Buffer.concat([hdr, name, Buffer.from([0x00, 0x21, 0x00, 0x01])]);
}
/** Parse a node status response: { names: [{ name, suffix, group }], mac }. */
function parseNbstat(buf) {
  let p = 12;
  if (buf.length < p + 1) return null;
  // answer name: length-prefixed labels
  while (p < buf.length && buf[p] !== 0) { if ((buf[p] & 0xc0) === 0xc0) { p += 1; break; } p += buf[p] + 1; }
  p += 1;
  if (buf.readUInt16BE(p) !== 0x21) return null;
  p += 10; // type, class, ttl, rdlength
  const n = buf[p]; p += 1;
  const names = [];
  for (let i = 0; i < n && p + 18 <= buf.length; i++, p += 18) {
    names.push({ name: buf.toString('latin1', p, p + 15).replace(/[\s\0]+$/, ''), suffix: buf[p + 15], group: !!(buf.readUInt16BE(p + 16) & 0x8000) });
  }
  const mac = p + 6 <= buf.length ? [...buf.subarray(p, p + 6)].map((b) => b.toString(16).padStart(2, '0')).join(':') : null;
  return { names, mac: mac === '00:00:00:00:00:00' ? null : mac };
}
async function netbiosName(ip, timeout = 1200) {
  if (!net.isIPv4(ip)) return null;
  const id = crypto.randomBytes(2).readUInt16BE(0);
  const r = await udpExchange({ ip }, 137, nbstatQuery(id), (m) => m.length > 56 && m.readUInt16BE(0) === id, { timeout, tries: 2 });
  if (!r.data) return null;
  const st = parseNbstat(r.data);
  // the workstation/server name: a unique (non-group) name with suffix 0x00 or 0x20
  const pick = st && (st.names.find((x) => !x.group && x.suffix === 0x00) || st.names.find((x) => !x.group && x.suffix === 0x20));
  return pick ? { name: pick.name, mac: st.mac } : null;
}

// ---- mDNS reverse lookup (RFC 6762 6.7 legacy unicast query)
function arpaName(ip) {
  if (net.isIPv4(ip)) return `${ip.split('.').reverse().join('.')}.in-addr.arpa`;
  const full = ip.includes('::') ? (() => {
    const [h, t] = ip.split('::'); const hs = h ? h.split(':') : []; const ts = t ? t.split(':') : [];
    return [...hs, ...Array(8 - hs.length - ts.length).fill('0'), ...ts];
  })() : ip.split(':');
  return `${full.map((x) => x.padStart(4, '0')).join('').split('').reverse().join('.')}.ip6.arpa`;
}
function encodeName(name) {
  return Buffer.concat([...name.split('.').map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, 'latin1')])), Buffer.from([0])]);
}
function readName(buf, p, depth = 0) {
  const labels = []; let end = -1;
  while (p < buf.length && depth < 20) {
    const len = buf[p];
    if (len === 0) { p += 1; break; }
    if ((len & 0xc0) === 0xc0) { if (end < 0) end = p + 2; p = ((len & 0x3f) << 8) | buf[p + 1]; depth++; continue; }
    labels.push(buf.toString('utf8', p + 1, p + 1 + len)); p += len + 1;
  }
  return { name: labels.join('.'), next: end >= 0 ? end : p };
}
async function mdnsName(ip, timeout = 1200) {
  const id = crypto.randomBytes(2).readUInt16BE(0);
  const hdr = Buffer.alloc(12); hdr.writeUInt16BE(id, 0); hdr.writeUInt16BE(1, 4);
  const q = Buffer.concat([hdr, encodeName(arpaName(ip)), Buffer.from([0x00, 0x0c, 0x00, 0x01])]); // PTR, IN
  const r = await udpExchange({ ip }, 5353, q, (m) => m.length > 12 && (m[2] & 0x80) !== 0 && m.readUInt16BE(6) > 0, { timeout, tries: 2 });
  if (!r.data) return null;
  const b = r.data;
  try {
    let p = 12;
    for (let i = 0; i < b.readUInt16BE(4); i++) { p = readName(b, p).next + 4; }
    for (let i = 0; i < b.readUInt16BE(6); i++) {
      const owner = readName(b, p); p = owner.next;
      const type = b.readUInt16BE(p); const rdlen = b.readUInt16BE(p + 8); p += 10;
      if (type === 12) return { name: readName(b, p).name.replace(/\.$/, '') };
      p += rdlen;
    }
  } catch { /* malformed */ }
  return null;
}

/**
 * Local names of an address: [{ name, source: 'mdns' | 'netbios' }], mDNS first. Also returns the
 * MAC address NetBIOS reports, when it reports one.
 */
async function localNames(ip, timeout = 1200) {
  if (!isLocalAddress(ip)) return { names: [] };
  const [m, n] = await Promise.all([mdnsName(ip, timeout).catch(() => null), netbiosName(ip, timeout).catch(() => null)]);
  const names = [];
  if (m && m.name) names.push({ name: m.name, source: 'mdns' });
  if (n && n.name && !names.some((x) => x.name.split('.')[0].toLowerCase() === n.name.toLowerCase())) names.push({ name: n.name, source: 'netbios' });
  return { names, mac: n?.mac || null };
}

module.exports = { localNames, netbiosName, mdnsName, isLocalAddress, arpaName, parseNbstat, nbstatQuery };
