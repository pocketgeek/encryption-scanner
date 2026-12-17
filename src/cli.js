#!/usr/bin/env node
'use strict';
// Command-line scan of a single endpoint:  node src/cli.js host[:port] [--service smtp] [--sni name] [--json]
const net = require('net');
const { EndpointAnalyzer } = require('./analyzer');
const store = require('./store');
const { holdBack } = require('./guard');
const { UDP_SERVICES } = require('./targets');
const { resolveFresh, hostNames } = require('./dns');
const { analyzeIKEEndpoint, analyzeUDPModule, analyzeSites } = require('./analyzer');

async function main() {
  const args = process.argv.slice(2);
  if (!args.length) { console.error('usage: node src/cli.js host[:port] [--udp] [--service smtp|ssh|rdp|ike|smb|mssql|vnc|ipmi|snmp|quic|dtls|openvpn|sip|sqlbrowser|l2tp|esphome|knx|hubitat|...] [--sni name] [--industrial] [--json] [--quick]'); process.exit(2); }
  const opt = (n) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : null; };
  let target = args[0]; let port = 443;
  const v6 = target.match(/^\[(.+)\](?::(\d+))?$/);
  if (v6) { target = v6[1]; port = Number(v6[2] || 443); }
  else if (!net.isIPv6(target) && target.includes(':')) { [target, port] = [target.split(':')[0], Number(target.split(':')[1])]; }
  const isName = !net.isIP(target);
  const cfg = { ...store.DEFAULT_CONFIG };
  if (args.includes('--industrial')) cfg.checkIndustrial = true; // Modbus, Modbus Security, Siemens S7, OPC UA, BACnet
  if (args.includes('--quick')) { cfg.enumerateCiphers = false; cfg.serverPreference = false; cfg.enumerateGroups = false; }
  const dns = await resolveFresh(target, cfg);
  if (!dns.addresses.length) { console.error(`DNS: ${target} did not resolve (${dns.error})`); process.exit(1); }
  if (isName) process.stderr.write(`DNS: ${target} -> ${dns.addresses.join(', ')} (${dns.source}, uncached); using ${dns.addresses[0]}\n`);
  const t = { host: target, ip: dns.addresses[0], port, service: opt('--service'), sni: opt('--sni') || (isName ? target : null),
    hostIsName: isName, connectTimeout: cfg.connectTimeoutMs, readTimeout: cfg.readTimeoutMs };
  // names of the address (reverse DNS / mDNS / NetBIOS), as a scan would have: shown, and used e.g. as SMB's NetBIOS called name
  const nm = await hostNames(t.ip, cfg).catch(() => ({ names: [] }));
  t.names = nm.names;
  if (nm.names.length) process.stderr.write(`Names of ${t.ip}: ${nm.names.join(', ')} (${nm.source})\n`);
  const ctx = { log: (m) => process.stderr.write(`${m}\n`) };
  const udp = args.includes('--udp') || UDP_SERVICES.has(opt('--service'));
  const udpSvc = opt('--service') || require('./modules').UDP_PORTS[port];
  if (udp && !udpSvc) { console.error('UDP needs --service (ike, ipmi, snmp, quic, dtls, openvpn, wireguard, kerberos, sqlbrowser, sip, l2tp, knx, kasa, lifx, wiz, sma, goodwe, jura, miio, midea, gree, bacnet)'); process.exit(2); }
  const held = udp && holdBack('udp', port, opt('--service'), cfg);
  if (held) { console.log(held); return; }
  const r = !udp ? await new EndpointAnalyzer(t, cfg, ctx).run()
    : udpSvc === 'ike' ? await analyzeIKEEndpoint(t, cfg, ctx) : await analyzeUDPModule(udpSvc, t, cfg, ctx);
  // Other sites on the same address and port, as a scan would look for: under the address's
  // reverse-lookup names and, for a host name, without a server name. Not with an explicit --sni.
  const more = !udp && !opt('--sni') ? await analyzeSites({ ip: t.ip, port, names: t.names, nameless: isName,
    connectTimeout: t.connectTimeout, readTimeout: t.readTimeout }, [r], cfg, ctx) : [];
  if (args.includes('--json')) { console.log(JSON.stringify(more.length ? { ...r, sites: more } : r, null, 2)); return; }
  show(r);
  for (const s of more) show(s);
}

function show(r) {
  console.log(`\n${r.host}:${r.port}  service=${r.service}  grade=${r.grade}  probes=${r.probes}  ${(r.durationMs / 1000).toFixed(1)}s`);
  if (r.found) console.log(r.found === 'name' ? `Found under a reverse-lookup name of ${r.ip || 'the address'}` : 'The address itself, without a server name');
  if (r.error) console.log(`ERROR: ${r.error}`);
  if (r.proto || r.plaintext || r.http) {
    if (r.proto) console.log(`${r.proto.label}: protocols=${r.proto.protocolList.join(',') || '-'} encrypted=${r.proto.encrypted} tlsInside=${r.proto.tls}\n` + JSON.stringify(r.proto.details, null, 1));
    if (r.http) console.log('HTTP:', JSON.stringify(r.http));
    if (r.plaintext) console.log(`No encryption: ${r.service}${r.banner ? `\n${r.banner}` : ''}`);
    if (!r.tls) {
      console.log('\nFindings:');
      for (const f of r.findings || []) console.log(`  [${f.severity}] ${f.title}${f.detail ? ' - ' + f.detail : ''}`);
      return;
    }
  }
  if (r.ssh) {
    const s = r.ssh;
    console.log(`Banner: ${s.banner}  SSH-1=${s.ssh1} SSH-2=${s.ssh2}`);
    for (const [k, list] of Object.entries(s.algorithms || {})) {
      console.log(`\n${k}:`);
      for (const a of list) console.log(`  ${a.name.padEnd(42)} ${a.strength.padEnd(10)} ${a.reasons.join(', ')}`);
    }
    console.log('\nHost keys:');
    for (const k of s.hostKeys) console.log(`  ${k.alg.padEnd(22)} ${k.keyType} ${k.bits}  ${k.fingerprint}  (via ${k.kex})`);
    console.log('Features:', JSON.stringify(s.features));
    if (s.errors.length) console.log('Errors:', s.errors);
    console.log('\nFindings:');
    for (const f of r.findings) console.log(`  [${f.severity}] ${f.title}${f.detail ? ' - ' + f.detail : ''}`);
    return;
  }
  if (r.ike || r.rdp) {
    const { ike, rdp } = r;
    if (rdp) console.log('RDP:', JSON.stringify({ negotiation: rdp.negotiation, preferred: rdp.preferred, nlaRequired: rdp.nlaRequired, standardSecurity: rdp.standardSecurity && { ...rdp.standardSecurity, serverKey: rdp.standardSecurity.serverKey && { type: rdp.standardSecurity.serverKey.type, bits: rdp.standardSecurity.serverKey.bits } }, encryptionMethods: rdp.encryptionMethods, errors: rdp.errors }, null, 1));
    if (ike) {
      const v2 = ike.ikev2;
      console.log(`IKEv2 supported=${v2.supported}`);
      if (v2.supported) for (const k of ['encryption', 'prf', 'integrity', 'dhGroups']) console.log(`  ${k}: ${v2[k].map((x) => `${x.name}[${x.strength}]`).join(', ')}`);
      console.log(`IKEv1 supported=${ike.ikev1.supported} aggressive=${JSON.stringify(ike.ikev1.aggressiveMode)}`);
      for (const t of ike.ikev1.transforms) console.log(`  ${t.enc}/${t.hash}/${t.auth}/${t.group} [${t.strength}]`);
      console.log('Vendor IDs:', ike.vendorIds.map((v) => v.name || v.hex).join(', '));
    }
    if (!r.tls) {
      console.log('\nFindings:');
      for (const f of r.findings) console.log(`  [${f.severity}] ${f.title}${f.detail ? ' - ' + f.detail : ''}`);
      return;
    }
  }
  if (!r.tls) { console.log(r.note || 'no TLS'); return; }
  for (const [p, v] of Object.entries(r.protocols)) {
    console.log(`\n${p}: ${v.supported ? 'SUPPORTED' : 'no'}${v.preference ? ` (order: ${v.preference})` : ''}`);
    for (const c of v.ciphers) {
      const kx = c.kxDetail ? ` ${c.kxDetail.type}${c.kxDetail.bits ? ' ' + c.kxDetail.bits : ''}${c.kxDetail.name ? ' ' + c.kxDetail.name : ''}` : '';
      console.log(`  ${c.hex}  ${c.name.padEnd(48)} ${c.strength.padEnd(10)}${kx}`);
    }
  }
  if (r.groups.legacy) console.log(`\nGroups (<=1.2): ${r.groups.legacy.map((g) => g.name).join(', ')}`);
  if (r.groups.tls13) console.log(`Groups (1.3):  ${r.groups.tls13.map((g) => g.name).join(', ')}`);
  console.log('\nFeatures:', JSON.stringify(r.features));
  if (r.cert) {
    for (const [i, c] of r.cert.chain.entries()) console.log(`Cert #${i}: ${c.subject?.text}  issuer=${c.issuer?.text}  ${c.key?.type}-${c.key?.bits}  ${c.signatureAlgorithm}  ${c.notAfter}`);
    console.log(`Cert source: ${r.cert.source}  hostMatch=${r.cert.hostMatch}`);
  }
  console.log('\nFindings:');
  for (const f of r.findings) console.log(`  [${f.severity}] ${f.title}${f.detail ? ' - ' + f.detail : ''}`);
}
main().catch((e) => { console.error(e); process.exit(1); });
