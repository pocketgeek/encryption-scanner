'use strict';
// Uncached DNS resolution.
//  * A brand-new c-ares Resolver per lookup, so Node's own query cache is always empty.
//  * Queries go straight to the upstream DNS servers, bypassing local caching stubs:
//    if /etc/resolv.conf points at systemd-resolved (127.0.0.53/54), the real upstream
//    servers are read from /run/systemd/resolve/resolv.conf instead.
//  * Split DNS: with systemd-resolved, each network's own DNS servers and domains are read
//    (resolvectl --json). Names under a network's domain go to that network's servers first
//    (e.g. a VPN's internal zone); reverse lookups ask every network's servers in parallel
//    and take the best answer, since LAN/VPN PTR zones usually live on a non-default link.
//  * Configured servers (config.dnsServers) override all of this.
//  * Names only in /etc/hosts (e.g. "localhost") fall back to the system resolver.
const dns = require('dns');
const fs = require('fs');
const net = require('net');
const { execFile } = require('child_process');

const STUBS = new Set(['127.0.0.53', '127.0.0.54', '::1', '127.0.0.1']);

function readNameservers(file) {
  try {
    return fs.readFileSync(file, 'utf8').split('\n').map((l) => l.trim().match(/^nameserver\s+(\S+)/)).filter(Boolean).map((m) => m[1].replace(/%.*$/, ''));
  } catch { return []; }
}

function upstreamServers(configured) {
  const list = String(configured || '').split(/[\s,]+/).filter((s) => net.isIP(s.replace(/^\[|\]$/g, '').replace(/:\d+$/, '')) || /^\[.+\]:\d+$/.test(s) || /^[\d.]+:\d+$/.test(s));
  if (list.length) return { servers: list, source: 'config' };
  const sys = readNameservers('/etc/resolv.conf');
  if (sys.length && sys.every((s) => STUBS.has(s))) {
    const up = readNameservers('/run/systemd/resolve/resolv.conf').filter((s) => !STUBS.has(s));
    if (up.length) return { servers: up, source: 'systemd-resolved upstream (local cache bypassed)' };
  }
  if (sys.length) return { servers: sys, source: '/etc/resolv.conf' };
  return { servers: dns.getServers(), source: 'node default' };
}

// ---- per-network DNS (systemd-resolved)
let linksCache = null; let linksAt = 0;
function resolvectlJson(verb) {
  return new Promise((resolve) => {
    execFile('resolvectl', ['--json=short', '--no-pager', verb], { timeout: 2000 }, (err, out) => {
      if (err) { resolve(null); return; }
      try { resolve(JSON.parse(out)); } catch { resolve(null); }
    });
  });
}
/**
 * Networks with their DNS settings: [{ ifname, servers, domains, defaultRoute }] (plus a
 * 'global' entry when global servers are set). [] when systemd-resolved isn't in use. Cached 30 s.
 */
async function dnsLinks() {
  if (linksCache && Date.now() - linksAt < 30000) return linksCache;
  const [dnsJ, domJ, defJ] = await Promise.all([resolvectlJson('dns'), resolvectlJson('domain'), resolvectlJson('default-route')]);
  const links = [];
  if (Array.isArray(dnsJ)) {
    for (const e of dnsJ) {
      const servers = (e.servers || []).map((x) => (x.port && x.port !== 53 ? (x.family === 10 ? `[${x.addressString}]:${x.port}` : `${x.addressString}:${x.port}`) : x.addressString))
        .filter((a) => a && !STUBS.has(a.replace(/^\[|\]:\d+$|:\d+$/g, '')));
      if (!servers.length) continue;
      const key = e.ifname || 'global';
      const dom = (domJ || []).find((d) => (d.ifname || 'global') === key);
      const def = (defJ || []).find((d) => (d.ifname || 'global') === key);
      const norm = (d) => d.name.replace(/^~/, '').replace(/\.$/, '').toLowerCase();
      links.push({ ifname: key, servers, domains: (dom?.searchDomains || []).map(norm).filter(Boolean),
        search: (dom?.searchDomains || []).filter((d) => !d.routeOnly && !d.name.startsWith('~')).map(norm).filter(Boolean),
        defaultRoute: key === 'global' ? true : def ? def.defaultRoute !== false : true });
    }
  }
  linksCache = links; linksAt = Date.now();
  return links;
}
/**
 * Server groups to ask, in priority order: [{ servers, source }].
 * Forward lookups: networks whose domain matches the name (longest match), then the default ones.
 * Reverse lookups (ptr: true): default networks first, then every other network.
 */
async function serverPlan(name, cfg = {}, { ptr = false } = {}) {
  const base = upstreamServers(cfg.dnsServers);
  if (base.source === 'config') {
    // "all servers": each configured server is its own group, all asked in parallel, so one
    // server's "not found" (e.g. a public resolver asked about a LAN name) doesn't hide another's answer
    if (cfg.dnsQueryAll && base.servers.length > 1) return base.servers.map((s) => ({ servers: [s], source: 'config' }));
    return [base];
  }
  const links = await dnsLinks();
  if (!links.length) return [base];
  const n = String(name || '').toLowerCase().replace(/\.$/, '');
  const groups = [];
  const add = (l, why) => { if (!groups.some((g) => g.ifname === l.ifname)) groups.push({ ifname: l.ifname, servers: l.servers, source: `${l.ifname} DNS${why ? ` (${why})` : ''}` }); };
  if (!ptr) {
    const matches = links.map((l) => ({ l, len: Math.max(-1, ...l.domains.filter((d) => n === d || n.endsWith(`.${d}`)).map((d) => d.length)) }))
      .filter((x) => x.len >= 0).sort((a, b) => b.len - a.len);
    for (const { l } of matches) add(l, `domain match`);
  }
  for (const l of links) if (l.defaultRoute) add(l, 'default');
  if (ptr || !groups.length) for (const l of links) add(l, '');
  return groups;
}

function hostsFile(name) {
  try {
    const out = [];
    for (const line of fs.readFileSync('/etc/hosts', 'utf8').split('\n')) {
      const parts = line.replace(/#.*/, '').trim().split(/\s+/);
      if (parts.length > 1 && parts.slice(1).some((n) => n.toLowerCase() === name.toLowerCase())) out.push(parts[0]);
    }
    return out;
  } catch { return []; }
}

/**
 * Resolve a hostname to all of its A/AAAA records with no caching.
 * Returns { addresses: [ip...], source, ttl, error }.
 */
/**
 * Search domains for single-label names: each network's from systemd-resolved, or, where
 * resolvectl is not available (containers, other distros), the search/domain lines of
 * /etc/resolv.conf.
 */
async function searchDomains() {
  const fromLinks = [...new Set((await dnsLinks()).flatMap((l) => l.search || []))];
  if (fromLinks.length) return fromLinks;
  return resolvConfSearch();
}

function resolvConfSearch(text) {
  try {
    if (text === undefined) text = fs.readFileSync('/etc/resolv.conf', 'utf8');
    let out = [];
    for (const line of text.split('\n')) {
      const m = line.trim().match(/^(search|domain)\s+(.+)$/);
      if (m) out = m[2].split(/\s+/).map((d) => d.replace(/\.$/, '').toLowerCase()).filter((d) => d && d !== '.');
    }
    return [...new Set(out)];
  } catch { return []; }
}

async function resolveFresh(name, cfg = {}) {
  if (net.isIP(name)) return { addresses: [name], source: 'literal' };
  const fromHosts = hostsFile(name);
  if (fromHosts.length) return { addresses: [...new Set(fromHosts)], source: '/etc/hosts' };
  // single-label names: try the networks' search domains first, as the system resolver does
  if (!name.replace(/\.$/, '').includes('.')) {
    const search = await searchDomains();
    for (const d of search) {
      const r = await resolveFresh(`${name.replace(/\.$/, '')}.${d}`, cfg);
      if (r.addresses.length) return { ...r, fqdn: `${name}.${d}` };
    }
  }
  const plan = await serverPlan(name, cfg);
  if (cfg.dnsQueryAll && plan.length > 1 && plan[0].source === 'config') {
    // ask every server at once; the first in list order with an answer wins
    const answers = await Promise.all(plan.map((g) => resolveWith(name, g.servers, g.source, cfg)));
    return answers.find((a) => a.addresses.length) || answers.find((a) => a.error?.startsWith('bad DNS')) || answers[0];
  }
  let last = null;
  for (const g of plan) {
    last = await resolveWith(name, g.servers, g.source, cfg);
    if (last.addresses.length || last.error?.startsWith('bad DNS')) return last;
  }
  return last;
}

async function resolveWith(name, servers, source, cfg) {
  const resolver = new dns.promises.Resolver({ timeout: cfg.dnsTimeoutMs || 3000, tries: 2 });
  try { resolver.setServers(servers); } catch (e) { return { addresses: [], error: `bad DNS server list: ${e.message}` }; }
  const want6 = cfg.ipv6 !== false;
  const [a, aaaa] = await Promise.allSettled([
    resolver.resolve4(name, { ttl: true }),
    want6 ? resolver.resolve6(name, { ttl: true }) : Promise.resolve([]),
  ]);
  resolver.cancel();
  const recs = [...(a.status === 'fulfilled' ? a.value : []), ...(aaaa.status === 'fulfilled' ? aaaa.value : [])];
  if (recs.length) {
    return { addresses: [...new Set(recs.map((r) => r.address))], ttl: Math.min(...recs.map((r) => r.ttl)), source: `${source}: ${servers.join(', ')}` };
  }
  const err = a.status === 'rejected' ? a.reason : aaaa.reason;
  return { addresses: [], error: err ? `${err.code || err.message}` : 'no A/AAAA records', source };
}

/** Names given for an address in /etc/hosts. */
function hostsFileNames(ip) {
  try {
    const out = [];
    for (const line of fs.readFileSync('/etc/hosts', 'utf8').split('\n')) {
      const parts = line.replace(/#.*/, '').trim().split(/\s+/);
      if (parts.length > 1 && parts[0] === ip) out.push(...parts.slice(1));
    }
    return out;
  } catch { return []; }
}

/**
 * Reverse (PTR) lookup of an address with no caching, from the same servers as resolveFresh.
 * Returns { names: [name...], source, error }. Names have no trailing dot.
 */
async function reverseFresh(ip, cfg = {}) {
  ip = String(ip || '').replace(/^\[|\]$/g, '');
  if (!net.isIP(ip)) return { names: [], error: 'not an IP address' };
  const fromHosts = hostsFileNames(ip);
  const plan = await serverPlan(ip, cfg, { ptr: true });
  const answers = await Promise.all(plan.map((g) => reverseWith(ip, g.servers, g.source, cfg)));
  if (cfg.dnsQueryAll && plan.length > 1 && plan[0].source === 'config') {
    // "ask all DNS servers": every server was asked in parallel; combine their names in list order
    const hits = answers.filter((a) => a.names.length);
    if (hits.length) {
      const names = [...new Set(hits.flatMap((a) => a.names.map((n) => n.toLowerCase())))];
      return { names, source: hits.map((a) => a.source).join(' + ') };
    }
  }
  const hit = answers.find((a) => a.names.length);
  if (hit) return hit;
  if (fromHosts.length) return { names: [fromHosts[0]], source: '/etc/hosts' }; // canonical name only
  return answers.find((a) => a.error && a.error !== 'no PTR record') || answers[0] || { names: [], error: 'no DNS servers' };
}

async function reverseWith(ip, servers, source, cfg) {
  const resolver = new dns.promises.Resolver({ timeout: cfg.dnsTimeoutMs || 3000, tries: 2 });
  try { resolver.setServers(servers); } catch (e) { return { names: [], error: `bad DNS server list: ${e.message}` }; }
  try {
    const names = await resolver.reverse(ip);
    if (!names.length) throw Object.assign(new Error('no PTR record'), { code: 'ENOTFOUND' });
    return { names: [...new Set(names.map((n) => n.replace(/\.$/, '')))], source: `${source}: ${servers.join(', ')}` };
  } catch (e) {
    return { names: [], error: e.code === 'ENOTFOUND' ? 'no PTR record' : `${e.code || e.message}`, source };
  } finally { resolver.cancel(); }
}

/**
 * Names of an address: DNS PTR first; for private / link-local addresses with no PTR, the name
 * the device itself announces over mDNS or NetBIOS. Returns { names, source, mac }, where source
 * is 'dns' | '/etc/hosts' | 'mdns' | 'netbios' | null (no name found).
 */
async function hostNames(ip, cfg = {}) {
  const r = await reverseFresh(ip, cfg);
  if (r.names.length) return { names: r.names, source: r.source === '/etc/hosts' ? '/etc/hosts' : 'dns', mac: null };
  const { localNames } = require('./localnames');
  const l = await localNames(String(ip).replace(/^\[|\]$/g, ''), cfg.localNameTimeoutMs || 1200).catch(() => ({ names: [] }));
  if (l.names.length) return { names: l.names.map((n) => n.name), source: l.names[0].source, mac: l.mac || null };
  return { names: [], source: null, mac: l.mac || null };
}

/** Test hook: use these networks instead of asking systemd-resolved. */
function _setLinks(links) { linksCache = links; linksAt = links ? Date.now() + 1e12 : 0; }

module.exports = { resolveFresh, reverseFresh, hostNames, upstreamServers, dnsLinks, serverPlan, resolvConfSearch, _setLinks };
