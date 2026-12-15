'use strict';
// Scan orchestration: fresh DNS resolution, TCP + UDP (IKE) discovery, then per-endpoint analysis.
const net = require('net');
const { EventEmitter } = require('events');
const { buildTargets, parsePorts } = require('./targets');
const { EndpointAnalyzer, analyzeIKEEndpoint, analyzeUDPModule, analyzeSites } = require('./analyzer');
const modules = require('./modules');
const { diffScans } = require('./changes');
const { resolveFresh, hostNames } = require('./dns');
const { detectIKE } = require('./ike/ike');

function tcpOnce(ip, port, timeout) {
  return new Promise((resolve) => {
    const s = net.connect({ host: ip, port });
    const done = (state) => { clearTimeout(t); s.destroy(); resolve(state); };
    const t = setTimeout(() => done('timeout'), timeout);
    s.once('connect', () => done('open'));
    s.once('error', (e) => done(e.code === 'ECONNREFUSED' ? 'closed' : 'timeout'));
  });
}
/** Open / closed (RST) / filtered. Timeouts are retried on fresh connections. */
async function tcpCheck(ip, port, timeout, retries = 0) {
  let attempts = 0;
  for (let i = 0; i <= retries; i++) {
    attempts++;
    const r = await tcpOnce(ip, port, timeout);
    if (r !== 'timeout') return { state: r, attempts };
  }
  return { state: 'filtered', attempts };
}

/** Default port list: TCP from cfg.ports plus UDP from cfg.udpPorts. */
function defaultPortList(cfg) {
  const tcp = parsePorts(cfg.ports);
  const udp = parsePorts(cfg.udpPorts ?? (cfg.checkIKE ? cfg.ikePorts || '500' : ''), 'udp');
  return [...tcp, ...udp];
}

// Detectors tried, in order, on a UDP port with no known service.
const UDP_GUESS = ['ike', 'dtls', 'quic', 'openvpn', 'snmp', 'ipmi'];

/**
 * UDP discovery: a port only counts as open when a protocol answers (UDP has no handshake).
 * Returns the service name that answered, or null.
 */
async function udpDetect(p, cfg) {
  const timeout = Math.min(cfg.connectTimeoutMs, 3000);
  const t = { ip: p.ip, host: p.host, port: p.port, transport: 'udp', connectTimeout: timeout, readTimeout: timeout, sni: p.isName ? p.host : null };
  const svc = p.service || modules.UDP_PORTS[p.port] || null;
  const tryOne = async (name) => {
    if (name === 'ike') return cfg.checkIKE !== false && (await detectIKE(t, { timeout })) ? 'ike' : null;
    if (cfg.modules?.[name] === false) return null;
    const mod = modules.load(name);
    if (!mod || typeof mod.detect !== 'function') return null;
    if (name === 'wireguard') return 'wireguard'; // silent by design: analyse to report closed vs open|filtered
    try { return (await mod.detect(t, modules.moduleOpts(cfg))) ? name : null; } catch { return null; }
  };
  if (svc) return tryOne(svc);
  for (const name of UDP_GUESS) { const r = await tryOne(name); if (r) return r; }
  return null;
}

async function pool(items, limit, fn, signal) {
  let i = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (i < items.length && !signal.aborted) {
      const idx = i++;
      await fn(items[idx], idx);
    }
  });
  await Promise.all(workers);
}

/**
 * An excluded host name covers the host however a scan reaches it: by another name, by
 * address or through a subnet. So the addresses it resolves to are excluded as well.
 */
async function resolveExclusions(exclusions, cfg, log = () => {}) {
  await pool([...exclusions.names], 16, async (name) => {
    const r = await resolveFresh(name, cfg);
    for (const ip of r.addresses) exclusions.addAddress(ip);
    if (r.addresses.length) log(`Excluded: ${name} and its address${r.addresses.length > 1 ? 'es' : ''} ${r.addresses.join(', ')}`);
    else log(`Excluded: ${name} did not resolve, so only the name itself is excluded`, 'warn');
  }, { aborted: false });
}

class Scan extends EventEmitter {
  constructor(id, cfg) {
    super();
    this.id = id; this.cfg = cfg;
    this.signal = { aborted: false };
    // resolves on stop(): each phase races against it, so a stop takes effect at once instead
    // of waiting for in-flight handshakes (they wind down on their own; late results are dropped)
    this.stopped = new Promise((resolve) => { this._onStop = resolve; });
    this.finished = false;
    this.state = { id, status: 'pending', phase: null, startedAt: null, finishedAt: null,
      discovery: { done: 0, total: 0, open: 0 }, analysis: { done: 0, total: 0 }, errors: [], dns: [] };
    this.results = [];
    this.ptrCache = new Map(); // ip -> Promise<[name]>
    this.exclusions = null;    // set by run(): hosts that are never scanned
  }

  /** Names of an address: reverse DNS, else mDNS / NetBIOS on local networks (once per scan). */
  reverseNames(ip) {
    if (this.cfg.reverseDns === false) return Promise.resolve(null);
    if (!this.ptrCache.has(ip)) {
      this.ptrCache.set(ip, hostNames(ip, this.cfg).then((r) => {
        if (r.names.length) this.log(`Name of ${ip}: ${r.names.join(', ')} (${r.source})`);
        return r;
      }, () => ({ names: [], source: null, mac: null })));
    }
    return this.ptrCache.get(ip);
  }

  log(msg, level = 'info') { this.emit('log', { ts: new Date().toISOString(), level, msg }); }
  progress() { this.emit('progress', this.state); }
  stop() {
    if (this.signal.aborted || this.finished) return;
    this.signal.aborted = true;
    this.log('Stop requested: finishing now with the results gathered so far', 'warn');
    this._onStop();
  }

  /** Run a pool, but return as soon as the scan is stopped. */
  untilStopped(work) { return Promise.race([work, this.stopped]); }

  /** Resolve every hostname now, with no cache, into one entry per address. Excluded addresses are dropped. */
  async resolve(hosts) {
    const out = [];
    const excluded = (ip) => !!this.exclusions && this.exclusions.hasAddress(ip);
    await this.untilStopped(pool(hosts, 16, async (h) => {
      if (!h.isName) {
        if (excluded(h.host)) this.log(`${h.host} is the address of an excluded host name: not scanned`, 'warn');
        else out.push({ ...h, ip: h.host });
        return;
      }
      const r = await resolveFresh(h.host, this.cfg);
      this.state.dns.push({ name: h.host, addresses: r.addresses, source: r.source, ttl: r.ttl, error: r.error });
      if (!r.addresses.length) { const m = `DNS: ${h.host} did not resolve (${r.error})`; this.state.errors.push(m); this.log(m, 'error'); return; }
      this.log(`DNS: ${h.host} -> ${r.addresses.join(', ')} (${r.source}, uncached)`);
      const allowed = r.addresses.filter((ip) => !excluded(ip));
      for (const ip of r.addresses) if (excluded(ip)) this.log(`${h.host} -> ${ip} is excluded: not scanned`, 'warn');
      const addrs = this.cfg.scanAllAddresses ? allowed : allowed.slice(0, 1);
      for (const ip of addrs) out.push({ ...h, ip });
    }, this.signal));
    return out;
  }

  async run() {
    const cfg = this.cfg;
    this.state.status = 'running'; this.state.startedAt = new Date().toISOString();
    try {
      const defaultPorts = defaultPortList(cfg);
      const { hosts, errors, exclusions } = buildTargets(cfg.targets, cfg.exclude, defaultPorts, cfg.maxHosts);
      this.exclusions = exclusions;
      this.state.errors.push(...errors);
      errors.forEach((e) => this.log(e, 'error'));
      if (!hosts.length) throw new Error('No targets to scan');

      this.state.phase = 'discovery';
      this.progress();
      await this.untilStopped(resolveExclusions(exclusions, cfg, (m, level) => this.log(m, level)));
      const endpoints = await this.resolve(hosts);

      // ---- Phase 1: discovery (TCP connect + UDP IKE) ----
      const probes = [];
      const byKey = new Map(); // ip:port -> probe (names sharing an IP are probed once)
      for (const h of endpoints) for (const p of h.ports) {
        const transport = p.transport || 'tcp';
        const key = `${h.ip}|${transport}|${p.port}`;
        const ex = byKey.get(key);
        if (ex) { if (!ex.names.some((n) => n.host === h.host)) ex.names.push({ host: h.host, isName: h.isName }); ex.service = ex.service || p.service; continue; }
        const pr = { ...h, port: p.port, service: p.service, transport, names: [{ host: h.host, isName: h.isName }] };
        byKey.set(key, pr); probes.push(pr);
      }
      this.state.discovery.total = probes.length;
      const nUdp = probes.filter((p) => p.transport === 'udp').length;
      this.log(`Discovery: ${endpoints.length} address(es), ${probes.length} probe(s) (${probes.length - nUdp} TCP, ${nUdp} UDP)`);
      this.progress();
      const open = [];
      let lastEmit = 0;
      await this.untilStopped(pool(probes, cfg.portConcurrency, async (p) => {
        let ok;
        if (p.transport === 'udp') {
          const svc = await udpDetect(p, cfg);
          ok = !!svc;
          if (svc) p.service = svc;
        } else {
          const r = await tcpCheck(p.ip, p.port, cfg.connectTimeoutMs, cfg.discoveryRetries ?? 2);
          ok = r.state === 'open';
          if (ok && r.attempts > 1) this.log(`${p.ip}:${p.port} needed ${r.attempts} connection attempts (packet loss / dropped connections)`, 'warn');
        }
        this.state.discovery.done++;
        if (ok) { open.push(p); this.state.discovery.open++; this.log(`open ${p.host}${p.ip !== p.host ? ` (${p.ip})` : ''}:${p.port}/${p.transport}`); }
        if (Date.now() - lastEmit > 300) { lastEmit = Date.now(); this.progress(); }
      }, this.signal));
      if (this.signal.aborted) open.length = 0;
      this.progress();

      // ---- Phase 2: analysis (address-level parallelism, endpoints sequential per address) ----
      this.state.phase = 'analysis';
      const work = [];
      for (const o of open) for (const n of o.names) work.push({ ...o, host: n.host, isName: n.isName });
      open.length = 0; open.push(...work);
      this.state.analysis.total = open.length;
      const byIp = new Map();
      for (const o of open) { if (!byIp.has(o.ip)) byIp.set(o.ip, []); byIp.get(o.ip).push(o); }
      this.log(`Analysis: ${open.length} open endpoint(s) on ${byIp.size} address(es)`);
      this.progress();
      await this.untilStopped(pool([...byIp.values()], cfg.hostConcurrency, async (eps) => {
        const nm = await this.reverseNames(eps[0].ip);
        const names = nm ? { ptr: nm.names, ptrSource: nm.source, ...(nm.mac ? { mac: nm.mac } : {}) } : {};
        // Names an excluded host is known by are never sent anywhere, not even as SNI
        const known = (nm?.names || []).filter((n) => !exclusions.hasName(n));
        const ctx = { log: (m) => this.log(m), signal: this.signal };
        const groups = new Map(); // ip|port|transport -> its endpoints: the address and/or each target name that leads to it
        for (const ep of eps.sort((a, b) => a.port - b.port)) {
          const key = `${ep.ip}|${ep.port}|${ep.transport}`;
          if (!groups.has(key)) groups.set(key, []);
          groups.get(key).push(ep);
        }
        for (const group of groups.values()) {
          const { ip, port, transport } = group[0];
          const where = (host) => `${host}:${port}/${transport}`;
          const listed = group.filter((e) => e.isName).map((e) => e.host);
          const rows = []; // this address and port's results, published together once every name has been tried
          for (const ep of group) {
            if (this.signal.aborted) return;
            const prev = rows[0]; // first result, reused when SNI cannot matter
            if (prev && !prev.tls) {
              rows.push({ ...JSON.parse(JSON.stringify(prev)), host: ep.host, sharedWith: prev.host, probes: 0, durationMs: 0 });
              continue;
            }
            // a target name gets its own row, so the address does not borrow it as a server name
            const target = { host: ep.host, ip, port, service: ep.service, hostIsName: ep.isName,
              names: known.filter((n) => !listed.some((l) => l.toLowerCase() === n.toLowerCase())),
              sni: ep.isName ? ep.host : (cfg.defaultSni || null),
              connectTimeout: cfg.connectTimeoutMs, readTimeout: cfg.readTimeoutMs, connectRetries: cfg.connectRetries ?? 3 };
            const res = transport !== 'udp' ? await new EndpointAnalyzer(target, cfg, ctx).run()
              : ep.service === 'ike' ? await analyzeIKEEndpoint(target, cfg, ctx)
                : await analyzeUDPModule(ep.service, target, cfg, ctx);
            if (this.signal.aborted) return; // finished after stop: the scan is already saved
            if (res.service === 'wireguard' && res.proto?.details?.state === 'closed' ) { this.state.analysis.done++; this.progress(); continue; }
            rows.push(res);
          }
          // One address can serve several sites on a TLS port: see what it presents without a
          // server name and under each of its other names, and analyse whatever is new
          if (transport === 'tcp' && rows.some((r) => r.tls)) {
            const found = await analyzeSites({ ip, port, names: known, nameless: !group.some((e) => !e.isName),
              connectTimeout: cfg.connectTimeoutMs, readTimeout: cfg.readTimeoutMs, connectRetries: cfg.connectRetries ?? 3 }, rows, cfg, ctx);
            if (this.signal.aborted) return;
            this.state.analysis.total += found.length;
            rows.push(...found);
          }
          const analysed = rows.filter((r) => r.tls && !r.sniRefused).map((r) => r.host);
          for (const res of rows) {
            this.state.analysis.done++;
            if (res.sniRefused && analysed.length && net.isIP(res.host)) {
              // the address only answers by server name, and its sites have their own rows
              this.log(`${where(res.host)} answers only by server name; see ${analysed.join(', ')}`);
              continue;
            }
            res.ip = ip;
            Object.assign(res, names);
            res.transport = transport;
            this.results.push(res);
            this.emit('result', res);
            if (res.sharedWith) this.log(`${where(res.host)} same address as ${res.sharedWith}; reused its ${res.service || 'result'} analysis`);
            else {
              this.log(`${where(res.host)} ${res.encrypted ? `grade ${res.grade} [${(res.protocolList || []).join(' ')}]` : res.error ? `error: ${res.error}` : 'no encryption detected'} (${res.probes} probes, ${(res.durationMs / 1000).toFixed(1)}s)`,
                res.error ? 'warn' : 'info');
            }
          }
          this.progress();
        }
      }, this.signal));
      this.state.status = this.signal.aborted ? 'stopped' : 'completed';
      // Changes since the previous completed scan (certificate / host key / grade / new weaknesses)
      if (!this.signal.aborted && this.previous) {
        try {
          this.state.changes = diffScans(this.previous, this.results);
          if (this.state.changes.length) this.log(`${this.state.changes.length} change(s) since the previous scan`, 'warn');
        } catch (e) { this.log(`change detection failed: ${e.message}`, 'warn'); }
      }
    } catch (e) {
      this.state.status = 'failed';
      this.state.errors.push(e.message);
      this.log(e.message, 'error');
    }
    this.finished = true;
    this.state.phase = null;
    this.state.finishedAt = new Date().toISOString();
    this.progress();
    this.emit('done', this);
    return this;
  }
}

module.exports = { Scan, tcpCheck, udpDetect, defaultPortList, pool, resolveExclusions };
