'use strict';
// Scan orchestration: fresh DNS resolution, then TCP + UDP (IKE) discovery, with every open
// port analysed as soon as it is found.
const net = require('net');
const { EventEmitter } = require('events');
const { buildTargets, parsePorts } = require('./targets');
const { EndpointAnalyzer, analyzeIKEEndpoint, analyzeUDPModule, analyzeSites } = require('./analyzer');
const modules = require('./modules');
const { diffScans } = require('./changes');
const { resolveFresh, hostNames } = require('./dns');
const { detectIKE } = require('./ike/ike');
const { holdBack, INDUSTRIAL_PORTS } = require('./guard');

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

/** Default port list: TCP from cfg.ports plus UDP from cfg.udpPorts, plus those of the industrial protocols while their option is on. */
function defaultPortList(cfg) {
  const tcp = parsePorts(cfg.ports);
  const udp = parsePorts(cfg.udpPorts ?? (cfg.checkIKE ? cfg.ikePorts || '500' : ''), 'udp');
  const list = [...tcp, ...udp];
  if (cfg.checkIndustrial === true) for (const p of INDUSTRIAL_PORTS) if (!list.some((x) => x.port === p.port && x.transport === p.transport)) list.push({ ...p });
  return list;
}

// Detectors tried, in order, on a UDP port with no known service.
const UDP_GUESS = ['ike', 'dtls', 'quic', 'openvpn', 'snmp', 'ipmi'];

/**
 * UDP discovery: a port only counts as open when a protocol answers (UDP has no handshake).
 * Returns the service name that answered, or null.
 */
async function udpDetect(p, cfg) {
  if (holdBack('udp', p.port, p.service, cfg)) return null;
  const timeout = Math.min(cfg.connectTimeoutMs, 3000);
  const t = { ip: p.ip, host: p.host, port: p.port, transport: 'udp', connectTimeout: timeout, readTimeout: timeout, sni: p.isName ? p.host : null };
  const svc = p.service || modules.UDP_PORTS[p.port] || null;
  const tryOne = async (name) => {
    if (name === 'ike') return cfg.checkIKE !== false && (await detectIKE(t, { timeout })) ? 'ike' : null;
    if (!modules.isEnabled(name, cfg)) return null;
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

/** At most `limit` holders at a time. */
function semaphore(limit) {
  let free = Math.max(1, Number(limit) || 1);
  const waiting = [];
  return {
    acquire() { if (free > 0) { free--; return Promise.resolve(); } return new Promise((resolve) => waiting.push(resolve)); },
    release() { const next = waiting.shift(); if (next) next(); else free++; },
  };
}

/** Sort key that puts results in address order, then port order (TCP before UDP). */
function endpointOrder(r) {
  const ip = String(r.ip || r.host || '');
  const addr = net.isIPv4(ip) ? ip.split('.').map((o) => o.padStart(3, '0')).join('.') : `~${ip}`;
  return `${addr}|${String(r.port).padStart(5, '0')}|${r.transport === 'udp' ? 1 : 0}`;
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

  /**
   * Analyse one open port of an address: once for the address and/or each target name that
   * leads to it, then whatever else the server presents under other names. `nm` is the
   * address's reverse lookup. The port's results are published together.
   */
  async analysePort(p, nm) {
    const cfg = this.cfg;
    const names = nm ? { ptr: nm.names, ptrSource: nm.source, ...(nm.mac ? { mac: nm.mac } : {}) } : {};
    // Names an excluded host is known by are never sent anywhere, not even as SNI
    const known = (nm?.names || []).filter((n) => !this.exclusions || !this.exclusions.hasName(n));
    const ctx = { log: (m) => this.log(m), signal: this.signal, once: {} };
    const group = p.names.map((n) => ({ host: n.host, isName: n.isName, ip: p.ip, port: p.port, transport: p.transport, service: p.service }));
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
      const target = { host: ep.host, ip, port, service: ep.service, hostIsName: ep.isName, ...(p.found && { found: p.found }),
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
    const instances = rows[0]?.service === 'sqlbrowser' ? rows[0].proto?.details?.instances || [] : [];
    if (instances.length) await this.followInstances(p, instances);
    if (this.signal.aborted) return;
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
      if (res.sharedWith) this.log(`${where(res.host)} same address as ${res.sharedWith}; reused its ${res.service && res.service !== 'unknown' ? res.service : 'result'} analysis`);
      else {
        this.log(`${where(res.host)} ${res.encrypted ? `grade ${res.grade} [${(res.protocolList || []).join(' ')}]` : res.error ? `error: ${res.error}` : res.notProbed ? 'open, nothing sent' : 'no encryption detected'} (${res.probes} probes, ${(res.durationMs / 1000).toFixed(1)}s)`,
          res.error ? 'warn' : 'info');
      }
    }
    this.progress();
  }

  /**
   * The TCP ports that SQL Server Browser gave for its instances, which are usually dynamic and
   * on no port list: checks and analyses those that this scan does not have yet. A target with
   * ports of its own is left at those.
   */
  async followInstances(p, instances) {
    for (const x of instances) {
      const where = `${p.ip}:${x.tcpPort}`; const key = `${p.ip}|tcp|${x.tcpPort}`;
      if (!x.tcpPort || this.known.has(key)) continue;
      if (p.explicit) { this.log(`SQL Server instance ${x.instance} is on ${where}: not scanned, as this target has its own port list`); continue; }
      const pr = { ...p, port: x.tcpPort, transport: 'tcp', service: 'mssql', found: 'sqlbrowser' };
      this.known.set(key, pr);
      this.state.discovery.total++;
      const r = await tcpCheck(p.ip, x.tcpPort, this.cfg.connectTimeoutMs, this.cfg.discoveryRetries ?? 2);
      this.state.discovery.done++;
      if (this.signal.aborted) return;
      if (r.state !== 'open') { this.log(`SQL Server instance ${x.instance} is on ${where}, which is ${r.state}`); continue; }
      this.state.discovery.open++;
      this.log(`open ${where}/tcp (SQL Server instance ${x.instance}, from SQL Server Browser)`);
      this.enqueue(pr);
    }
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

      // ---- Discovery (TCP connect + UDP IKE) ----
      const probes = [];
      const byKey = this.known = new Map(); // ip:port -> probe (names sharing an IP are probed once)
      for (const h of endpoints) for (const p of h.ports) {
        const transport = p.transport || 'tcp';
        const key = `${h.ip}|${transport}|${p.port}`;
        const ex = byKey.get(key);
        if (ex) { if (!ex.names.some((n) => n.host === h.host)) ex.names.push({ host: h.host, isName: h.isName }); ex.service = ex.service || p.service; ex.explicit = ex.explicit && h.explicit; continue; }
        const pr = { ...h, port: p.port, service: p.service, transport, names: [{ host: h.host, isName: h.isName }] };
        byKey.set(key, pr); probes.push(pr);
      }
      this.state.discovery.total = probes.length;
      const nUdp = probes.filter((p) => p.transport === 'udp').length;
      this.log(`Discovery: ${endpoints.length} address(es), ${probes.length} probe(s) (${probes.length - nUdp} TCP, ${nUdp} UDP)`);
      this.progress();
      // ---- Analysis runs alongside discovery: an open port is analysed as soon as it is found.
      // Addresses are analysed in parallel (hostConcurrency), and so are the open ports of one
      // address (portsPerHost).
      const addresses = new Map(); // ip -> { queue: open ports waiting for analysis, busy, wake }
      const slots = semaphore(cfg.hostConcurrency);
      const perHost = Math.max(1, Number(cfg.portsPerHost) || 1);
      const workers = new Set();
      let failure = null;
      const analyseAddress = async (ip, a) => {
        await Promise.race([slots.acquire(), this.stopped]);
        if (this.signal.aborted) return;
        const running = new Set(); // this address's ports under analysis
        try {
          const nm = await this.reverseNames(ip);
          while (!this.signal.aborted && (a.queue.length || running.size)) {
            a.queue.sort((x, y) => x.port - y.port); // lowest port first, of those found so far
            while (a.queue.length && running.size < perHost) {
              const job = this.analysePort(a.queue.shift(), nm).catch((e) => { failure = failure || e; }).finally(() => running.delete(job));
              running.add(job);
            }
            // until one of them is done, or another open port of this address is found
            await Promise.race([...running, new Promise((resolve) => { a.wake = resolve; })]);
          }
        } finally { a.busy = false; a.wake = null; slots.release(); }
      };
      const analyse = this.enqueue = (p) => {
        this.state.analysis.total += p.names.length;
        let a = addresses.get(p.ip);
        if (!a) addresses.set(p.ip, a = { queue: [], busy: false, wake: null });
        a.queue.push(p);
        if (a.busy) { if (a.wake) a.wake(); return; } // its worker takes this port as soon as it has room
        a.busy = true;
        const w = analyseAddress(p.ip, a).catch((e) => { failure = failure || e; }).finally(() => workers.delete(w));
        workers.add(w);
      };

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
        if (ok && !this.signal.aborted) {
          this.state.discovery.open++;
          this.log(`open ${p.host}${p.ip !== p.host ? ` (${p.ip})` : ''}:${p.port}/${p.transport}`);
          analyse(p);
        }
        if (Date.now() - lastEmit > 300) { lastEmit = Date.now(); this.progress(); }
      }, this.signal));

      // ---- Discovery is over: wait for the analysis of what it found ----
      this.state.phase = 'analysis';
      this.log(`Discovery finished: ${this.state.analysis.total} open endpoint(s) on ${addresses.size} address(es), ${this.state.analysis.done} analysed so far`);
      this.progress();
      await this.untilStopped(Promise.all([...workers]));
      if (failure) throw failure;
      // Ports are analysed in the order they are found: put the results in address and port order
      const order = new Map(this.results.map((r) => [r, endpointOrder(r)]));
      this.results.sort((a, b) => (order.get(a) < order.get(b) ? -1 : order.get(a) > order.get(b) ? 1 : 0));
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

module.exports = { Scan, tcpCheck, udpDetect, defaultPortList, pool, resolveExclusions, semaphore };
