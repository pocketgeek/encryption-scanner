'use strict';
// Full analysis of one host:port: protocol support, cipher enumeration, server
// preference, key-exchange groups, protocol features, certificate.
const net = require('net');
const { probe, probeSSLv2, open } = require('./tls/conn');
const { fetchTLS13 } = require('./tls/tls13');
const { serviceFromBanner, DEFAULT_SERVICES, STARTTLS } = require('./tls/starttls');
const { PROTOCOLS, PROTOCOL_ORDER, GROUPS, EXT, versionName } = require('./tls/constants');
const { suiteInfo, ssl2Info, LEGACY_SUITE_IDS, TLS13_SUITE_IDS, SSL2_SUITE_IDS, SCSV } = require('./tls/ciphers');
const { ALL_GROUP_IDS, EC_GROUP_IDS } = require('./tls/hello');
const { parseCertificate, hostMatches } = require('./x509');
const { grade, gradeFindings, worseGrade, sortFindings } = require('./grading');
const { verifyChain } = require('./trust');
const plain = require('./plaintext');
const { PROBES: PLAIN_PROBES } = require('./plainprobes');
const modules = require('./modules');
const webchecks = require('./webchecks');
const { holdBack } = require('./guard');
const { checkChannelBinding } = require('./ldap/binding');
const { analyzeSSH, sshBanner } = require('./ssh/ssh');
const { analyzeRDP, isRDP } = require('./rdp/rdp');
const { analyzeIKE } = require('./ike/ike');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (id, w = 4) => `0x${id.toString(16).padStart(w, '0')}`;

// Popular suites for the quick "does this port speak TLS?" check.
const DETECT_SUITES = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
  0xc009, 0xc013, 0xc00a, 0xc014, 0x009e, 0x009f, 0x0033, 0x0039, 0x009c, 0x009d, 0x002f,
  0x0035, 0x000a, 0x0005, 0x0004, 0x0016, 0xc012, 0x003c, 0x003d, 0xc027, 0xc028, 0xc023, 0xc024];

const detectHello = () => ({ version: 0x0303, tls13: true, supportedVersions: [0x0304, 0x0303, 0x0302, 0x0301],
  ciphers: DETECT_SUITES, keyShares: [{ group: 29, key: require('crypto').randomBytes(32) }] });

// A server that serves no site under the name in the hello, or that got a hello naming none,
// may refuse the handshake with a fatal unrecognized_name alert (RFC 6066).
const nameRefused = (r) => !!(r && r.alert && r.alert.code === 112 && r.alert.level === 2);

/** Names of an address that can be sent as SNI: every valid host name, minus those in `exclude`. */
function sniCandidates(names, exclude = []) {
  const clean = (n) => String(n).replace(/\.$/, '').toLowerCase();
  const skip = new Set(exclude.filter(Boolean).map(clean));
  const out = [];
  for (const raw of names || []) {
    const name = clean(raw);
    if (net.isIP(name) || skip.has(name)) continue;
    if (!/^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$/.test(name)) continue;
    skip.add(name); out.push(name);
  }
  return out;
}

/** What a name tried as SNI led to, in words (sniNames entries: { name, result, as }; name null = no name sent). */
function describeName(x) {
  const what = { refused: 'refused', none: 'no certificate received', own: 'its own certificate, analysed separately',
    used: 'accepted, and used to analyse the address', same: `same certificate as ${x.as || 'without a name'}` }[x.result] || x.result;
  return `${x.name || '(no name)'}: ${what}`;
}

class Aborted extends Error {}

class EndpointAnalyzer {
  constructor(target, cfg, ctx = {}) {
    this.t = target;              // { host, ip, port, service, sni, names, connectTimeout, readTimeout, connectRetries }
    if (!this.t.stats) this.t.stats = { ok: 0, failed: 0 };
    if (this.t.connectRetries == null) this.t.connectRetries = cfg.connectRetries ?? 3;
    this.cfg = cfg;
    this.log = ctx.log || (() => {});
    this.signal = ctx.signal || { aborted: false };
    this.once = ctx.once || {};   // answers of checks that are about the address and port, shared by the analyses under its other names
    this.hint = target.service || null; // the service named in the configuration, before detection sets its own
    this.probes = 0;
    this.nameRefused = false;     // the server answered a hello with a fatal unrecognized_name alert
  }

  async _probe(helloOpts, opts) {
    if (this.signal.aborted) throw new Aborted('aborted');
    if (this.cfg.probeDelayMs) await sleep(this.cfg.probeDelayMs);
    this.probes++;
    let r = await probe(this.t, helloOpts, opts);
    if (r.connectError) {
      // one retry on transient connect failure
      await sleep(250);
      this.probes++;
      r = await probe(this.t, helloOpts, opts);
      if (r.connectError) throw new Error(`connection failed: ${r.error}`);
    }
    if (nameRefused(r)) this.nameRefused = true;
    return r;
  }

  /** Does the port speak TLS (directly or via STARTTLS)? Sets this.t.service. */
  async detect() {
    const known = this.t.service || DEFAULT_SERVICES[this.t.port];
    const hello = detectHello();
    const tryTLS = async (service) => {
      const t = { ...this.t, service };
      const r = await probe(t, hello, { stopAtServerHello: true });
      if (r.connectError) throw new Error(`connection failed: ${r.error}`);
      if (nameRefused(r)) this.nameRefused = true;
      return r.tls ? r : null;
    };
    if (known === 'ssh' && this.cfg.checkSSH !== false) {
      let b;
      try { b = await sshBanner(this.t, known === 'ssh' ? (this.t.readTimeout || 6000) : 1500); }
      catch (e) { throw new Error(`connection failed: ${e.message}`); }
      if (b) { this.t.service = 'ssh'; this.banner = b; return 'ssh'; }
    }
    // VNC over WebSocket, a virtual machine's browser console (QEMU: Unraid's 57xx ports). Asked first:
    // the server waits for the HTTP upgrade and would let a TLS hello and the banner read time out.
    if (!known && modules.moduleFor('tcp', 0, 'vnc', this.cfg)) {
      const vnc = modules.load('vnc');
      if (vnc && vnc.isWebSocketPort(this.t.port) && await vnc.detect({ ...this.t, websocket: true })) { this.t.service = 'vnc'; this.t.websocket = true; return 'module'; }
    }
    // Protocols that share no port with TLS: their own request first, which spares the service a
    // TLS hello and the other guesses, and the log entries those leave. Not on their usual TLS ports.
    const own = known || plain.PORT_SERVICE[this.t.port];
    if (plain.ASK_FIRST.has(own) && this.cfg.checkPlaintext !== false) {
      this.asked = own; this.answer = await PLAIN_PROBES[own](this.t); this.probes++;
      if (this.answer) { this.t.service = own; return false; }
    }
    if (known && STARTTLS.has(known)) {
      if (await tryTLS(known)) { this.t.service = known; return true; }
    }
    if (await tryTLS(null)) { this.t.service = known && !STARTTLS.has(known) ? known : 'tls'; return true; }
    // Look for a plaintext banner that suggests STARTTLS
    try {
      const io = await open({ ...this.t, service: null });
      const r = await io.read((b) => /\r?\n/.test(b.toString('latin1')) || (b[0] === 0xff && b.length >= 3) || /^RFB \d{3}\.\d{3}/.test(b.toString('latin1')), 3000);
      io.close();
      this.bannerRaw = r.data;
      if (/^RFB \d{3}\.\d{3}/.test(r.data.toString('latin1')) && modules.moduleFor('tcp', 0, 'vnc', this.cfg)) { this.t.service = 'vnc'; return 'module'; }
      const svc = serviceFromBanner(r.data);
      this.banner = r.data.toString('latin1').split(/\r?\n/)[0].slice(0, 200);
      if (/^SSH-/.test(this.banner) && this.cfg.checkSSH !== false) { this.t.service = 'ssh'; return 'ssh'; }
      if (svc && svc !== known && await tryTLS(svc).catch(() => null)) { this.t.service = svc; return true; }
    } catch { /* ignore */ }
    // RDP on a non-standard port (silent until the client speaks X.224)
    if (!this.banner && !known && this.cfg.checkRDP !== false && await isRDP(this.t)) {
      this.t.service = 'rdp';
      if (await tryTLS('rdp').catch(() => null)) return true;
      return 'rdp-only';
    }
    // SSLv2-only server?
    if (this.cfg.protocols.SSLv2) {
      const r = await probeSSLv2({ ...this.t, service: known && STARTTLS.has(known) ? known : null }, SSL2_SUITE_IDS);
      if (r.supported) { this.t.service = known || 'tls'; return true; }
    }
    this.t.service = known || null;
    return false;
  }

  /** Enumerate supported suites for one protocol version (SSLv3 .. TLS 1.3). */
  async enumerate(protoId, extraOpts = {}) {
    const version = PROTOCOLS[protoId].version;
    const tls13 = protoId === 'TLS1.3';
    const pool = tls13 ? [...TLS13_SUITE_IDS] : [...LEGACY_SUITE_IDS];
    const chunkSize = tls13 ? pool.length : Math.max(8, this.cfg.cipherChunkSize || 128);
    const found = [];
    let remaining = pool;
    let gotResponse = false;
    const base = tls13
      ? { version, tls13: true, keyShares: [{ group: 29, key: require('crypto').randomBytes(32) }] }
      : { version, ...extraOpts };
    while (remaining.length) {
      const chunk = remaining.slice(0, chunkSize);
      const r = await this._probe({ ...base, ciphers: chunk }, { stopAtServerHello: tls13 });
      if (r.tls) gotResponse = true;
      const sh = r.serverHello;
      if (sh && sh.version === version && chunk.includes(sh.cipher)) {
        const entry = this._cipherEntry(sh.cipher, r, tls13);
        found.push(entry);
        remaining = remaining.filter((id) => id !== sh.cipher);
        if (!this.cfg.enumerateCiphers) break;
      } else {
        remaining = remaining.slice(chunk.length);
      }
    }
    return { found, gotResponse };
  }

  _cipherEntry(id, r, tls13) {
    const info = suiteInfo(id);
    const e = { ...info, hex: hex(id) };
    if (tls13 && r.serverHello.keyShareGroup != null) {
      e.kxDetail = { type: 'group', group: r.serverHello.keyShareGroup, name: GROUPS[r.serverHello.keyShareGroup] || hex(r.serverHello.keyShareGroup) };
    } else if (r.ske) {
      e.kxDetail = { ...r.ske };
      delete e.kxDetail.prime;
      if (r.ske.group != null) e.kxDetail.name = GROUPS[r.ske.group] || hex(r.ske.group);
    }
    return e;
  }

  /** Server cipher preference: returns { preference, ordered[] }. */
  async preference(protoId, ciphers, extraOpts) {
    if (ciphers.length < 2) return { preference: ciphers.length ? 'n/a' : null, ordered: ciphers };
    const version = PROTOCOLS[protoId].version;
    const tls13 = protoId === 'TLS1.3';
    const base = tls13 ? { version, tls13: true, keyShares: [{ group: 29, key: require('crypto').randomBytes(32) }] } : { version, ...extraOpts };
    const ids = ciphers.map((c) => c.id);
    const pick = async (list) => {
      const r = await this._probe({ ...base, ciphers: list }, { stopAtServerHello: true });
      return r.serverHello && r.serverHello.version === version ? r.serverHello.cipher : null;
    };
    const a = await pick(ids);
    const b = await pick([...ids].reverse());
    if (a == null || b == null) return { preference: 'unknown', ordered: ciphers };
    if (a !== b) return { preference: 'client', ordered: ciphers };
    // Server enforces order: rank by repeatedly removing the chosen suite.
    const ordered = [];
    let left = [...ids];
    while (left.length) {
      const c = left.length === 1 ? left[0] : await pick(left);
      if (c == null || !left.includes(c)) break;
      ordered.push(c);
      left = left.filter((x) => x !== c);
    }
    for (const id of left) ordered.push(id);
    const byId = new Map(ciphers.map((c) => [c.id, c]));
    return { preference: 'server', ordered: ordered.map((id) => byId.get(id)) };
  }

  /** Supported named groups for <= TLS 1.2 ECDHE. */
  async groupsLegacy(protoId, ecdheSuites, extraOpts) {
    const version = PROTOCOLS[protoId].version;
    let remaining = [...EC_GROUP_IDS];
    const found = [];
    while (remaining.length) {
      const r = await this._probe({ version, ciphers: ecdheSuites, groups: remaining, ...extraOpts });
      const g = r.ske && r.ske.group;
      if (g == null || !remaining.includes(g)) break;
      found.push({ id: g, name: GROUPS[g] || hex(g) });
      remaining = remaining.filter((x) => x !== g);
    }
    return found;
  }

  /** Supported groups for TLS 1.3 using an empty key_share (server answers with HRR). */
  async groups13() {
    let remaining = ALL_GROUP_IDS.filter((g) => g !== 0xff01 && g !== 0xff02);
    const found = [];
    while (remaining.length) {
      const r = await this._probe({ version: 0x0304, tls13: true, ciphers: TLS13_SUITE_IDS, groups: remaining, keyShares: [] }, { stopAtServerHello: true });
      const sh = r.serverHello;
      const g = sh && sh.version === 0x0304 ? sh.keyShareGroup : null;
      if (g == null || !remaining.includes(g)) break;
      found.push({ id: g, name: GROUPS[g] || hex(g) });
      remaining = remaining.filter((x) => x !== g);
    }
    return found;
  }

  /**
   * The server refused the hello over its server name: it serves no site under the name
   * sent, or none was sent (an address target has no name of its own). Try the names the
   * address is known by (reverse DNS, mDNS, NetBIOS) and keep the first one that gets a
   * ServerHello. The names after it are left to analyzeSites().
   */
  async _sniFallback(res) {
    const sent = this.t.sni || null;
    const names = sniCandidates(this.t.names, [sent]);
    if (names.length) res.sniNames = [];
    this.sniTried = [];
    for (const name of names) {
      const r = await this._probe({ ...detectHello(), sni: name }, { stopAtServerHello: true });
      this.sniTried.push(name);
      if (!r.serverHello) { res.sniNames.push({ name, result: nameRefused(r) ? 'refused' : 'none' }); continue; }
      this.t.sni = name; res.sni = name; res.sniAuto = true;
      res.sniNames.push({ name, result: 'used' });
      this.log(`${this.t.host}:${this.t.port} refuses handshakes ${sent ? `for ${sent}` : 'without a server name'}; using ${name} as SNI`);
      return;
    }
  }

  /** The certificate the server presents for this target's server name: { fingerprint }, { refused: true } or {}. */
  async leaf() {
    // up to TLS 1.2 the certificate is sent in the clear; a TLS 1.3-only site needs its handshake decrypted
    const r = await this._probe({ version: 0x0303, ciphers: DETECT_SUITES.filter((id) => !TLS13_SUITE_IDS.includes(id)) });
    if (nameRefused(r)) return { refused: true };
    if (r.certs && r.certs.length) return { fingerprint: parseCertificate(r.certs[0]).fingerprintSHA256 };
    if (this.cfg.tls13Cert === 'never') return {};
    this.probes++;
    const r13 = await fetchTLS13(this.t);
    if (r13.alert === 'unrecognized_name') return { refused: true };
    return r13.ok && r13.certs.length ? { fingerprint: parseCertificate(r13.certs[0]).fingerprintSHA256 } : {};
  }

  async run() {
    const started = Date.now();
    const res = { host: this.t.host, port: this.t.port, sni: this.t.sni || null, service: null,
      tls: false, protocols: {}, groups: {}, features: {}, cert: null, findings: [], grade: null,
      startedAt: new Date(started).toISOString() };
    if (this.t.found) res.found = this.t.found; // not a target: found on a target's address (see analyzeSites, and Scan.followInstances)
    const held = holdBack('tcp', this.t.port, this.t.service, this.cfg);
    if (held) { res.note = held; res.notProbed = true; return this._finish(res, started); }
    try {
      let isTLS;
      let mod = modules.moduleFor('tcp', this.t.port, this.t.service, this.cfg);
      if (mod && modules.REGISTRY[mod].home && !this.t.service) { // a port that other services have as well
        this.probes++;
        if (!(await modules.load(mod).detect({ ...this.t, transport: 'tcp' }))) mod = null;
      }
      if (mod) isTLS = await this.runModule(mod, res);
      else {
        isTLS = await this.detect();
        if (isTLS === 'module') isTLS = await this.runModule(this.t.service, res);
      }
      if (res.proto) {
        if (!isTLS) return this._finish(res, started);
        return await this._tls(res, started);
      }
      res.service = this.t.service;
      if (this.banner) res.banner = this.banner;
      if (isTLS === 'ssh') {
        this.log(`${this.t.host}:${this.t.port} speaks SSH, analysing`);
        res.ssh = await analyzeSSH(this.t, { signal: this.signal });
        this.probes += 1 + (res.ssh.hostKeys?.length || 0) + (res.ssh.features?.gexMinBits !== undefined ? 2 : 0);
        if (res.ssh.errors.length && !res.ssh.algorithms && !res.ssh.ssh1) res.error = res.ssh.errors[0];
        return this._finish(res, started);
      }
      if (this.t.service === 'rdp' && this.cfg.checkRDP !== false) {
        this.log(`${this.t.host}:${this.t.port} RDP security negotiation`);
        res.service = 'rdp';
        res.rdp = await analyzeRDP(this.t, { signal: this.signal });
        this.probes += 6 + (res.rdp.negotiation.RDP?.supported ? 4 : 0);
      }
      if (!isTLS || isTLS === 'rdp-only') {
        if (!res.rdp) await this.plaintextCheck(res);
        return this._finish(res, started);
      }
    } catch (e) {
      if (e instanceof Aborted) res.error = 'aborted';
      else res.error = e.message;
      return this._finish(res, started);
    }
    return this._tls(res, started);
  }

  /** Run a protocol module; returns true when TLS should then be analysed through it. */
  async runModule(name, res) {
    const label = modules.labelOf(name);
    res.service = name;
    const mod = modules.load(name);
    if (!mod) { res.note = `${label} support is not installed`; return false; }
    this.log(`${this.t.host}:${this.t.port} ${label} analysis`);
    let r;
    try { r = await mod.analyze({ ...this.t, transport: 'tcp' }, modules.moduleOpts(this.cfg, { signal: this.signal })); }
    catch (e) { r = { error: e.message, findings: [], protocolList: [] }; }
    this.probes += r.probes || 4;
    if (r.otherTLS) { this.t.service = 'tls'; res.note = r.otherTLS; return true; } // not this protocol after all: analysed like any TLS port
    res.proto = { name, label, encrypted: r.encrypted ?? null, protocolList: r.protocolList || [], details: r.details || {}, findings: r.findings || [], tls: !!r.tls, error: r.error || null, ...(r.inconclusive && { inconclusive: r.inconclusive }) };
    if (r.error && !res.proto.protocolList.length) res.error = r.error;
    if (r.tls && modules.REGISTRY[name].overTLS) { this.t.service = null; return true; } // TLS from the first byte: no preamble
    if (r.tls && typeof mod.wrap === 'function' && this.cfg.tlsThroughWrappers !== false) {
      if (name === 'mssql' && r.details?.strict) this.t.tdsStrict = true; // TDS 8.0: TLS first, no PRELOGIN
      this.t.wrap = mod.wrap;
      this.t.service = null; // the wrapper does the preamble; no STARTTLS on top
      return true;
    }
    return false;
  }

  /** Open port without TLS: name what is exposed in plaintext. */
  async plaintextCheck(res) {
    const known = this.t.service || DEFAULT_SERVICES[this.t.port];
    let svc = plain.identify(this.t.port, known, this.bannerRaw);
    // Server-speaks-first protocols: only claim "no STARTTLS" when the server actually greeted us
    // (a silent/timeout preamble is a connectivity problem, not proof of missing TLS).
    const greeted = !!(this.bannerRaw && this.bannerRaw.length);
    if (['smtp', 'ftp', 'imap', 'pop3', 'nntp', 'sieve', 'mysql', 'vmware-authd'].includes(svc) && !greeted) svc = null;
    if (this.cfg.checkPlaintext === false) { res.note = 'Open port, no SSL/TLS detected'; return; }
    // Storage, management and camera protocols (rsync, NFS, iSCSI, AFP, RTSP ...): named only when they answer their own probe
    let answer = null;
    const ask = async (service) => {
      if (service === this.asked) answer = this.answer; // detect() has asked already
      else { answer = await PLAIN_PROBES[service](this.t); this.probes++; }
      if (answer) { res.banner = answer.banner; this.plainFindings = answer.findings || []; }
      return answer ? service : null;
    };
    if (svc && PLAIN_PROBES[svc]) svc = await ask(svc);
    // HTTP, on its usual ports and on any port that waits for the client and has no name yet: web
    // servers turn up everywhere, also without TLS on a port that usually has it (8081, 8443 ...)
    if (svc === 'http' || (!svc && !greeted)) {
      const http = await plain.checkHTTP(this.t);
      this.probes++;
      const { bare } = http; delete http.bare;
      if (bare && modules.isEnabled('homekit', this.cfg) && (this.probes++, await modules.load('homekit').detect(this.t))) {
        await this.runModule('homekit', res); // HTTP only to look at: what matters is encrypted inside it
        return;
      }
      if (http.status != null) { svc = 'http'; res.http = http; } else {
        const second = plain.SECOND_SERVICE[this.t.port]; // a camera's own protocol on a port it shares with web servers?
        svc = second ? await ask(second) : await this.webChecks(res, false, true); // or a hub that only speaks WebSocket
      }
    }
    if (!svc) { const use = plain.PORT_USE[this.t.port]; res.note = `Open port, no SSL/TLS detected${use ? `. By its number, possibly ${use}` : ''}`; return; }
    res.service = svc;
    res.plaintext = true;
    res.note = answer?.note || 'No encryption offered';
    if (res.http && !res.http.redirectsToHttps) {
      // ONVIF: the management interface of IP cameras and recorders, on whichever HTTP port it listens
      const onvif = await plain.checkONVIF(this.t);
      this.probes++;
      if (onvif) { res.banner = plain.onvifBanner(onvif); this.plainFindings = plain.onvifFindings(onvif); }
    }
    if (res.http) {
      const api = await this.webChecks(res, false);
      if (api) res.service = api; // it answered as that API or hub: more telling than "http"
    }
  }

  /**
   * Admin APIs, home automation hubs, WinRM and AD certificate enrolment on a port that speaks
   * HTTP, HTTPS or WebSocket: adds their findings, and what answered as the banner. Returns the
   * name of the API or hub, if any. `silent`: only the hubs that do not answer plain HTTP requests.
   */
  async webChecks(res, tls, silent = false) {
    if (this.signal.aborted) return null;
    const run = async (key, fn) => { if (!(key in this.once)) { this.probes += 2; this.once[key] = await fn().catch(() => null); } return this.once[key]; };
    const add = (r) => { if (r) { res.banner = [res.banner, r.banner].filter(Boolean).join('; ').slice(0, 300); this.accessFindings = [...(this.accessFindings || []), ...r.findings]; } return r; };
    for (const api of webchecks.apisFor(this.t.port, this.hint, this.cfg, res.http).filter((x) => !silent || webchecks.APIS[x].silent)) {
      const r = add(await run(api, () => webchecks.checkAPI(api, this.t, tls)));
      if (!r) continue;
      // its login page is built by script: now it is known to be there
      if (!tls && r.login && res.http && !res.http.auth && res.http.login?.kind !== 'form') res.http.login = { kind: 'service', title: r.login };
      return api;
    }
    if (this.cfg.checkAdminAPIs === false || silent) return null;
    if (tls && (this.hint ? /^winrm/.test(this.hint) : this.t.port === 5986)) add(await run('winrm', () => webchecks.checkWinRM(this.t)));
    else if (/Microsoft-(IIS|HTTPAPI)/i.test(res.http?.server || '')) add(await run('certsrv', () => webchecks.checkCertsrv(this.t, tls)));
    return null;
  }

  async _tls(res, started) {
    try {
      res.tls = true;
      this.log(`${this.t.host}:${this.t.port} speaks TLS (${res.service || 'direct'}), enumerating`);
      if (this.nameRefused) await this._sniFallback(res);

      const enabled = PROTOCOL_ORDER.filter((p) => this.cfg.protocols[p]);
      const extOpts = {}; // per-protocol overrides (extension intolerance)
      res.features.extensionIntolerant = [];

      for (const p of enabled) {
        if (p === 'SSLv2') {
          if (this.signal.aborted) throw new Aborted('aborted');
          this.probes++;
          const r = await probeSSLv2(this.t, SSL2_SUITE_IDS);
          res.protocols.SSLv2 = { supported: !!r.supported, ciphers: r.supported ? r.ciphers.map((id) => ({ ...ssl2Info(id), hex: hex(id, 6) })) : [] };
          if (r.supported && r.cert) this.ssl2Cert = r.cert;
          continue;
        }
        extOpts[p] = {};
        let { found, gotResponse } = await this.enumerate(p, extOpts[p]);
        if (!found.length && !gotResponse && p !== 'SSLv3' && p !== 'TLS1.3') {
          // Retry without extensions: some ancient stacks drop hellos that carry them.
          const retry = await this.enumerate(p, { extensions: false });
          if (retry.found.length) { found = retry.found; extOpts[p] = { extensions: false }; res.features.extensionIntolerant.push(p); }
        }
        res.protocols[p] = { supported: found.length > 0, ciphers: found };
      }
      // Nothing negotiated, and the server objected to the server name: the endpoint was not
      // analysed, which is a different result from "supports no protocol". (Once a name has
      // been accepted, refusals only come from hellos that cannot carry one, such as SSL 3.0.)
      if (this.nameRefused && !res.sniAuto && !enabled.some((p) => res.protocols[p]?.supported)) {
        res.sniRefused = { sni: this.t.sni || null, tried: this.sniTried || [] };
        this.log(`${this.t.host}:${this.t.port} refuses every handshake ${this.t.sni ? `for ${this.t.sni}` : 'without a server name'} (unrecognized_name); not analysed`);
      }

      // Server preference order
      if (this.cfg.serverPreference && this.cfg.enumerateCiphers) {
        for (const p of enabled) {
          const pr = res.protocols[p];
          if (!pr || !pr.supported || p === 'SSLv2') continue;
          const { preference, ordered } = await this.preference(p, pr.ciphers, extOpts[p]);
          pr.preference = preference;
          pr.ciphers = ordered;
        }
      }

      const legacy = ['TLS1.2', 'TLS1.1', 'TLS1.0', 'SSLv3'].filter((p) => res.protocols[p]?.supported);
      const best = legacy[0];

      // Groups
      if (this.cfg.enumerateGroups) {
        const tlsBest = legacy.find((p) => p !== 'SSLv3');
        const ecdhe = tlsBest && res.protocols[tlsBest].ciphers.filter((c) => c.kx === 'ECDHE').map((c) => c.id);
        if (ecdhe && ecdhe.length && extOpts[tlsBest].extensions !== false) {
          res.groups.legacy = await this.groupsLegacy(tlsBest, ecdhe, extOpts[tlsBest]);
        }
        if (res.protocols['TLS1.3']?.supported) res.groups.tls13 = await this.groups13();
      }

      // Full handshake at the best legacy version: certificate, extensions, features
      if (best) {
        const ids = res.protocols[best].ciphers.map((c) => c.id);
        const r = await this._probe({ version: PROTOCOLS[best].version, ciphers: [...ids, SCSV.EMPTY_RENEGOTIATION_INFO],
          heartbeat: true, alpn: ['h2', 'http/1.1'], ...extOpts[best] });
        const sh = r.serverHello;
        if (sh) {
          const has = (e) => sh.extensions.has(e);
          Object.assign(res.features, {
            secureRenegotiation: has(EXT.RENEGOTIATION_INFO),
            extendedMasterSecret: has(EXT.EXTENDED_MASTER_SECRET),
            encryptThenMac: has(EXT.ENCRYPT_THEN_MAC),
            sessionTicket: has(EXT.SESSION_TICKET),
            heartbeat: has(EXT.HEARTBEAT),
            ocspStapling: r.ocspStapled || has(EXT.STATUS_REQUEST),
            alpn: sh.alpn || null,
            sessionIdResumption: sh.sessionId.length > 0,
          });
          if (best === 'SSLv3') { delete res.features.extendedMasterSecret; }
        }
        if (r.certs && r.certs.length) {
          this.certDer = r.certs;
          res.cert = { source: best, chain: r.certs.map(parseCertificate) };
        }

        // Compression (CRIME)
        if (this.cfg.checkCompression) {
          const c = await this._probe({ version: PROTOCOLS[best].version, ciphers: ids, compression: [1, 0], ...extOpts[best] }, { stopAtServerHello: true });
          res.features.compression = !!(c.serverHello && c.serverHello.compression !== 0);
        }

        // TLS_FALLBACK_SCSV: connect with a version below the max with the SCSV signal
        if (this.cfg.checkFallback) {
          const all = [...(res.protocols['TLS1.3']?.supported ? ['TLS1.3'] : []), ...legacy];
          if (all.length >= 2) {
            const lower = all[1];
            const lowIds = res.protocols[lower].ciphers.map((c) => c.id);
            const f = await this._probe({ version: PROTOCOLS[lower].version, ciphers: [...lowIds, SCSV.FALLBACK], ...extOpts[lower] }, { stopAtServerHello: true });
            if (f.alert && f.alert.code === 86) res.features.fallbackScsv = true;
            else if (f.serverHello) res.features.fallbackScsv = false;
          } else res.features.fallbackScsv = null;
        }
      }

      // TLS 1.3: decrypt the server's flight to see the certificate when needed
      if (res.protocols['TLS1.3']?.supported && (!res.cert || this.cfg.tls13Cert === 'always')) {
        if (this.cfg.tls13Cert !== 'never') {
          this.probes++;
          const r = await fetchTLS13(this.t);
          if (r.ok) {
            if (!res.cert) { this.certDer = r.certs; res.cert = { source: 'TLS1.3', chain: r.certs.map(parseCertificate) }; }
            if (r.alpn && !res.features.alpn) res.features.alpn = r.alpn;
          } else res.tls13CertError = r.error || r.alert;
        }
      }
      if (!res.cert && this.ssl2Cert) { this.certDer = [this.ssl2Cert]; res.cert = { source: 'SSLv2', chain: [parseCertificate(this.ssl2Cert)] }; }

      if (res.cert) {
        const name = this.t.sni || (this.t.hostIsName ? this.t.host : null);
        res.cert.hostMatch = name ? hostMatches(res.cert.chain[0], name) : null;
        if (this.certDer && this.cfg.checkTrust !== false) res.cert.trust = verifyChain(this.certDer, this.cfg.extraCAs);
      }
      // Web server over TLS: HSTS header
      const web = res.service === 'https' || (!this.t.wrap && !STARTTLS.has(res.service) && /^(h2|http\/1)/.test(res.features.alpn || ''));
      if (web && this.cfg.checkHTTP !== false && !this.signal.aborted) { this.probes++; res.http = await plain.checkHSTS(this.t); }
      if (!this.t.wrap && !STARTTLS.has(res.service)) await this.webChecks(res, true);
      // Domain controllers: can NTLM logins be relayed to LDAPS?
      if (/^ldaps/.test(res.service || '') && this.cfg.checkLDAPBinding !== false && !this.signal.aborted) {
        if (!('ldap' in this.once)) { this.probes += 3; this.once.ldap = await checkChannelBinding(this.t); }
        const b = this.once.ldap;
        if (b) { res.banner = b.banner; this.accessFindings = [...(this.accessFindings || []), ...b.findings]; }
      }
    } catch (e) {
      if (e instanceof Aborted) res.error = 'aborted';
      else res.error = e.message;
    }
    return this._finish(res, started);
  }

  _finish(res, started) {
    res.probes = this.probes;
    const st = this.t.stats || { ok: 0, failed: 0 };
    res.connectStats = { ok: st.ok, failed: st.failed };
    res.durationMs = Date.now() - started;
    res.encrypted = !!(res.tls || res.ssh || res.ike || res.proto?.encrypted || (res.rdp && (res.rdp.tls || res.rdp.negotiation?.RDP?.supported)));
    // Nothing on the port was recognised: a service name would only be a guess from the port
    // number (or a hint), and misleads next to a missing grade. UDP ports are only listed
    // when their protocol answered, so those keep their name.
    const recognised = res.encrypted || res.plaintext || (res.proto && res.proto.protocolList.length) || (res.rdp && Object.keys(res.rdp.negotiation || {}).length);
    if (!recognised && res.transport !== 'udp') res.service = 'unknown';
    const extra = [];
    if (res.proto) extra.push(...res.proto.findings);
    if (res.http) extra.push(...(res.tls ? plain.hstsFindings(res.http) : plain.httpFindings(res.http)));
    if (res.plaintext) extra.push(...plain.plaintextFindings(res.service), ...(this.plainFindings || []));
    if (this.accessFindings) extra.push(...this.accessFindings);
    if (!res.encrypted && (res.plaintext || (res.proto && res.proto.protocolList.length))) {
      // Reachable without encryption (plaintext service, or a module that found no encryption)
      res.findings = sortFindings(extra);
      res.grade = res.findings.length && !res.proto?.inconclusive ? gradeFindings(res.findings) : null;
      if (res.proto?.inconclusive) res.note = res.proto.inconclusive;
      res.protocolList = res.proto ? res.proto.protocolList : [];
      if (st.failed) res.findings.push({ severity: 'info', category: 'connectivity', title: `Unreliable connectivity: ${st.failed} of ${st.ok + st.failed} connection attempts timed out`, detail: '' });
    }
    if (res.encrypted) {
      const g = res.tls || res.ssh || res.ike || res.rdp ? grade(res) : { findings: [], grade: null, certStatus: null };
      res.findings = sortFindings([...g.findings, ...extra]); res.certStatus = g.certStatus;
      res.grade = res.proto ? worseGrade(g.grade, gradeFindings(res.proto.findings)) : g.grade;
      if (res.proto?.inconclusive) { res.grade = '?'; res.note = res.proto.inconclusive; } // encryption is there, but could not be rated
      if ((res.http || this.accessFindings) && res.tls && g.grade && g.grade !== '?') res.grade = worseGrade(res.grade, gradeFindings(extra.filter((x) => x.category !== 'certificate')));
      if (st.failed) {
        const total = st.ok + st.failed;
        res.findings.push({ severity: 'info', category: 'connectivity', title: `Unreliable connectivity: ${st.failed} of ${total} connection attempts timed out`,
          detail: 'Each failed attempt was retried on a fresh connection, so results should be complete. Something in front of the server (load balancer, port-forward, firewall) is dropping new connections.' });
      }
      res.protocolList = res.ssh
        ? [res.ssh.ssh1 && 'SSH-1', res.ssh.ssh2 && 'SSH-2'].filter(Boolean)
        : res.ike ? [res.ike.ikev1?.supported && 'IKEv1', res.ike.ikev2?.supported && 'IKEv2'].filter(Boolean)
          : [...(res.proto ? res.proto.protocolList : []), ...PROTOCOL_ORDER.filter((p) => res.protocols[p]?.supported), ...(res.rdp?.negotiation?.RDP?.supported ? ['RDP-STD'] : [])];
    }
    return res;
  }
}

/** UDP protocol-module endpoint (IPMI, SNMP, DTLS, QUIC, OpenVPN, WireGuard, Kerberos, SQL Server Browser, SIP, L2TP, BACnet, KNX, smart lights and plugs). */
async function analyzeUDPModule(name, target, cfg, ctx = {}) {
  const started = Date.now();
  const res = { host: target.host, ip: target.ip, port: target.port, transport: 'udp', service: name, tls: false,
    protocols: {}, groups: {}, features: {}, findings: [], startedAt: new Date(started).toISOString() };
  const a = new EndpointAnalyzer(target, cfg, ctx);
  const mod = modules.load(name);
  const label = modules.labelOf(name);
  if (!mod) { res.note = `${label} support is not installed`; return a._finish(res, started); }
  let r;
  try { r = await mod.analyze({ ...target, transport: 'udp' }, modules.moduleOpts(cfg, ctx)); }
  catch (e) { r = { error: e.message, findings: [], protocolList: [] }; }
  a.probes += r.probes || 4;
  res.proto = { name, label, encrypted: r.encrypted ?? null, protocolList: r.protocolList || [], details: r.details || {}, findings: r.findings || [], tls: !!r.tls, error: r.error || null, ...(r.inconclusive && { inconclusive: r.inconclusive }) };
  if (r.error && !res.proto.protocolList.length) res.error = r.error;
  // DTLS / QUIC carry their own TLS-style details; OpenVPN-UDP can run the full TLS engine
  if (r.tls && typeof mod.wrapUdp === 'function' && cfg.tlsThroughWrappers !== false) {
    a.t.wrapUdp = mod.wrapUdp; a.t.service = null;
    return a._tls(res, started);
  }
  return a._finish(res, started);
}

/** IKE (UDP) endpoint analysis, in the same result shape as TCP endpoints. */
async function analyzeIKEEndpoint(target, cfg, ctx = {}) {
  const started = Date.now();
  const res = { host: target.host, ip: target.ip, port: target.port, transport: 'udp', service: 'ike', tls: false,
    protocols: {}, groups: {}, features: {}, findings: [], startedAt: new Date(started).toISOString() };
  try {
    res.ike = await analyzeIKE(target, { timeout: Math.min(cfg.readTimeoutMs || 3000, 4000), delay: cfg.probeDelayMs, signal: ctx.signal, enumerate: cfg.enumerateCiphers });
  } catch (e) { res.error = e.message; }
  const a = new EndpointAnalyzer(target, cfg, ctx);
  return a._finish(res, started);
}

/**
 * One address can serve several sites on a TLS port, told apart by the server name (SNI) in
 * the hello, so each analysis sees just one of them. `rows` are the results already obtained
 * for the address and port. This asks the server for its certificate without a name (when
 * target.nameless is set: nothing was analysed by address) and under every name in
 * target.names that has not been tried, and runs a full analysis wherever the certificate
 * is one not seen before. Returns those extra results, marked found: 'address' | 'name'.
 * Every TLS row gets sniNames: what each name led to.
 * target: { ip, port, names, nameless, connectTimeout, readTimeout, connectRetries }
 */
async function analyzeSites(target, rows, cfg, ctx = {}) {
  const usable = rows.filter((r) => r.tls && !r.proto && !r.rdp && !r.error && !r.sniRefused
    && Object.values(r.protocols || {}).some((p) => p.supported));
  if (!usable.length) return [];
  if (usable.some((r) => r.features?.extensionIntolerant?.length)) return []; // no extensions, so no server name either
  const log = ctx.log || (() => {});
  const tried = []; // { name, result, as }
  for (const r of rows) for (const x of r.sniNames || []) if (!tried.some((y) => y.name === x.name)) tried.push(x);
  const known = [...tried.map((x) => x.name), ...rows.flatMap((r) => [r.sni, r.host])];
  const candidates = [...(target.nameless ? [null] : []), ...sniCandidates(target.names, known)];
  if (!candidates.length) { if (tried.length) for (const r of usable) r.sniNames = tried; return []; }

  const base = { ip: target.ip, port: target.port, service: usable[0].service, connectTimeout: target.connectTimeout,
    readTimeout: target.readTimeout, connectRetries: target.connectRetries };
  const where = `${target.ip}:${target.port}`;
  const leafFor = async (name) => {
    const a = new EndpointAnalyzer({ ...base, host: target.ip, sni: name }, cfg, ctx);
    try { return await a.leaf(); } catch (e) { if (e instanceof Aborted) throw e; return {}; } finally { usable[0].probes += a.probes; }
  };
  const seen = new Map(); // certificate -> the server name it was presented for (null: no name)
  const out = [];
  try {
    // A site can hold several certificates (RSA and ECDSA) and pick one by the hello, so the
    // rows' own certificates are not enough to compare with: ask the same way for their names.
    for (const r of usable) {
      const fp = r.cert?.chain?.[0]?.fingerprintSHA256;
      if (fp && !seen.has(fp)) seen.set(fp, r.sni || null);
      const leaf = await leafFor(r.sni || null);
      if (leaf.fingerprint && !seen.has(leaf.fingerprint)) seen.set(leaf.fingerprint, r.sni || null);
    }
  } catch { return []; } // aborted
  for (const name of candidates) {
    if (ctx.signal?.aborted) break;
    let leaf;
    try { leaf = await leafFor(name); } catch { break; }
    if (!leaf.fingerprint) { tried.push({ name, result: leaf.refused ? 'refused' : 'none' }); continue; }
    if (seen.has(leaf.fingerprint)) { tried.push({ name, result: 'same', as: seen.get(leaf.fingerprint) }); continue; }
    seen.set(leaf.fingerprint, name);
    tried.push({ name, result: 'own' });
    log(`${where} presents another certificate ${name ? `as ${name}` : 'without a server name'}: analysing that too`);
    const t = name ? { ...base, host: name, sni: name, hostIsName: true, names: [], found: 'name' }
      : { ...base, host: target.ip, sni: null, hostIsName: false, names: [], found: 'address' };
    const r = await new EndpointAnalyzer(t, cfg, ctx).run();
    if (ctx.signal?.aborted) break;
    out.push(r);
  }
  log(`${where} server names tried: ${tried.map(describeName).join('; ')}`);
  for (const r of [...usable, ...out]) r.sniNames = tried;
  return out;
}

module.exports = { EndpointAnalyzer, analyzeIKEEndpoint, analyzeUDPModule, analyzeSites, describeName, sniCandidates, versionName };
