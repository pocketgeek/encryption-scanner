'use strict';
// Full analysis of one host:port: protocol support, cipher enumeration, server
// preference, key-exchange groups, protocol features, certificate.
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
const modules = require('./modules');
const { analyzeSSH, sshBanner } = require('./ssh/ssh');
const { analyzeRDP, isRDP } = require('./rdp/rdp');
const { analyzeIKE } = require('./ike/ike');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (id, w = 4) => `0x${id.toString(16).padStart(w, '0')}`;

// Popular suites for the quick "does this port speak TLS?" check.
const DETECT_SUITES = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
  0xc009, 0xc013, 0xc00a, 0xc014, 0x009e, 0x009f, 0x0033, 0x0039, 0x009c, 0x009d, 0x002f,
  0x0035, 0x000a, 0x0005, 0x0004, 0x0016, 0xc012, 0x003c, 0x003d, 0xc027, 0xc028, 0xc023, 0xc024];

class Aborted extends Error {}

class EndpointAnalyzer {
  constructor(target, cfg, ctx = {}) {
    this.t = target;              // { host, ip, port, service, sni, connectTimeout, readTimeout, connectRetries }
    if (!this.t.stats) this.t.stats = { ok: 0, failed: 0 };
    if (this.t.connectRetries == null) this.t.connectRetries = cfg.connectRetries ?? 3;
    this.cfg = cfg;
    this.log = ctx.log || (() => {});
    this.signal = ctx.signal || { aborted: false };
    this.probes = 0;
  }

  async _probe(helloOpts, opts) {
    if (this.signal.aborted) throw new Aborted('aborted');
    if (this.cfg.probeDelayMs) await sleep(this.cfg.probeDelayMs);
    this.probes++;
    const r = await probe(this.t, helloOpts, opts);
    if (r.connectError) {
      // one retry on transient connect failure
      await sleep(250);
      this.probes++;
      const r2 = await probe(this.t, helloOpts, opts);
      if (r2.connectError) throw new Error(`connection failed: ${r2.error}`);
      return r2;
    }
    return r;
  }

  /** Does the port speak TLS (directly or via STARTTLS)? Sets this.t.service. */
  async detect() {
    const known = this.t.service || DEFAULT_SERVICES[this.t.port];
    const hello = { version: 0x0303, tls13: true, supportedVersions: [0x0304, 0x0303, 0x0302, 0x0301],
      ciphers: DETECT_SUITES, keyShares: [{ group: 29, key: require('crypto').randomBytes(32) }] };
    const tryTLS = async (service) => {
      const t = { ...this.t, service };
      const r = await probe(t, hello, { stopAtServerHello: true });
      if (r.connectError) throw new Error(`connection failed: ${r.error}`);
      return r.tls ? r : null;
    };
    if (known === 'ssh' && this.cfg.checkSSH !== false) {
      let b;
      try { b = await sshBanner(this.t, known === 'ssh' ? (this.t.readTimeout || 6000) : 1500); }
      catch (e) { throw new Error(`connection failed: ${e.message}`); }
      if (b) { this.t.service = 'ssh'; this.banner = b; return 'ssh'; }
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

  async run() {
    const started = Date.now();
    const res = { host: this.t.host, port: this.t.port, sni: this.t.sni || null, service: null,
      tls: false, protocols: {}, groups: {}, features: {}, cert: null, findings: [], grade: null,
      startedAt: new Date(started).toISOString() };
    try {
      let isTLS;
      const mod = modules.moduleFor('tcp', this.t.port, this.t.service, this.cfg);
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
    res.proto = { name, label, encrypted: r.encrypted ?? null, protocolList: r.protocolList || [], details: r.details || {}, findings: r.findings || [], tls: !!r.tls, error: r.error || null };
    if (r.error && !res.proto.protocolList.length) res.error = r.error;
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
    if (['smtp', 'ftp', 'imap', 'pop3', 'nntp', 'sieve', 'mysql', 'vmware-authd'].includes(svc) && !(this.bannerRaw && this.bannerRaw.length)) svc = null;
    if (!svc || this.cfg.checkPlaintext === false) { res.note = 'Open port, no SSL/TLS detected'; return; }
    res.service = svc;
    res.plaintext = true;
    if (svc === 'http') {
      res.http = await plain.checkHTTP(this.t);
      this.probes++;
      if (res.http.status == null) { res.plaintext = false; res.note = 'Open port, no SSL/TLS detected'; delete res.http; return; }
    }
    res.note = 'No encryption offered';
  }

  async _tls(res, started) {
    try {
      res.tls = true;
      this.log(`${this.t.host}:${this.t.port} speaks TLS (${res.service || 'direct'}), enumerating`);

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
    const extra = [];
    if (res.proto) extra.push(...res.proto.findings);
    if (res.http) extra.push(...(res.tls ? plain.hstsFindings(res.http) : plain.httpFindings(res.http)));
    if (res.plaintext) extra.push(...plain.plaintextFindings(res.service));
    if (!res.encrypted && (res.plaintext || (res.proto && res.proto.protocolList.length))) {
      // Reachable without encryption (plaintext service, or a module that found no encryption)
      res.findings = sortFindings(extra);
      res.grade = res.findings.length ? gradeFindings(res.findings) : null;
      res.protocolList = res.proto ? res.proto.protocolList : [];
      if (st.failed) res.findings.push({ severity: 'info', category: 'connectivity', title: `Unreliable connectivity: ${st.failed} of ${st.ok + st.failed} connection attempts timed out`, detail: '' });
    }
    if (res.encrypted) {
      const g = res.tls || res.ssh || res.ike || res.rdp ? grade(res) : { findings: [], grade: null, certStatus: null };
      res.findings = sortFindings([...g.findings, ...extra]); res.certStatus = g.certStatus;
      res.grade = res.proto ? worseGrade(g.grade, gradeFindings(res.proto.findings)) : g.grade;
      if (res.http && res.tls && g.grade && g.grade !== '?') res.grade = worseGrade(res.grade, gradeFindings(extra.filter((x) => x.category !== 'certificate')));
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

/** UDP protocol-module endpoint (IPMI, SNMP, DTLS, QUIC, OpenVPN, WireGuard, Kerberos). */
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
  res.proto = { name, label, encrypted: r.encrypted ?? null, protocolList: r.protocolList || [], details: r.details || {}, findings: r.findings || [], tls: !!r.tls, error: r.error || null };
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

module.exports = { EndpointAnalyzer, analyzeIKEEndpoint, analyzeUDPModule, versionName };
