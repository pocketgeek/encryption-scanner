'use strict';
// Dashboard HTTP server (no dependencies): static UI, JSON API, Server-Sent Events.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const store = require('./store');
const { Scan } = require('./scanner');
const { SUITES } = require('./tls/ciphers');
const { buildTargets, parsePorts, formatPorts } = require('./targets');
const { Probe, applyToTargets } = require('./probe');
const { reportPDF } = require('./report');
const { hostNames } = require('./dns');
const { pool } = require('./scanner');

// Port probes (separate from scans), kept in memory
const probes = new Map();
function startProbe(opts) {
  const running = [...probes.values()].filter((x) => x.state.status === 'running');
  if (running.length >= 3) throw new Error('Three probes are already running; stop one first');
  const id = 'p' + Date.now().toString(36) + crypto.randomBytes(2).toString('hex');
  const pr = new Probe(id, opts, JSON.parse(JSON.stringify(config)));
  probes.set(id, pr);
  while (probes.size > 20) probes.delete(probes.keys().next().value);
  pr.on('update', (s) => broadcast('probe', s));
  pr.run();
  return pr;
}

/** Check targets/ports so the dashboard can show mistakes when saving. */
function validateConfig(c) {
  const warnings = [];
  let def = [];
  try { def = parsePorts(c.ports); } catch (e) { warnings.push(`Default ports: ${e.message}`); }
  try { parsePorts(c.ikePorts); } catch (e) { warnings.push(`IKE ports: ${e.message}`); }
  const { hosts, errors } = buildTargets(c.targets, c.exclude, def, c.maxHosts);
  warnings.push(...errors);
  const endpoints = hosts.reduce((n, h) => n + h.ports.length, 0);
  return { warnings, summary: `${hosts.length} host(s), ${endpoints} host:port pair(s)` };
}

const HOST = process.env.HOST || '127.0.0.1';
const PORT = Number(process.env.PORT || 8088);
const AUTH = process.env.DASH_USER && process.env.DASH_PASS
  ? 'Basic ' + Buffer.from(`${process.env.DASH_USER}:${process.env.DASH_PASS}`).toString('base64') : null;
const PUBLIC = path.join(__dirname, '..', 'public');

let config = store.loadConfig();
let current = null;        // running Scan
const clients = new Set(); // SSE responses
const logRing = [];

function broadcast(event, data) {
  const msg = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of clients) res.write(msg);
}

function startScan(trigger = 'manual') {
  if (current && current.state.status === 'running') throw new Error('A scan is already running');
  const id = new Date().toISOString().replace(/[:.]/g, '-') + '-' + crypto.randomBytes(2).toString('hex');
  const scan = new Scan(id, JSON.parse(JSON.stringify(config)));
  // Previous completed scan of the same targets, for change detection
  const tk = store.targetsKey(config);
  const prevMeta = store.listScans().find((s) => s.status === 'completed' && s.targetsKey === tk);
  if (prevMeta) scan.previous = store.loadScan(prevMeta.id);
  scan.state.trigger = trigger;
  current = scan;
  logRing.length = 0;
  let saveTimer = null;
  const saveSoon = () => { if (!saveTimer) saveTimer = setTimeout(() => { saveTimer = null; store.saveScan(scan); }, 2000); };
  scan.on('log', (l) => { logRing.push(l); if (logRing.length > 500) logRing.shift(); broadcast('log', l); });
  scan.on('progress', (s) => broadcast('progress', s));
  scan.on('result', (r) => { broadcast('result', { scanId: id, result: r }); saveSoon(); });
  scan.on('done', () => {
    clearTimeout(saveTimer); store.saveScan(scan); store.prune(config.keepScans);
    broadcast('done', scan.state);
  });
  store.saveScan(scan);
  scan.run();
  return scan;
}

// Optional scheduler
let lastScheduled = Date.now();
setInterval(() => {
  const m = config.scheduleMinutes;
  if (!m) return;
  if (Date.now() - lastScheduled >= m * 60000 && !(current && current.state.status === 'running')) {
    lastScheduled = Date.now();
    try { startScan('schedule'); } catch { /* ignore */ }
  }
}, 15000);

function send(res, code, body, type = 'application/json') {
  res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store' });
  res.end(type === 'application/json' ? JSON.stringify(body) : body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 5e6) req.destroy(); });
    req.on('end', () => { try { resolve(data ? JSON.parse(data) : {}); } catch (e) { reject(e); } });
  });
}

function toCSV(scan) {
  const head = ['host', 'ip', 'names', 'name_source', 'mac', 'port', 'service', 'encrypted', 'grade', 'protocols', 'weak_or_insecure_ciphers', 'cert_subject', 'cert_expires', 'cert_status', 'cert_trust', 'findings', 'changes_since_previous_scan', 'error'];
  const q = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const rows = scan.results.map((r) => {
    const ciphers = [];
    for (const [p, v] of Object.entries(r.protocols || {})) for (const c of v.ciphers || []) if (['insecure', 'weak'].includes(c.strength)) ciphers.push(`${p}:${c.name}`);
    for (const [k, list] of Object.entries(r.ssh?.algorithms || {})) for (const a of list) if (['insecure', 'weak'].includes(a.strength)) ciphers.push(`ssh-${k}:${a.name}`);
    if (r.ike) {
      for (const [k, list] of Object.entries({ encr: r.ike.ikev2?.encryption, prf: r.ike.ikev2?.prf, integ: r.ike.ikev2?.integrity, dh: r.ike.ikev2?.dhGroups })) for (const a of list || []) if (['insecure', 'weak'].includes(a.strength)) ciphers.push(`ikev2-${k}:${a.name}`);
      for (const t of r.ike.ikev1?.transforms || []) if (['insecure', 'weak'].includes(t.strength)) ciphers.push(`ikev1:${t.enc}/${t.hash}/${t.auth}/${t.group}`);
    }
    for (const m of r.rdp?.encryptionMethods || []) ciphers.push(`rdp-std:${m.replace(/ /g, '_')}`);
    const leaf = r.cert?.chain?.[0];
    const keys = (r.ssh?.hostKeys || []).map((k) => `${k.keyType} ${k.bits} ${k.fingerprint}`).join('; ');
    return [r.host, r.ip, (r.ptr || []).join(' '), r.ptrSource || '', r.mac || '', `${r.port}${r.transport === 'udp' ? '/udp' : ''}`, r.service, r.encrypted ? 'yes' : r.plaintext ? 'NO' : '', r.grade, (r.protocolList || []).join(' '), ciphers.join(' '),
      leaf?.subject?.text || (keys ? `SSH host keys: ${keys}` : ''), leaf?.notAfter, r.certStatus, r.cert?.trust?.status, (r.findings || []).map((f) => `[${f.severity}] ${f.title}`).join('; '),
      (r.changes || []).map((c) => c.title).join('; '), r.error].map(q).join(',');
  });
  return [head.join(','), ...rows].join('\n');
}

const STATIC = { '/': 'index.html', '/index.html': 'index.html', '/app.js': 'app.js', '/style.css': 'style.css' };
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css' };

const server = http.createServer(async (req, res) => {
  if (AUTH && req.headers.authorization !== AUTH) {
    res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="Encryption Scanner"' });
    return res.end('Authentication required');
  }
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;
  try {
    if (req.method === 'GET' && STATIC[p]) {
      const f = path.join(PUBLIC, STATIC[p]);
      return send(res, 200, fs.readFileSync(f), MIME[path.extname(f)]);
    }
    if (p === '/api/config' && req.method === 'GET') return send(res, 200, { config, defaults: store.DEFAULT_CONFIG, portsAdded: store.portsAdded() });
    if (p === '/api/config' && req.method === 'PUT') {
      config = store.saveConfig(await readBody(req));
      lastScheduled = Date.now();
      return send(res, 200, { config, ...validateConfig(config) });
    }
    // The notice about default ports that an update added to the saved configuration: dismiss it, or undo the change
    if (p === '/api/config/ports-added' && req.method === 'POST') {
      config = store.settlePortsAdded(config, (await readBody(req)).undo === true);
      return send(res, 200, { config });
    }
    if (p === '/api/scan/start' && req.method === 'POST') {
      const s = startScan('manual');
      return send(res, 200, { id: s.id });
    }
    if (p === '/api/scan/stop' && req.method === 'POST') {
      if (current && (current.state.status === 'running' || current.state.status === 'pending')) current.stop();
      return send(res, 200, { ok: true });
    }
    if (p === '/api/scan/current' && req.method === 'GET') {
      if (!current) return send(res, 200, null);
      return send(res, 200, { ...current.state, results: current.results, log: logRing });
    }
    if (p === '/api/scans' && req.method === 'GET') return send(res, 200, store.listScans());
    // Look up names (reverse DNS / mDNS / NetBIOS) for results of a finished scan that have none yet
    let nm = p.match(/^\/api\/scans\/([\w-]+)\/names$/);
    if (nm && req.method === 'POST') {
      if (current && current.id === nm[1] && current.state.status === 'running') return send(res, 409, { error: 'scan is running' });
      const live = current && current.id === nm[1];
      const doc = live ? { results: current.results } : store.loadScan(nm[1]);
      if (!doc) return send(res, 404, { error: 'not found' });
      const todo = [...new Set((doc.results || []).filter((r) => r.ip && r.ptrSource === undefined).map((r) => r.ip))];
      const found = new Map();
      await pool(todo, 32, async (ip) => { found.set(ip, await hostNames(ip, config).catch(() => ({ names: [], source: null }))); }, { aborted: false });
      for (const r of doc.results || []) {
        const f = found.get(r.ip); if (!f) continue;
        r.ptr = f.names; r.ptrSource = f.source; if (f.mac) r.mac = f.mac;
      }
      if (todo.length) { if (live) store.saveScan(current); else store.saveScan({ id: nm[1], state: (({ results, config: c, ...rest }) => rest)(doc), cfg: doc.config, results: doc.results }); }
      return send(res, 200, { looked_up: todo.length, named: [...found.values()].filter((f) => f.names.length).length, results: doc.results });
    }
    let m = p.match(/^\/api\/scans\/([\w-]+)(\.csv|\.json|\.pdf)?$/);
    if (m) {
      if (req.method === 'DELETE') {
        if (current && current.id === m[1] && current.state.status === 'running') return send(res, 409, { error: 'scan is running' });
        return send(res, 200, { ok: store.deleteScan(m[1]) });
      }
      const doc = current && current.id === m[1] ? { ...current.state, config: current.cfg, results: current.results } : store.loadScan(m[1]);
      if (!doc) return send(res, 404, { error: 'not found' });
      if (m[2] === '.csv') {
        res.writeHead(200, { 'Content-Type': 'text/csv', 'Content-Disposition': `attachment; filename="encryption-scan-${m[1]}.csv"` });
        return res.end(toCSV(doc));
      }
      if (m[2] === '.pdf') {
        const filters = Object.fromEntries(['q', 'grade', 'proto', 'service', 'issues', 'nontls', 'nopq'].map((k) => [k, url.searchParams.get(k) || '']));
        const buf = reportPDF(doc, { filters });
        res.writeHead(200, { 'Content-Type': 'application/pdf', 'Content-Length': buf.length, 'Content-Disposition': `attachment; filename="encryption-report-${m[1]}.pdf"` });
        return res.end(buf);
      }
      if (m[2] === '.json') {
        res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Disposition': `attachment; filename="encryption-scan-${m[1]}.json"` });
        return res.end(JSON.stringify(doc, null, 2));
      }
      return send(res, 200, doc);
    }
    if (p === '/api/probe' && req.method === 'POST') return send(res, 200, { id: startProbe(await readBody(req)).id });
    if (p === '/api/probe/estimate' && req.method === 'POST') return send(res, 200, new Probe('est', await readBody(req), config).estimate());
    if (p === '/api/probes' && req.method === 'GET') return send(res, 200, [...probes.values()].map((x) => x.state).reverse());
    m = p.match(/^\/api\/probe\/(\w+)(\/stop|\/apply)?$/);
    if (m) {
      const pr = probes.get(m[1]);
      if (!pr) return send(res, 404, { error: 'probe not found' });
      if (m[2] === '/stop' && req.method === 'POST') { pr.stop(); return send(res, 200, { ok: true }); }
      if (m[2] === '/apply' && req.method === 'POST') {
        const body = await readBody(req);
        const ports = (body.ports || []).map((x) => ({ port: Number(x.port), transport: x.transport === 'udp' ? 'udp' : 'tcp', service: /^[a-z0-9-]+$/.test(x.service || '') ? x.service : null }))
          .filter((x) => x.port >= 1 && x.port <= 65535);
        if (!ports.length) return send(res, 400, { error: 'no ports selected' });
        const host = String(body.host || pr.state.host).replace(/^\[|\]$/g, '');
        const r = applyToTargets(config.targets, host, ports, formatPorts);
        config = store.saveConfig({ ...config, targets: r.text });
        return send(res, 200, { config, line: r.line, replaced: r.replaced, ...validateConfig(config) });
      }
      return send(res, 200, pr.state);
    }
    if (p === '/api/ciphers') return send(res, 200, [...SUITES.values()]);
    if (p === '/api/events') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
      res.write(': connected\n\n');
      clients.add(res);
      const ping = setInterval(() => res.write(': ping\n\n'), 20000);
      req.on('close', () => { clearInterval(ping); clients.delete(res); });
      return;
    }
    send(res, 404, { error: 'not found' });
  } catch (e) {
    send(res, 400, { error: e.message });
  }
});

for (const id of store.markInterrupted()) console.log(`Scan ${id} was interrupted by a restart; marked as interrupted.`);

server.listen(PORT, HOST, () => {
  console.log(`Encryption Scanner dashboard: http://${HOST.includes(':') ? `[${HOST}]` : HOST}:${PORT}/`);
  if (HOST !== '127.0.0.1' && HOST !== 'localhost' && !AUTH) {
    console.log('WARNING: dashboard is reachable from the network without auth. Set DASH_USER and DASH_PASS.');
  }
});

// Exit promptly on stop signals (docker stop sends SIGTERM; as PID 1, Node would otherwise
// ignore it until the container is killed). A scan still running is saved as interrupted.
for (const sig of ['SIGTERM', 'SIGINT']) {
  process.once(sig, () => {
    try { for (const id of store.markInterrupted()) console.log(`Scan ${id} stopped by ${sig}; marked as interrupted.`); } catch {}
    server.close();
    process.exit(0);
  });
}
