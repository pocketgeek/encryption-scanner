'use strict';
// Stand-in servers and helpers for the protocol tests (corporate.test.js, home.test.js): servers
// that answer as the protocol's documentation says, analysed by the scanner's own code.
const assert = require('assert');
const net = require('net');
const dgram = require('dgram');
const https = require('https');
const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { EndpointAnalyzer, analyzeUDPModule } = require('../src/analyzer');
const { DEFAULT_CONFIG } = require('../src/store');

const L = '127.0.0.1';
const tests = []; const t = (name, fn) => tests.push([name, fn]);
const closers = [];
const u16 = (n) => Buffer.from([n >> 8, n & 0xff]);
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
const le16 = (n) => Buffer.from([n & 0xff, n >> 8]);
const le32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const cat = (...x) => Buffer.concat(x.map((v) => (typeof v === 'string' ? Buffer.from(v, 'latin1') : v)));
const serve = (onData, onConnect) => new Promise((resolve) => {
  const srv = net.createServer((sock) => {
    sock.on('error', () => {}); sock.state = {};
    const idle = setTimeout(() => sock.destroy(), 1500); sock.on('close', () => clearTimeout(idle));
    if (onConnect) onConnect(sock);
    sock.on('data', (d) => { srv.received.push(d); try { if (onData(sock, d) === false) sock.destroy(); } catch { sock.destroy(); } });
  });
  srv.received = []; closers.push(() => srv.close()); srv.listen(0, L, () => resolve(srv));
});
const udpServe = (onMsg) => new Promise((resolve) => {
  const s = dgram.createSocket('udp4'); s.received = [];
  s.on('message', (m, r) => { s.received.push(m); const a = onMsg(m, r); if (a) s.send(a, r.port, r.address); });
  closers.push(() => s.close()); s.bind(0, L, () => resolve(s));
});
const cfg = { ...DEFAULT_CONFIG, checkTrust: false, reverseDns: false, readTimeoutMs: 1200, connectTimeoutMs: 1000, connectRetries: 0, discoveryRetries: 0, serverPreference: false, enumerateGroups: false, enumerateCiphers: false, protocols: { ...DEFAULT_CONFIG.protocols, SSLv2: false } };
const target = (port, service, more) => ({ host: L, ip: L, port, service: service || null, sni: null, hostIsName: false, names: [], connectTimeout: 1000, readTimeout: 1200, connectRetries: 0, ...more });
const analyse = (srv, service, c = cfg) => new EndpointAnalyzer(target(srv.address().port, service), c).run();
const udp = (name, s) => analyzeUDPModule(name, target(s.address().port), { ...cfg, checkIndustrial: true, readTimeoutMs: 400 });
const titles = (r) => r.findings.map((f) => `${f.severity}: ${f.title}`);
const has = (r, re) => assert(titles(r).some((x) => re.test(x)), `${re} not in ${JSON.stringify(titles(r))} (${r.service}, ${r.banner}, ${r.error})`);
const hasNot = (r, re) => assert(!titles(r).some((x) => re.test(x)), `${re} in ${JSON.stringify(titles(r))}`);
const ours = (d, ...starts) => starts.some((s) => d.subarray(0, s.length).toString('latin1') === s);

const web = (routes, server) => (method, url, headers, body) => {
  const r = routes[url.split('?')[0]]; const a = typeof r === 'function' ? r(headers, body, method) : r;
  return { status: 404, body: 'not found', ...(a || {}), headers: { ...(server && { Server: server }), ...(a?.headers || {}) } };
};
const httpServe = (handler, chunked) => serve((s, d) => {
  s.state.t = (s.state.t || '') + d.toString('latin1'); const i = s.state.t.indexOf('\r\n\r\n'); if (!/^(GET|POST)/.test(s.state.t)) return false;
  if (i < 0) return; const len = Number((s.state.t.match(/content-length: (\d+)/i) || [])[1] || 0); if (s.state.t.length < i + 4 + len) return;
  const [method, url] = s.state.t.split(' '); const a = handler(method, url, Object.fromEntries(s.state.t.slice(0, i).split('\r\n').slice(1).map((l) => [l.split(': ')[0].toLowerCase(), l.split(': ')[1]])), s.state.t.slice(i + 4));
  const body = chunked ? `${a.body.length.toString(16)}\r\n${a.body}\r\n0\r\n\r\n` : a.body;
  s.end(`HTTP/1.1 ${a.status} X\r\n${Object.entries(a.headers).map(([k, v]) => `${k}: ${v}\r\n`).join('')}${chunked ? 'Transfer-Encoding: chunked' : `Content-Length: ${a.body.length}`}\r\nConnection: close\r\n\r\n${body}`);
});

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'standins-')); closers.push(() => fs.rmSync(dir, { recursive: true, force: true }));
let pair = null; // the TLS tests need the openssl binary, which the container image does not have
try {
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(dir, 'k'), '-out', path.join(dir, 'c'), '-days', '30', '-subj', '/CN=corp.test'], { stdio: 'ignore' });
  pair = { key: fs.readFileSync(path.join(dir, 'k')), cert: fs.readFileSync(path.join(dir, 'c')) };
} catch { console.log('# openssl not found: TLS tests skipped'); }
const tTLS = (name, fn) => { if (pair) t(name, fn); };
const httpsServe = (handler) => new Promise((resolve) => {
  const s = https.createServer(pair, (q, a) => { let b = ''; q.on('data', (d) => { b += d; }); q.on('end', () => { const r = handler(q.method, q.url, q.headers, b); a.writeHead(r.status, r.headers); a.end(r.body); }); });
  s.on('tlsClientError', () => {}); closers.push(() => { s.closeAllConnections(); s.close(); }); s.listen(0, L, () => resolve(s));
});

/** Runs all tests at the same time, then ends the process. */
async function run() {
  let failed = 0;
  await Promise.all(tests.map(async ([name, fn]) => { try { await fn(); console.log(`ok - ${name}`); } catch (e) { failed++; console.error(`not ok - ${name}\n${e.stack || e}`); } }));
  for (const c of closers) try { c(); } catch { /* */ }
  process.exit(failed ? 1 : 0);
}

module.exports = { L, t, tTLS, closers, u16, u32, le16, le32, cat, serve, udpServe, cfg, target, analyse, udp, titles, has, hasNot, ours, web, httpServe, httpsServe, pair, run };
