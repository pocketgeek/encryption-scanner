'use strict';
// Checks on web ports, over HTTP and HTTPS alike, for access that a login should have stopped:
// admin APIs that answer anyone (Docker, kubelet, etcd, Elasticsearch, Consul), WinRM's logins,
// the web enrolment pages of Active Directory Certificate Services, and home automation hubs
// (hubs.js). They only read what shows whether a login is required, and never send credentials.
const https = require('https');
const crypto = require('crypto');
const { httpRequest, hostHeader, authChallenge } = require('./plaintext');
const { identifyWinRM } = require('./corpprobes');
const { HUBS, HUB_PORTS } = require('./hubs');
const { greeting } = require('./wsgreeting');

const MAX_BODY = 64 * 1024;

/**
 * One request over HTTPS, in the form httpRequest() has for HTTP. Uses Node's TLS, as the HSTS
 * check does, only to carry HTTP (the cipher analysis is done by the scanner's own TLS code).
 */
function httpsRequest(target, path, post) {
  return new Promise((resolve) => {
    const servername = target.sni || (target.hostIsName ? target.host : undefined);
    const req = https.request({ host: target.ip || target.host, port: target.port, path, method: post ? 'POST' : 'GET', servername,
      headers: { Host: servername || hostHeader(target), 'User-Agent': 'encryption-scanner', Accept: '*/*', ...(post ? { 'Content-Type': post.type, 'Content-Length': Buffer.byteLength(post.body), ...post.headers } : {}) },
      rejectUnauthorized: false, timeout: target.readTimeout || 6000, ciphers: 'ALL:@SECLEVEL=0', minVersion: 'TLSv1', agent: false }, (res) => {
      let body = Buffer.alloc(0);
      const done = () => { resolve({ status: res.statusCode, headers: Object.fromEntries(Object.entries(res.headers).map(([k, v]) => [k, [].concat(v)])), body: body.subarray(0, MAX_BODY).toString('utf8') }); res.destroy(); };
      res.on('data', (d) => { body = Buffer.concat([body, d]); if (body.length >= MAX_BODY) done(); });
      res.on('end', done); res.on('error', done); res.on('close', done);
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e) => resolve({ error: e.message }));
    req.end(post ? post.body : undefined);
  });
}
const requester = (target, tls) => (path, post) => (tls ? httpsRequest : httpRequest)(target, path, post);

const json = (r) => { try { const j = JSON.parse(r.body); return j && typeof j === 'object' ? j : {}; } catch { return {}; } };
const text = (v) => (typeof v === 'string' ? v.replace(/[^\x20-\x7e]/g, '').slice(0, 60) : '');
const refused = (r) => r.status === 401 || r.status === 403;

/**
 * Admin APIs. check(get) resolves to null when something else answers, else to
 * { version, open }: open is true when the API served a request without a login, false when it
 * asked for one, null when that could not be told. `finding` replaces parts of the usual finding
 * of an open one, `findings` are others.
 */
const APIS = {
  docker: { label: 'Docker Engine API', title: 'Docker API open without a login',
    detail: 'Anyone who can reach the port can start a container with the host\'s disk mounted, which makes them root on the host. Require client certificates (--tlsverify), or use the local socket over SSH.',
    async check(get) {
      const r = await get('/version'); const j = json(r);
      return r.status === 200 && j.ApiVersion ? { version: text(j.Version), open: true } : refused(r) && /docker/i.test(`${(r.headers.server || [])[0]} ${r.body}`) ? { open: false } : null;
    } },
  kubelet: { label: 'Kubernetes kubelet API', title: 'Kubelet API open without a login',
    detail: 'The kubelet lists its pods to anyone, and on this port the same access usually runs commands inside them. Set authentication.anonymous.enabled to false and authorization.mode to Webhook.',
    async check(get) {
      const r = await get('/pods');
      return r.status === 200 && /"kind"\s*:\s*"PodList"/.test(r.body) ? { open: true } : refused(r) && /^\s*(Unauthorized|Forbidden)/i.test(r.body) ? { open: false } : null;
    } },
  etcd: { label: 'etcd', title: 'etcd readable without a login',
    detail: 'etcd counted its keys for a client without a login, so it serves their values too. In a Kubernetes cluster that is every secret, and writing to etcd means control of the cluster. Require client certificates (--client-cert-auth).',
    async check(get) {
      const v = json(await get('/version'));
      if (!v.etcdserver) return null;
      // all keys, but only their number: no key or value is sent back
      const r = await get('/v3/kv/range', { type: 'application/json', body: '{"key":"AA==","range_end":"AA==","count_only":true}' });
      const j = json(r);
      return { version: text(v.etcdserver), open: r.status === 200 && j.header ? true : refused(r) || /user name is empty|permission denied|invalid auth token/i.test(r.body || '') ? false : null };
    } },
  elasticsearch: { label: 'Elasticsearch', title: 'Elasticsearch open without a login',
    detail: 'Anyone who can reach the port can read, change and delete every index. Enable the security features (xpack.security.enabled, or the OpenSearch security plugin).',
    async check(get) {
      const r = await get('/'); const j = json(r);
      if (r.status === 200 && j.cluster_name && j.version?.number) return { version: text(j.version.number), open: true, label: /opensearch/i.test(`${j.version.distribution} ${j.tagline}`) ? 'OpenSearch' : undefined };
      return r.status === 401 && /security_exception|realm="(security|OpenSearch)/i.test(`${r.body} ${(r.headers['www-authenticate'] || []).join()}`) ? { open: false } : null;
    } },
  consul: { label: 'Consul API', title: 'Consul API open without a token',
    detail: 'The agent shows its configuration to anyone, so ACLs are off or allow everything. Anyone who can reach the port can read the key-value store and register services, and with script checks enabled run commands on the host. Enable ACLs with a default policy of "deny".',
    async check(get) {
      const r = await get('/v1/agent/self'); const j = json(r);
      return r.status === 200 && j.Config?.Datacenter ? { version: text(j.Config.Version), open: true } : refused(r) && /permission denied|ACL/i.test(r.body) ? { open: false } : null;
    } },
  ...HUBS,
};
const API_PORTS = { ...HUB_PORTS, 2375: 'docker', 2376: 'docker', 10250: 'kubelet', 10255: 'kubelet', 2379: 'etcd', 9200: 'elasticsearch', 8500: 'consul', 8501: 'consul' };
const HINTS = { 'docker-tls': 'docker' };

/**
 * The APIs to ask for on a port: the one the service hint names, else the one its page looks like
 * (http.hub, see hubs.js) and the one that usually has the port number. Without those switched off.
 */
function apisFor(port, hint, cfg = {}, http = null) {
  const on = (name) => (HUBS[name] ? cfg.checkHomeAutomation !== false : cfg.checkAdminAPIs !== false);
  const named = HINTS[hint] || hint;
  // Daikin's adapters have no start page: asked for where a small web server on port 80 has none either
  const pageless = port === 80 && !http?.hub && http?.finalStatus >= 400 && !http.server && !http.auth ? 'daikin' : null;
  const names = APIS[named] ? [named] : hint && !/^(https?|tls)$/.test(hint) ? [] : [http?.hub || pageless, API_PORTS[port]];
  return [...new Set(names)].filter((name) => name && on(name));
}

async function checkAPI(name, target, tls) {
  const api = APIS[name];
  const r = await api.check(requester(target, tls), (path, enough, say) => greeting(target, path, tls, enough, say), tls).catch(() => null);
  if (!r) return null;
  const readOnly = name === 'kubelet' && target.port === 10255;
  const label = r.label || api.label;
  return { banner: `${label}${r.version ? ` ${r.version}` : ''}${r.open ? `: ${api.openBanner || 'answers without a login'}` : r.open === false ? ': login required' : ''}`,
    login: r.login ? label : null,
    findings: [...(r.findings || []), ...(!r.open ? [] : [readOnly
      ? { severity: 'high', category: 'authentication', title: 'Kubelet read-only port open', detail: 'Anyone who can reach the port can list the node\'s pods with their settings, which often include passwords in environment variables. Set readOnlyPort to 0.' }
      : { severity: api.severity || 'critical', category: 'authentication', title: api.title.replace('Elasticsearch', label), detail: api.detail, ...r.finding }])] };
}

/** WinRM over HTTPS (5986): which logins it takes. */
async function checkWinRM(target) {
  const request = requester(target, true);
  const r = await identifyWinRM((post) => request('/wsman', post));
  return r && { banner: r.banner, findings: r.schemes.includes('Basic') ? [{ severity: 'low', category: 'authentication', title: 'WinRM accepts Basic logins',
    detail: 'TLS protects the password on the way, but the server receives it readable, and it can be guessed by anyone who reaches the port. Allow Kerberos only (Auth\\Basic = false).' }] : [] };
}

/**
 * Active Directory Certificate Services, web enrolment (/certsrv/): asks for an NTLM login where
 * a made-up path on the same server does not. Only worth asking on Microsoft's web server.
 */
async function checkCertsrv(target, tls) {
  const get = requester(target, tls);
  const ntlm = (r) => { const a = r.status === 401 ? authChallenge(r.headers) : null; return !!a && a.schemes.some((s) => s === 'NTLM' || s === 'Negotiate'); };
  const page = await get('/certsrv/');
  if (!ntlm(page)) return null;
  const control = await get(`/certsrv-${crypto.randomBytes(4).toString('hex')}/`);
  if (control.error || control.status === 401) return null; // everything on this server wants a login
  return { banner: 'Active Directory certificate web enrolment (/certsrv/)', findings: [tls
    ? { severity: 'info', category: 'authentication', title: 'AD CS web enrolment accepts Windows logins', detail: 'Safe against NTLM relaying only if Extended Protection for Authentication is set to "Required" in IIS, which cannot be seen from outside. Check it, or remove the role if it is not used.' }
    : { severity: 'critical', category: 'authentication', title: 'AD CS web enrolment over plain HTTP (ESC8)', detail: 'An attacker who gets a domain controller or administrator to log in to them can relay that NTLM login to /certsrv/, obtain a certificate in its name and take over the domain. Switch to HTTPS with Extended Protection required and NTLM disabled, or remove the role.' }] };
}

module.exports = { APIS, API_PORTS, apisFor, checkAPI, checkWinRM, checkCertsrv, httpsRequest };
