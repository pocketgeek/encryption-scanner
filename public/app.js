'use strict';
/* Dashboard client: vanilla JS, no build step. All server-derived text is escaped. */
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const api = async (path, opts = {}) => {
  const r = await fetch(path, { headers: { 'Content-Type': 'application/json' }, ...opts });
  const j = await r.json().catch(() => null);
  if (!r.ok) throw new Error((j && j.error) || r.statusText);
  return j;
};

const TLS_PROTOS = ['SSLv2', 'SSLv3', 'TLS1.0', 'TLS1.1', 'TLS1.2', 'TLS1.3'];
const PROTOS = [...TLS_PROTOS, 'RDP-STD', 'SSH-1', 'SSH-2', 'IKEv1', 'IKEv2'];
// Protocols reported by the other modules (SMB, SQL Server, DTLS, QUIC, SNMP, IPMI, ...): status by name.
function protoStatusOf(p) {
  if (PROTO_STATUS[p]) return PROTO_STATUS[p];
  if (/^(SMB1|PPTP|SNMPv1|SNMPv2c|IPMI ?1\.5|DTLS ?1\.0$|SIP$|L2TP|Modbus TCP|S7comm|ISO-on-TCP|BACnet|KNXnet|ESPHome \(plain|Kasa|Tuya 3\.1|LIFX|WiZ|Yeelight|Speedwire$|GoodWe|HEOS|ADB$|Smarter|Sony Simple|JURA|Midea [12]$|Gree)/i.test(p)) return /SMB1|PPTP|IPMI|Modbus|^ADB/i.test(p) ? 'critical' : 'serious';
  if (/^(SMB ?2|IPMI ?2|VNC|TP-Link|Tuya)/i.test(p)) return 'warning';
  if (/^(SMB ?3|DTLS ?1\.[23]|QUIC|SNMPv3|Kerberos|OpenVPN|WireGuard|TDS ?8|ESPHome|HomeKit|KNX IP Secure|Modbus Security|ADB \(TLS|miIO|Midea 3)/i.test(p)) return 'good';
  return 'neutral';
}
const allProtos = () => {
  const extra = new Set();
  for (const r of state.results) for (const p of r.protocolList || []) if (!PROTOS.includes(p)) extra.add(p);
  return [...PROTOS, ...[...extra].sort()];
};
const PROTO_LABEL = { SSLv2: 'SSL 2.0', SSLv3: 'SSL 3.0', 'TLS1.0': 'TLS 1.0', 'TLS1.1': 'TLS 1.1', 'TLS1.2': 'TLS 1.2', 'TLS1.3': 'TLS 1.3', 'SSH-1': 'SSH 1', 'SSH-2': 'SSH 2', 'RDP-STD': 'RDP legacy', IKEv1: 'IKEv1', IKEv2: 'IKEv2' };
const PROTO_STATUS = { SSLv2: 'critical', SSLv3: 'serious', 'TLS1.0': 'warning', 'TLS1.1': 'warning', 'TLS1.2': 'good', 'TLS1.3': 'good', 'SSH-1': 'critical', 'SSH-2': 'good', 'RDP-STD': 'serious', IKEv1: 'warning', IKEv2: 'good' };
const isEnc = (r) => !!(r.encrypted ?? (r.tls || r.ssh));
/** Reverse-DNS names that differ from the host as entered. */
const ptrNames = (r) => { const h = String(r.host || '').toLowerCase().replace(/\.$/, ''); return (r.ptr || []).filter((n) => n.toLowerCase() !== h); };
/** The other forms of an endpoint's address: its IP (for host names) and its PTR name(s). */
const isIpText = (h) => /^[\d.]+$/.test(h || '') || String(h || '').includes(':');
/** Hostname of an endpoint: the target name, else its first reverse-DNS / mDNS / NetBIOS name. */
const hostnameOf = (r) => (r.host && !isIpText(r.host) ? r.host : (r.ptr || [])[0] || '');
/** Further names of an endpoint, shown under the hostname. */
const moreNames = (r) => { const h = hostnameOf(r).toLowerCase(); return (r.ptr || []).filter((n) => n.toLowerCase() !== h); };
const NAME_SOURCE = { dns: 'reverse DNS', '/etc/hosts': '/etc/hosts', mdns: 'mDNS', netbios: 'NetBIOS' };
const altNames = (r) => { const p = ptrNames(r); return [...(r.ip && r.ip !== r.host ? [r.ip] : []), ...p.slice(0, 3), ...(p.length > 3 ? [`+${p.length - 3} more`] : [])]; };
const rowKey = (r) => `${r.host}|${r.ip}|${r.port}|${r.transport || 'tcp'}`;
/** Rows that are not targets: found on a target's address under another server name, or without one. */
const FOUND = { name: 'found by server name', address: 'by address, no server name', sqlbrowser: 'port given by SQL Server Browser' };
const SNI_RESULT = { refused: 'refused', none: 'no certificate received', own: 'its own certificate, listed separately', used: 'accepted; the address is analysed under it' };
const sniResult = (x) => SNI_RESULT[x.result] || (x.result === 'same' ? `same certificate as ${x.as || 'without a name'}` : x.result);
const portLabel = (r) => `${r.port}${r.transport === 'udp' ? '/udp' : ''}`;
const ikeItems = (r) => r.ike ? [...(r.ike.ikev2?.encryption || []), ...(r.ike.ikev2?.prf || []), ...(r.ike.ikev2?.integrity || []), ...(r.ike.ikev2?.dhGroups || []),
  ...(r.ike.ikev1?.transforms || []).map((t) => ({ ...t, name: `${t.enc}/${t.hash}/${t.auth}/${t.group}` }))] : [];
/** Open but not encrypted (and analysed without error). Ports nothing was sent to (printers, industrial) are neither. */
const isPlain = (r) => !isEnc(r) && !r.error && !r.notProbed;
const NO_ENC = '__none';
const hasProto = (r, p) => (p === NO_ENC ? isPlain(r) : (r.protocolList || []).includes(p));
const sshAlgs = (r) => r.ssh?.algorithms ? Object.values(r.ssh.algorithms).flat() : [];
const STRENGTH = { insecure: ['critical', '✖', 'insecure'], weak: ['serious', '▲', 'weak'], acceptable: ['warning', '●', 'ok'], strong: ['good', '✔', 'strong'] };
const SEV = { critical: ['critical', '✖'], high: ['serious', '▲'], medium: ['warning', '●'], low: ['neutral', '○'], info: ['neutral', 'i'] };
const GRADE_ORDER = ['A+', 'A', 'A-', 'B', 'C', 'F', '?'];
const NOT_GRADED = '__none'; // grade filter value: endpoints without a grade
/** The service a row is listed under. Rows saved without one count as unknown. */
const serviceOf = (r) => r.service || 'unknown';
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

const badge = (kind, icon, label, title = '') => `<span class="badge b-${kind}" title="${esc(title)}">${icon} ${esc(label)}</span>`;
const protoBadge = (p) => { const s = protoStatusOf(p); return badge(s, s === 'good' ? '✔' : s === 'critical' ? '✖' : s === 'neutral' ? '•' : '▲', PROTO_LABEL[p] || p); };
const PQ_RE = /mlkem|kyber|sntrup|frodo|hqc|bike|ml-kem/i;
/** Post-quantum hybrid key exchange support: true / false / null (not applicable). */
function pqOf(r) {
  if (r.ssh?.algorithms) return r.ssh.algorithms.kex.some((a) => PQ_RE.test(a.name));
  if (r.tls) {
    const g = [...(r.groups?.tls13 || []), ...(r.groups?.legacy || [])];
    if (g.length) return g.some((x) => PQ_RE.test(x.name || ''));
    return r.protocols?.['TLS1.3']?.supported ? null : false;
  }
  if (r.proto?.details && (r.proto.name === 'quic' || r.proto.name === 'dtls')) { const s = JSON.stringify(r.proto.details); if (/group/i.test(s)) return PQ_RE.test(s); }
  if (r.ike) return false;
  return null;
}
const sevBadge = (s) => badge(SEV[s][0], SEV[s][1], s);
const strengthBadge = (s, reasons) => badge(STRENGTH[s][0], STRENGTH[s][1], STRENGTH[s][2], (reasons || []).join('; '));
const gradeEl = (g) => `<span class="grade g-${esc(g || '?')}">${esc(g || '—')}</span>`;

let state = { scan: null, results: [], viewingId: null, live: true, sort: { key: 'grade', asc: false }, config: null, defaults: null,
  open: new Set(), several: [] }; // open: the addresses whose endpoints are listed; several: those on screen that have more than one

// ---------- tabs ----------
$$('.tabs button').forEach((b) => b.addEventListener('click', () => showTab(b.dataset.tab)));
function showTab(t) {
  $$('.tabs button').forEach((b) => b.classList.toggle('active', b.dataset.tab === t));
  $$('.tab').forEach((s) => s.classList.toggle('active', s.id === `tab-${t}`));
  if (t === 'history') loadHistory();
}

// ---------- derived values ----------
function weakCount(r) {
  let n = 0;
  for (const p of Object.values(r.protocols || {})) for (const c of p.ciphers || []) if (c.strength === 'insecure' || c.strength === 'weak') n++;
  for (const a of [...sshAlgs(r), ...ikeItems(r)]) if (a.strength === 'insecure' || a.strength === 'weak') n++;
  n += (r.rdp?.encryptionMethods || []).length;
  return n;
}
function worstSev(r) { return Math.max(-1, ...(r.findings || []).map((f) => SEV_RANK[f.severity])); }
const leafOf = (r) => r.cert?.chain?.[0];

// ---------- summary ----------
/** A change's endpoint as "hostname ip:port" (hostname from the current results when the scan was by IP). */
function changeEndpoint(c) {
  const m = String(c.endpoint || '').match(/^(.+?)(?: \((.+)\))?:(\d+)(\/udp)?$/);
  const host = c.host || (m && m[1]); const ip = c.ip || (m && (m[2] || m[1])); const port = c.port || (m && Number(m[3]));
  const udp = c.transport ? c.transport === 'udp' : !!(m && m[4]);
  const r = state.results.find((x) => (x.host === host || x.ip === ip) && x.port === port && ((x.transport || 'tcp') === 'udp') === udp);
  const name = r ? hostnameOf(r) : (host && !isIpText(host) ? host : '');
  const addr = `${ip || host}:${port}${udp ? '/udp' : ''}`;
  if (!m && !c.host) return esc(c.endpoint || '');
  return name ? `${esc(name)} <span class="muted mono">${esc(addr)}</span>` : `<span class="mono">${esc(addr)}</span>`;
}

/** " (http, telnet, …)": the unencrypted services found, most common first. */
function plainServices(rs) {
  const n = new Map(); for (const r of rs) if (r.service && r.service !== 'unknown') n.set(r.service, (n.get(r.service) || 0) + 1);
  const top = [...n].sort((x, y) => y[1] - x[1]).map(([s]) => s);
  return top.length ? ` (${top.slice(0, 3).join(', ')}${top.length > 3 ? ', …' : ''})` : '';
}

/** What login, if any, a plain-HTTP endpoint asks for. */
function httpLogin(h) {
  if (h.auth) return badge(h.auth.schemes.includes('Basic') ? 'critical' : 'serious', '✖', `${h.auth.schemes.join(', ')} authentication`) + (h.auth.realm ? ` <span class="muted">realm "${esc(h.auth.realm)}"</span>` : '');
  if (h.login?.kind === 'form') return h.login.postsToHttps ? badge('serious', '▲', 'password form (posts to HTTPS)') : badge('critical', '✖', 'password form over HTTP');
  if (h.login?.kind === 'title') return badge('serious', '▲', 'login page (by title)') + ` <span class="muted">${esc(h.login.title)}</span>`;
  if (h.login?.kind === 'script') return badge('serious', '▲', 'login page (by script)') + ` <span class="muted">${esc(h.login.hint)}</span>`;
  return h.auth === undefined ? '' : 'none found';
}

function renderSummary() {
  const rs = state.results;
  const tls = rs.filter(isEnc);
  const plain = rs.filter(isPlain);
  const held = rs.filter((r) => r.notProbed).length;
  const errs = rs.length - tls.length - plain.length - held;
  const legacy = tls.filter((r) => (r.protocolList || []).some((p) => ['SSLv2', 'SSLv3', 'TLS1.0', 'TLS1.1', 'SSH-1', 'RDP-STD', 'IKEv1'].includes(p)));
  const crit = rs.filter((r) => worstSev(r) >= 3);
  const certBad = tls.filter((r) => r.certStatus === 'bad' || r.certStatus === 'warn');
  const insecureCiphers = tls.filter((r) => Object.values(r.protocols || {}).some((p) => (p.ciphers || []).some((c) => c.strength === 'insecure')) || [...sshAlgs(r), ...ikeItems(r)].some((a) => a.strength === 'insecure') || (r.rdp?.encryptionMethods || []).length > 0);
  const tiles = [
    ['Endpoints', rs.length, `${tls.length} encrypted · ${plain.length} unencrypted${errs ? ` · ${errs} not analysed` : ''}${held ? ` · ${held} left alone` : ''}`],
    ['Encrypted', tls.length, `${tls.filter((r) => r.tls).length} TLS · ${tls.filter((r) => r.ssh).length} SSH · ${tls.filter((r) => r.rdp).length} RDP · ${tls.filter((r) => r.ike).length} IKE · ${tls.filter((r) => r.proto).length} other`],
    ['Unencrypted', plain.length, `${plain.filter((r) => (r.findings || []).length).length} with findings${plainServices(plain)}`],
    ['High / critical findings', crit.length, `endpoints (${crit.filter(isEnc).length} encrypted, ${crit.filter(isPlain).length} unencrypted)`],
    ['Legacy protocols', legacy.length, 'SSL 2/3, TLS 1.0/1.1, SSH 1, RDP legacy security, IKEv1'],
    ['Insecure algorithms', insecureCiphers.length, 'endpoints offering NULL, EXPORT, RC4, DES, anon or MD5'],
    ['Certificate issues', certBad.length, 'expired, self-signed, mismatch, weak'],
  ];
  $('#tiles').innerHTML = tiles.map(([l, v, s]) => `<div class="tile"><div class="l">${esc(l)}</div><div class="v">${v}</div><div class="s">${esc(s)}</div></div>`).join('');

  const protoCounts = [...allProtos(), NO_ENC].map((p) => [p === NO_ENC ? 'No encryption' : PROTO_LABEL[p] || p, rs.filter((r) => hasProto(r, p)).length, p]).filter(([, v]) => v > 0);
  hbar($('#protoChart'), protoCounts, rs.length, (lab, v, key) => (key === NO_ENC ? badge('critical', '✖', 'No encryption') : `${protoBadge(key)}`));
  const gc = GRADE_ORDER.map((g) => [g, rs.filter((r) => r.grade === g).length, g]).filter(([, v]) => v > 0);
  const ungraded = rs.filter((r) => !GRADE_ORDER.includes(r.grade)).length;
  if (ungraded) gc.push(['Not graded', ungraded, '']);
  hbar($('#gradeChart'), gc, rs.length, (lab, v, key) => (key ? gradeEl(lab) : '<span class="muted">Not graded</span>'));

  const fc = new Map();
  for (const r of rs) for (const f of r.findings || []) {
    const k = f.title.replace(/\(.*?\d+.*?\)/, '').replace(/chain #\d+/, 'chain').trim();
    const cur = fc.get(k) || { n: 0, sev: f.severity };
    cur.n++; if (SEV_RANK[f.severity] > SEV_RANK[cur.sev]) cur.sev = f.severity;
    fc.set(k, cur);
  }
  // post-quantum readiness
  const pq = rs.map((r) => [r, pqOf(r)]).filter(([, v]) => v !== null);
  const pqYes = pq.filter(([, v]) => v).length;
  hbar($('#pqChart'), [['Hybrid PQ', pqYes, 'yes'], ['Classical only', pq.length - pqYes, 'no']], pq.length,
    (lab, v, key) => key === 'yes' ? badge('good', '✔', lab) : badge('warning', '●', lab));
  if (!pq.length) $('#pqChart').innerHTML = '<p class="muted">No endpoints with key-exchange data yet.</p>';
  else $('#pqChart').insertAdjacentHTML('beforeend', '<p class="hint">ML-KEM / sntrup hybrids (TLS X25519MLKEM768, SSH mlkem768x25519 / sntrup761) protect recorded traffic against future quantum decryption. TLS 1.3 endpoints count only when groups were enumerated.</p>');
  // changes since previous scan
  const ch = (state.changes || []).filter((c) => c.severity !== 'info' || /New endpoint|no longer/.test(c.title));
  $('#changesCard').hidden = !ch.length;
  $('#changesList').innerHTML = ch.slice(0, 30).map((c) => `<div class="finding line">${sevBadge(c.severity)}<div><span class="ep">${changeEndpoint(c)}</span> ${esc(c.title)}${c.detail ? `<div class="d">${esc(c.detail)}</div>` : ''}</div></div>`).join('')
    + (ch.length > 30 ? `<p class="muted">…and ${ch.length - 30} more</p>` : '');

  const top = [...fc].sort((a, b) => SEV_RANK[b[1].sev] - SEV_RANK[a[1].sev] || b[1].n - a[1].n).slice(0, 8);
  $('#topFindings').innerHTML = top.length
    ? top.map(([t, { n, sev }]) => `<div class="finding line">${sevBadge(sev)}<div>${esc(t)} <span class="muted">· ${n}</span></div></div>`).join('')
    : '<p class="muted">None yet.</p>';
}

const tip = document.createElement('div'); tip.className = 'tip'; tip.hidden = true; document.body.appendChild(tip);
function hbar(el, rows, total, labelFn) {
  const max = Math.max(1, ...rows.map((r) => r[1]));
  if (!rows.length) { el.innerHTML = '<p class="muted">No data.</p>'; return; }
  el.innerHTML = rows.map(([lab, v, key]) => `<div class="row" data-tip="${esc(lab)}: ${v} of ${total} endpoint(s)">
      <div class="lab">${labelFn(lab, v, key)}</div>
      <div class="track"><div class="bar" style="width:${(v / max) * 100}%"></div></div>
      <div class="val">${v}</div></div>`).join('');
  $$('.row', el).forEach((row) => {
    row.addEventListener('mousemove', (e) => { tip.hidden = false; tip.textContent = row.dataset.tip; tip.style.left = `${e.clientX + 12}px`; tip.style.top = `${e.clientY + 12}px`; });
    row.addEventListener('mouseleave', () => { tip.hidden = true; });
  });
}

// ---------- results table ----------
function sortVal(r, k) {
  switch (k) {
    case 'host': return (hostnameOf(r) || '\uffff').toLowerCase();
    case 'ip': return String(r.ip || '').split('.').map((x) => x.padStart(3, '0')).join('.');
    case 'port': return r.port;
    case 'service': return r.service || '';
    case 'grade': return isEnc(r) ? GRADE_ORDER.length - GRADE_ORDER.indexOf(r.grade || '?') : -1;
    case 'weak': return weakCount(r);
    case 'pq': { const v = pqOf(r); return v === true ? 2 : v === false ? 1 : isPlain(r) ? 0 : -1; }
    case 'cert': return leafOf(r)?.subject?.CN || '';
    case 'expires': return leafOf(r)?.notAfter || '';
    case 'issues': return worstSev(r) * 1000 + (r.findings || []).length;
    default: return 0;
  }
}
/** The name cell of an endpoint. `brief` leaves its further names out: the row of its address lists them. */
function nameCell(r, brief) {
  const h = hostnameOf(r); const more = brief ? [] : moreNames(r);
  const found = FOUND[r.found] ? `<div class="muted">${esc(FOUND[r.found])}</div>` : '';
  if (!h) return found || '<span class="muted">—</span>';
  const src = r.host === h ? '' : NAME_SOURCE[r.ptrSource] || '';
  return `<div${src ? ` title="from ${esc(src)}"` : ''}>${esc(h)}</div>${found}${more.slice(0, 2).map((n) => `<div class="muted">${esc(n)}</div>`).join('')}${more.length > 2 ? `<div class="muted">+${more.length - 2} more</div>` : ''}`;
}
const expiryCell = (notAfter) => { const days = Math.round((Date.parse(notAfter) - Date.now()) / 864e5); return `<span class="nowrap">${esc(notAfter.slice(0, 10))}</span> <span class="muted">(${days < 0 ? 'expired' : days + 'd'})</span>`; };
const CERT_KIND = { ok: ['good', '✔'], warn: ['warning', '●'], bad: ['serious', '▲'] };
const findingBadges = (counts) => ['critical', 'high', 'medium'].filter((s) => counts[s]).map((s) => badge(SEV[s][0], SEV[s][1], `${counts[s]} ${s}`)).join('');
const byPort = (a, b) => a.port - b.port || (a.transport === 'udp' ? 1 : 0) - (b.transport === 'udp' ? 1 : 0);
const uniq = (list) => [...new Set(list)];

/** One endpoint's row. kind: 'member' beneath the row of its address; 'single' when it is its address's only one, in a list that has address rows. */
function endpointRow(r, kind) {
  const leaf = leafOf(r);
  const certKind = CERT_KIND[r.certStatus];
  const counts = {};
  for (const f of r.findings || []) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const fb = findingBadges(counts);
  const wk = weakCount(r);
  const name = nameCell(r, kind === 'member');
  return `<tr${kind ? ` class="${kind}"` : ''} data-key="${esc(rowKey(r))}">
      <td>${kind === 'single' ? `<div class="gname"><span class="expander"></span><div>${name}</div></div>` : name}</td>
      <td class="mono">${esc(r.ip || '')}</td>
      <td class="num">${esc(portLabel(r))}</td>
      <td>${serviceOf(r) === 'unknown' ? '<span class="muted" title="The port is open, but the scanner did not recognise what answers on it">unknown</span>' : esc(r.service)}</td>
      <td>${r.error && !isEnc(r) ? badge('serious', '▲', 'error', r.error) : r.grade ? gradeEl(r.grade) : '<span class="muted">—</span>'}</td>
      <td>${isEnc(r) ? (r.protocolList || []).map(protoBadge).join('') : r.error ? '' : r.notProbed ? badge('neutral', '–', 'not probed') : r.http?.redirectsToHttps ? badge('neutral', '→', 'no encryption, redirects to HTTPS') : badge('critical', '✖', 'no encryption')}</td>
      <td>${(() => { const v = pqOf(r); return v === true ? badge('good', '✔', 'PQ') : v === false ? badge('warning', '●', 'classical') : isPlain(r) ? badge('neutral', '', 'N/A', 'not encrypted: no key exchange to rate') : '<span class="muted" title="key exchange not determined">—</span>'; })()}</td>
      <td class="num">${isEnc(r) ? (wk ? badge('serious', '▲', String(wk)) : badge('good', '✔', '0')) : ''}</td>
      <td>${leaf ? `${certKind ? badge(certKind[0], certKind[1], r.certStatus) : ''} ${esc(leaf.subject?.CN || leaf.subject?.text || '')}`
        : r.ssh ? `<span class="muted">host keys:</span> ${esc((r.ssh.hostKeys || []).map((k) => `${k.keyType} ${k.bits}`).join(', ') || '—')}`
        : r.ike ? `<span class="muted">vendor:</span> ${esc((r.ike.vendorIds || []).map((v) => v.name || v.hex.slice(0, 12)).join(', ') || '—')}`
        : r.rdp?.standardSecurity?.serverKey ? `<span class="muted">RDP key:</span> ${esc(`${r.rdp.standardSecurity.serverKey.type} RSA ${r.rdp.standardSecurity.serverKey.bits}`)}`
        : r.proto ? `<span class="muted">${esc(r.proto.label)}</span>`
        : r.tls ? '<span class="muted">n/a</span>' : ''}${(r.changes || []).some((c) => c.severity !== 'info') ? ` ${badge('warning', 'Δ', 'changed', r.changes.map((c) => c.title).join('; '))}` : ''}</td>
      <td>${leaf ? expiryCell(leaf.notAfter) : ''}</td>
      <td>${fb || (isEnc(r) ? '<span class="muted">—</span>' : esc(r.error || r.note || ''))}</td>
    </tr>`;
}

// ---------- results by IP address ----------
/** An endpoint's address. A name that did not resolve stands for itself. */
const addrKey = (r) => r.ip || r.host || '';
const GRADES_WORST_FIRST = ['F', 'C', 'B', 'A-', 'A', 'A+', '?'];

/** The endpoints of each IP address taken together, addresses in the order of `rows`: what the row of an address shows and sorts by. */
function addresses(rows) {
  const by = new Map();
  for (const r of rows) { const k = addrKey(r); if (!by.has(k)) by.set(k, []); by.get(k).push(r); }
  const totals = new Map(); // endpoints the scan found on an address, also those the filters hide
  for (const r of state.results) totals.set(addrKey(r), (totals.get(addrKey(r)) || 0) + 1);
  return [...by].map(([key, list]) => {
    const names = []; const seen = new Set();
    const add = (n) => { const k = String(n || '').toLowerCase(); if (k && !seen.has(k)) { seen.add(k); names.push(n); } };
    // Its ports, names and certificates read the same however the list is sorted: by port, and what it was scanned under first
    const ports = [...list].sort((a, b) => byPort(a, b) || String(a.host).localeCompare(String(b.host)));
    const own = [...ports].sort((a, b) => (a.found ? 1 : 0) - (b.found ? 1 : 0));
    own.forEach((r) => add(hostnameOf(r))); own.forEach((r) => (r.ptr || []).forEach(add));
    const enc = list.filter(isEnc);
    const counts = {}; let sev = -1; let findings = 0;
    for (const r of list) for (const f of r.findings || []) { counts[f.severity] = (counts[f.severity] || 0) + 1; findings++; sev = Math.max(sev, SEV_RANK[f.severity]); }
    const pq = list.map(pqOf);
    const leaves = own.map(leafOf).filter(Boolean);
    return {
      key, rows: list, total: totals.get(key) || list.length, names, counts, sev, findings,
      services: uniq(ports.map((r) => `${portLabel(r)}\t${serviceOf(r)}`)).map((x) => x.split('\t')), // [port, service], each once
      grades: GRADES_WORST_FIRST.map((g) => [g, list.filter((r) => r.grade === g).length]).filter(([, n]) => n), // [grade, endpoints], worst first
      errors: list.filter((r) => r.error && !isEnc(r)).length,
      encrypted: enc.length,
      pqYes: pq.filter((v) => v === true).length, pqNo: pq.filter((v) => v === false).length,
      weak: enc.reduce((n, r) => n + weakCount(r), 0),
      certStatus: ['bad', 'warn', 'ok'].find((s) => list.some((r) => leafOf(r) && r.certStatus === s)),
      certNames: uniq(leaves.map((c) => c.subject?.CN || c.subject?.text || '').filter(Boolean)),
      expires: leaves.map((c) => c.notAfter).filter(Boolean).sort()[0],
      changes: uniq(list.flatMap((r) => (r.changes || []).filter((c) => c.severity !== 'info').map((c) => c.title))),
    };
  });
}
/** What the row of an address sorts by: what it shows in that column, else where the first of its endpoints belongs. */
function addressSortVal(g, k) {
  switch (k) {
    case 'host': return (g.names[0] || '\uffff').toLowerCase();
    case 'grade': return g.grades.length ? GRADE_ORDER.length - GRADE_ORDER.indexOf(g.grades[0][0]) : -1;
    case 'pq': return g.pqNo ? 1 : g.pqYes ? 2 : g.rows.every(isPlain) ? 0 : -1;
    case 'weak': return g.weak;
    case 'expires': return g.expires || '';
    case 'issues': return g.sev * 1000 + g.findings;
    default: return sortVal(g.rows[0], k); // address, port, service, certificate: its endpoints are in the list's order
  }
}
/**
 * The row of an address with several endpoints: their ports and services, worst grade, certificates and findings together.
 * The protocols column stays empty: protocols belong to one endpoint, and a mix of them reads like the protocols of one.
 */
function addressRow(g, open) {
  const n = g.rows.length;
  const moreThan = (list, max) => (list.length > max ? ` <span class="muted nowrap">+${list.length - max} more</span>` : '');
  const times = (k) => (k > 1 ? ` ×${k}` : '');
  const more = g.names.slice(1);
  const pq = g.pqYes && g.pqNo ? badge('warning', '●', `${g.pqYes} of ${g.pqYes + g.pqNo} PQ`, 'endpoints with post-quantum key exchange, of those where it could be determined')
    : g.pqYes ? badge('good', '✔', 'PQ') : g.pqNo ? badge('warning', '●', 'classical')
    : g.rows.every(isPlain) ? badge('neutral', '', 'N/A', 'not encrypted: no key exchange to rate') : '<span class="muted" title="key exchange not determined">—</span>';
  return `<tr class="address${open ? ' open' : ''}" data-address="${esc(g.key)}">
      <td><div class="gname"><button type="button" class="expander" aria-expanded="${open}" aria-label="${open ? 'Hide' : 'Show'} the ${n} endpoints of ${esc(g.names[0] || g.key)}">${open ? '−' : '+'}</button><div>
        ${g.names.length ? `<div>${esc(g.names[0])}</div>` : ''}${more.slice(0, 2).map((x) => `<div class="muted">${esc(x)}</div>`).join('')}${more.length > 2 ? `<div class="muted">+${more.length - 2} more</div>` : ''}
        <div class="muted">${n}${g.total > n ? ` of ${g.total}` : ''} endpoints</div></div></div></td>
      <td class="mono">${esc(g.rows[0].ip || '')}</td>
      <td colspan="2" class="num">${g.services.slice(0, 8).map(([port, service]) => `<span class="nowrap">${esc(port)} <span class="muted">${esc(service)}</span></span>`).join(', ')}${moreThan(g.services, 8)}</td>
      <td title="The worst grade of its endpoints. Their grades: ${esc(g.grades.map(([grade, k]) => `${grade}${times(k)}`).join(', ') || 'none')}">${g.grades.length ? gradeEl(g.grades[0][0]) : ''}${g.errors ? ` ${badge('serious', '▲', `error${times(g.errors)}`)}` : ''}${g.grades.length || g.errors ? '' : '<span class="muted">—</span>'}</td>
      <td></td>
      <td>${pq}</td>
      <td class="num">${g.encrypted ? (g.weak ? badge('serious', '▲', String(g.weak), 'added up over its endpoints') : badge('good', '✔', '0')) : ''}</td>
      <td>${g.certNames.length ? `${g.certStatus ? badge(CERT_KIND[g.certStatus][0], CERT_KIND[g.certStatus][1], g.certStatus) : ''} ${esc(g.certNames[0])}${moreThan(g.certNames, 1)}` : ''}${g.changes.length ? ` ${badge('warning', 'Δ', 'changed', g.changes.join('; '))}` : ''}</td>
      <td${g.certNames.length > 1 ? ' title="The certificate that expires first"' : ''}>${g.expires ? expiryCell(g.expires) : ''}</td>
      <td>${findingBadges(g.counts) || '<span class="muted">—</span>'}</td>
    </tr>`;
}
function toggleAddress(key) {
  const refocus = document.activeElement?.classList.contains('expander');
  if (!state.open.delete(key)) state.open.add(key);
  renderTable();
  if (refocus) $$('#resultsTable tr.address').find((tr) => tr.dataset.address === key)?.querySelector('.expander').focus();
}

function renderTable() {
  const q = $('#fSearch').value.trim().toLowerCase();
  const fg = $('#fGrade').value; const fp = $('#fProto').value; const fs = $('#fService').value;
  const onlyIssues = $('#fIssues').checked; const nonTls = $('#fNonTls').checked; const noPq = $('#fNoPq').checked;
  let rows = state.results.filter((r) => {
    if ((isPlain(r) || r.notProbed) && !nonTls) return false;
    if (noPq && !(pqOf(r) === false || isPlain(r))) return false;
    if (fg && (fg === NOT_GRADED ? GRADE_ORDER.includes(r.grade) : r.grade !== fg)) return false;
    if (fp && !hasProto(r, fp)) return false;
    if (fs && serviceOf(r) !== fs) return false;
    if (onlyIssues && worstSev(r) < 3) return false;
    if (q) {
      const hay = [r.host, r.ip, ...(r.ptr || []), r.port, r.service, r.grade, r.error, r.banner, leafOf(r)?.subject?.text,
        ...(r.findings || []).map((f) => f.title),
        ...Object.values(r.protocols || {}).flatMap((p) => (p.ciphers || []).map((c) => c.name)),
        ...sshAlgs(r).map((a) => a.name), ...ikeItems(r).map((a) => a.name), ...(r.rdp?.encryptionMethods || []), r.ssh?.banner, r.transport, ...(r.ssh?.hostKeys || []).map((k) => k.fingerprint)].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  const { key, asc } = state.sort;
  const cmp = (x, y) => (x < y ? -1 : x > y ? 1 : 0) * (asc ? 1 : -1);
  const grouped = $('#fGroup').checked;
  // Where the sorted column does not tell them apart: addresses in their order, and the endpoints of an address by port
  if (grouped) rows.sort((a, b) => { const x = sortVal(a, 'ip'); const y = sortVal(b, 'ip'); return (x < y ? -1 : x > y ? 1 : 0) || byPort(a, b); });
  rows.sort((a, b) => cmp(sortVal(a, key), sortVal(b, key)));
  $$('#resultsTable th').forEach((th) => { th.classList.toggle('sorted', th.dataset.sort === key); th.classList.toggle('asc', th.dataset.sort === key && asc); });

  // One row per IP address. An address with several endpoints lists them beneath it once it is opened
  const groups = grouped ? addresses(rows).sort((a, b) => cmp(addressSortVal(a, key), addressSortVal(b, key))) : [];
  const several = groups.filter((g) => g.rows.length > 1);
  $('#resultsTable tbody').innerHTML = grouped
    ? groups.map((g) => (g.rows.length === 1 ? endpointRow(g.rows[0], several.length ? 'single' : '')
      : addressRow(g, state.open.has(g.key)) + (state.open.has(g.key) ? g.rows.map((r) => endpointRow(r, 'member')).join('') : ''))).join('')
    : rows.map((r) => endpointRow(r)).join('');
  state.several = several.map((g) => g.key);
  const allOpen = several.length > 0 && several.every((g) => state.open.has(g.key));
  const all = $('#expandAll');
  all.hidden = !several.length; all.textContent = allOpen ? '−' : '+'; all.setAttribute('aria-expanded', allOpen);
  all.title = `${allOpen ? 'Hide' : 'Show'} the endpoints of every address`; all.setAttribute('aria-label', all.title);
  $('#emptyMsg').hidden = state.results.length > 0;
  $$('#resultsTable tbody tr').forEach((tr) => tr.addEventListener('click', () => (tr.dataset.address === undefined ? openDetail(tr.dataset.key) : toggleAddress(tr.dataset.address))));
}
$('#expandAll').addEventListener('click', (e) => {
  e.stopPropagation(); // not a click on the column heading: the list keeps its order
  const allOpen = state.several.every((k) => state.open.has(k));
  for (const k of state.several) { if (allOpen) state.open.delete(k); else state.open.add(k); }
  renderTable();
  $('#expandAll').focus();
});
$$('#resultsTable th[data-sort]').forEach((th) => th.addEventListener('click', () => {
  const k = th.dataset.sort;
  state.sort = { key: k, asc: state.sort.key === k ? !state.sort.asc : k === 'host' || k === 'port' };
  renderTable();
}));
['#fSearch', '#fGrade', '#fProto', '#fService', '#fIssues', '#fNonTls', '#fNoPq'].forEach((s) => $(s).addEventListener('input', () => { renderTable(); updateExportLinks(); }));
$('#fGroup').addEventListener('input', renderTable);
/** Give a filter list its options, [[value, label]], after `first`, the choice that does not filter. */
function fillSelect(sel, first, options) {
  const key = options.map((o) => o.join('\t')).join('\n');
  if (sel.dataset.options === key) return; // unchanged: leave the list alone, it may be open
  sel.dataset.options = key;
  const cur = sel.value;
  sel.innerHTML = `<option value="">${esc(first)}</option>` + options.map(([v, label]) => `<option value="${esc(v)}">${esc(label)}</option>`).join('');
  sel.value = options.some(([v]) => v === cur) ? cur : ''; // a choice these results no longer have stops filtering
}
/** The grade, protocol and service filters offer only what the results on screen contain. */
function fillFilters() {
  const grades = new Set(); const protos = new Set(); const services = new Set(); let ungraded = false; let plain = false;
  for (const r of state.results) {
    if (GRADE_ORDER.includes(r.grade)) grades.add(r.grade); else ungraded = true;
    for (const p of r.protocolList || []) protos.add(p);
    if (isPlain(r)) plain = true;
    services.add(serviceOf(r));
  }
  fillSelect($('#fGrade'), 'All grades', [...GRADE_ORDER.filter((g) => grades.has(g)).map((g) => [g, g]), ...(ungraded ? [[NOT_GRADED, 'Not graded']] : [])]);
  fillSelect($('#fProto'), 'Any protocol', [...(plain ? [[NO_ENC, 'No encryption']] : []), ...allProtos().filter((p) => protos.has(p)).map((p) => [p, `${PROTO_LABEL[p] || p} supported`])]);
  fillSelect($('#fService'), 'Any service', [...services].sort((a, b) => (a === 'unknown') - (b === 'unknown') || a.localeCompare(b)).map((s) => [s, s])); // by name, "unknown" last
}

function renderAll() { fillFilters(); renderSummary(); renderTable(); updateExportLinks(); fillMissingNames(); }

/** Finished scans from before name lookups (or with them pending): look the names up once and save them with the scan. */
const namesTried = new Set();
async function fillMissingNames() {
  const id = state.viewingId;
  if (!id || namesTried.has(id) || state.config?.reverseDns === false) return;
  if (state.scan?.id === id && state.scan?.status === 'running') return;
  if (!(state.results || []).some((r) => r.ip && r.ptrSource === undefined)) return;
  namesTried.add(id);
  try {
    const d = await api(`/api/scans/${id}/names`, { method: 'POST' });
    if (state.viewingId === id && d.results) { state.results = d.results; renderTable(); }
  } catch { /* scan still running or gone */ }
}
function updateExportLinks() {
  const id = state.viewingId || state.scan?.id;
  $('#exportCsv').href = id ? `/api/scans/${id}.csv` : '#';
  $('#exportJson').href = id ? `/api/scans/${id}.json` : '#';
  const fq = new URLSearchParams({ q: $('#fSearch').value.trim(), grade: $('#fGrade').value, proto: $('#fProto').value, service: $('#fService').value,
    issues: $('#fIssues').checked ? '1' : '', nontls: $('#fNonTls').checked ? '' : '0', nopq: $('#fNoPq').checked ? '1' : '' });
  for (const [k, v] of [...fq]) if (!v) fq.delete(k);
  $('#exportPdf').href = id ? `/api/scans/${id}.pdf${fq.toString() ? `?${fq}` : ''}` : '#';
  $('#viewing').textContent = id ? `Viewing scan ${id}${state.live ? ' (live)' : ''}` : '';
}

// ---------- detail drawer ----------
function openDetail(key) {
  const r = state.results.find((x) => rowKey(x) === key);
  if (!r) return;
  $('#dTitle').innerHTML = `${esc(r.host)}:${esc(portLabel(r))} ${isEnc(r) ? gradeEl(r.grade) : ''}`;
  const kv = (pairs) => `<div class="kv">${pairs.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => `<div>${esc(k)}</div><div>${v}</div>`).join('')}</div>`;
  const yn = (v) => v === true ? badge('good', '✔', 'yes') : v === false ? badge('serious', '▲', 'no') : '<span class="muted">n/a</span>';
  const ynBad = (v) => v === true ? badge('serious', '▲', 'yes') : v === false ? badge('good', '✔', 'no') : '<span class="muted">n/a</span>';
  let h = kv([['IP', esc(r.ip)], ['Names', r.ptr ? (r.ptr.length ? `${esc(r.ptr.join(', '))} <span class="muted">(${esc(NAME_SOURCE[r.ptrSource] || r.ptrSource || '')})</span>` : '<span class="muted">none found (no PTR record, no mDNS / NetBIOS answer)</span>') : ''],
    ['MAC address', r.mac ? `<span class="mono">${esc(r.mac)}</span> <span class="muted">(from NetBIOS)</span>` : ''], ['Service', esc(r.service)], ['SNI sent', esc(r.sni || '(none)') + (r.sniAuto ? ' <span class="muted">(a name of this address: the server refuses handshakes without a name it serves)</span>' : '')], ['Banner', r.banner ? `<code>${esc(r.banner)}</code>` : ''],
    ['Found', r.found === 'name' ? `on ${esc(r.ip)}, which presents another certificate for this name <span class="muted">(a reverse-lookup name, not a scan target)</span>`
      : r.found === 'address' ? 'by address: without a server name the server presents another certificate <span class="muted">(the address is not a scan target itself)</span>' : ''],
    ['Server names tried', (r.sniNames || []).map((x) => `${esc(x.name || '(no name)')} <span class="muted">${esc(sniResult(x))}</span>`).join('<br>')],
    ['Scanned', esc(r.startedAt)],
    ['Connection attempts', r.connectStats ? `${r.connectStats.ok} ok${r.connectStats.failed ? ` · <b>${r.connectStats.failed} timed out</b> (retried on fresh connections)` : ''}` : ''],
    ['Analysis reused from', r.sharedWith ? `${esc(r.sharedWith)} (same address and port; SNI does not affect this protocol)` : ''], ['Duration / handshakes', `${(r.durationMs / 1000).toFixed(1)} s / ${r.probes}`], ['Error', r.error ? esc(r.error) : ''], ['Note', esc(r.note || '')]]);

  const findingsHtml = () => (r.findings || []).length ? r.findings.map((f) => `<div class="finding">${sevBadge(f.severity)} <b>${esc(f.title)}</b> <span class="muted">· ${esc(f.category)}</span>${f.detail ? `<div class="d">${esc(f.detail)}</div>` : ''}</div>`).join('') : '<p class="muted">No findings.</p>';
  if ((r.changes || []).length) {
    h += '<h4>Changes since previous scan</h4>' + r.changes.map((c) => `<div class="finding">${sevBadge(c.severity)} <b>${esc(c.title)}</b>${c.detail ? `<div class="d">${esc(c.detail)}</div>` : ''}</div>`).join('');
  }
  if (!r.tls && !r.ssh && !r.rdp && !r.ike && (r.proto || r.plaintext || (r.findings || []).length)) h += '<h4>Findings</h4>' + findingsHtml();
  if (r.plaintext) h += `<p class="muted">This port answered without offering any encryption (${esc(r.service)}).</p>`;
  if (r.http) {
    h += `<h4>${r.tls ? 'HTTPS headers' : 'HTTP'}</h4>` + kv(r.tls
      ? [['Status', esc(r.http.status)], ['Strict-Transport-Security', r.http.hsts ? `<code>${esc(r.http.hsts)}</code>` : badge('warning', '●', 'missing')], ['Error', esc(r.http.error || '')]]
      : [['Status', esc(r.http.status)], ['Location', esc(r.http.location || '')], ['Redirects to HTTPS', yn(r.http.redirectsToHttps) + (r.http.clientRedirect ? ` <span class="muted">(by ${esc(r.http.clientRedirect)})</span>` : '')],
        ['Login', httpLogin(r.http)], ['Checked page', r.http.path && r.http.path !== '/' ? `<code>${esc(r.http.path)}</code> (followed redirects)` : ''],
        ['Server', esc(r.http.server || '')]]);
  }
  if (r.proto) {
    const P = r.proto;
    h += `<h4>${esc(P.label)}</h4>` + kv([['Protocols', (P.protocolList || []).map(protoBadge).join('') || '<span class="muted">—</span>'],
      ['Encryption available', yn(P.encrypted)], ['TLS analysed inside the protocol', P.tls ? 'yes (see below)' : ''], ['Error', esc(P.error || '')]]);
    h += detailsTree(P.details);
  }
  if (r.ssh) {
    const s = r.ssh;
    h += '<h4>Findings</h4>';
    h += (r.findings || []).length ? r.findings.map((f) => `<div class="finding">${sevBadge(f.severity)} <b>${esc(f.title)}</b> <span class="muted">· ${esc(f.category)}</span>${f.detail ? `<div class="d">${esc(f.detail)}</div>` : ''}</div>`).join('') : '<p class="muted">No findings.</p>';
    h += '<h4>SSH server</h4>';
    h += kv([['Banner', `<code>${esc(s.banner)}</code>`], ['Protocol', `${(r.protocolList || []).map(protoBadge).join('')}`],
      ['Software', esc(s.software)], ['Strict KEX (Terrapin fix)', yn(s.features?.strictKex)], ['Terrapin vulnerable', ynBad(s.features?.terrapinVulnerable)],
      ['ext-info', yn(s.features?.extInfo)], ['Group-exchange modulus', s.features?.gexDefaultBits ? `${s.features.gexDefaultBits} bits${s.features.gexMinBits ? ` (accepts ${s.features.gexMinBits} on request)` : ''}` : ''],
      ['Pre-banner text', esc((s.preamble || []).join(' | '))], ['Errors', esc((s.errors || []).join('; '))]]);
    const titles = { kex: 'Key exchange', hostkey: 'Host-key algorithms', cipher: 'Ciphers', mac: 'MACs', compression: 'Compression' };
    for (const [k, t] of Object.entries(titles)) {
      const list = s.algorithms?.[k];
      if (!list) continue;
      h += `<div class="protohead">${t} <span class="muted">(server preference order)</span></div><table class="ciphers"><thead><tr><th>#</th><th>Algorithm</th><th>Notes</th><th>Rating</th></tr></thead><tbody>`;
      h += list.map((a, i) => `<tr><td class="muted">${i + 1}</td><td class="mono">${esc(a.name)}</td><td class="muted">${esc(a.reasons.join(', '))}</td><td>${STRENGTH[a.strength] ? strengthBadge(a.strength, a.reasons) : badge('neutral', '?', a.strength)}</td></tr>`).join('');
      h += '</tbody></table>';
    }
    h += '<h4>Host keys</h4>';
    h += (s.hostKeys || []).length ? `<table class="ciphers"><thead><tr><th>Algorithm</th><th>Key</th><th>Bits</th><th>Fingerprint</th></tr></thead><tbody>${
      s.hostKeys.map((k) => `<tr><td class="mono">${esc(k.alg)}</td><td>${esc(k.keyType || k.type)}${k.certificate ? ' (cert)' : ''}</td><td>${k.bits || ''}</td><td class="mono">${esc(k.fingerprint)}</td></tr>`).join('')}</tbody></table>` : '<p class="muted">No host keys retrieved.</p>';
  }
  if (r.ike) {
    const v2 = r.ike.ikev2 || {}; const v1 = r.ike.ikev1 || {};
    h += '<h4>Findings</h4>';
    h += (r.findings || []).length ? r.findings.map((f) => `<div class="finding">${sevBadge(f.severity)} <b>${esc(f.title)}</b>${f.detail ? `<div class="d">${esc(f.detail)}</div>` : ''}</div>`).join('') : '<p class="muted">No findings.</p>';
    h += '<h4>IKEv2</h4>';
    if (v2.supported) {
      const tbl = (title, list) => `<div class="protohead">${title}</div><table class="ciphers"><tbody>${list.map((a) => `<tr><td class="mono">${esc(a.name)}</td><td class="muted">${esc(a.reasons.join(', '))}</td><td>${strengthBadge(a.strength, a.reasons)}</td></tr>`).join('') || '<tr><td class="muted">none found</td></tr>'}</tbody></table>`;
      h += tbl('Encryption', v2.encryption) + tbl('PRF', v2.prf) + tbl('Integrity (non-AEAD)', v2.integrity) + tbl('Diffie-Hellman groups', v2.dhGroups);
    } else h += '<p class="muted">Not supported.</p>';
    h += '<h4>IKEv1</h4>';
    if (v1.supported) {
      h += kv([['Aggressive Mode', v1.aggressiveMode?.supported ? badge('serious', '▲', v1.aggressiveMode.returnsHash ? 'accepted, returns PSK hash' : 'accepted') : badge('good', '✔', 'refused')]]);
      h += `<table class="ciphers"><thead><tr><th>Encryption</th><th>Hash</th><th>Auth</th><th>Group</th><th>Rating</th></tr></thead><tbody>${
        (v1.transforms || []).map((t) => `<tr><td>${esc(t.enc)}</td><td>${esc(t.hash)}</td><td>${esc(t.auth)}</td><td>${esc(t.group)}</td><td>${strengthBadge(t.strength, t.reasons)}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">Server answered but accepted none of the offered transform sets.</td></tr>'}</tbody></table>`;
    } else h += '<p class="muted">Not supported.</p>';
    h += '<h4>Vendor IDs</h4>' + ((r.ike.vendorIds || []).map((v) => `<div class="mono">${esc(v.name || 'unknown')} <span class="muted">${esc(v.hex)}</span></div>`).join('') || '<p class="muted">None.</p>');
  }
  if (r.rdp) {
    const d = r.rdp; const n = d.negotiation || {};
    if (!r.tls) {
      h += '<h4>Findings</h4>';
      h += (r.findings || []).length ? r.findings.map((f) => `<div class="finding">${sevBadge(f.severity)} <b>${esc(f.title)}</b>${f.detail ? `<div class="d">${esc(f.detail)}</div>` : ''}</div>`).join('') : '<p class="muted">No findings.</p>';
    }
    h += '<h4>RDP security</h4>';
    h += kv([
      ['Server preference', esc(d.preferred || (d.legacyNoNegotiation ? 'no negotiation (legacy)' : '—'))],
      ['Standard RDP Security (RC4)', ynBad(n.RDP?.supported)], ['TLS', yn(n.SSL?.supported || d.tls)],
      ['CredSSP / NLA', yn(d.nla)], ['NLA enforced', yn(d.nlaRequired)], ['CredSSP early user auth (HYBRID_EX)', yn(n.HYBRID_EX?.supported)],
      ['RDSTLS', yn(n.RDSTLS?.supported)],
      ['Legacy encryption level', esc(d.standardSecurity?.encryptionLevel ?? '')],
      ['Legacy encryption methods', esc((d.encryptionMethods || []).join(', ') || (n.RDP?.supported ? 'none accepted' : ''))],
      ['Legacy server key', d.standardSecurity?.serverKey ? esc(`${d.standardSecurity.serverKey.type} ${d.standardSecurity.serverKey.keyType || 'RSA'} ${d.standardSecurity.serverKey.bits || '?'} bits`) : ''],
      ['Errors', esc((d.errors || []).join('; '))],
    ]);
  }
  if (r.tls) {
    h += '<h4>Findings</h4>';
    h += (r.findings || []).length ? r.findings.map((f) => `<div class="finding">${sevBadge(f.severity)} <b>${esc(f.title)}</b> <span class="muted">· ${esc(f.category)}</span>${f.detail ? `<div class="d">${esc(f.detail)}</div>` : ''}</div>`).join('') : '<p class="muted">No findings.</p>';

    h += '<h4>Protocols &amp; cipher suites</h4>';
    for (const p of TLS_PROTOS) {
      const pr = r.protocols?.[p];
      if (!pr) continue;
      h += `<div class="protohead">${PROTO_LABEL[p]} ${pr.supported ? protoBadge(p).replace(PROTO_LABEL[p], 'supported') : badge('neutral', '○', 'not supported')}
        ${pr.preference && pr.supported ? `<span class="muted">cipher order: ${esc(pr.preference)}</span>` : ''}</div>`;
      if (pr.supported && pr.ciphers.length) {
        h += `<table class="ciphers"><thead><tr><th>#</th><th>Code</th><th>Cipher suite</th><th>Kx</th><th>Auth</th><th>Enc</th><th>Bits</th><th>MAC</th><th>Kx params</th><th>Rating</th></tr></thead><tbody>`;
        h += pr.ciphers.map((c, i) => {
          const kd = c.kxDetail ? [c.kxDetail.type, c.kxDetail.bits ? `${c.kxDetail.bits} bit` : '', c.kxDetail.name || c.kxDetail.explicitCurve || ''].filter(Boolean).join(' ') : '';
          return `<tr><td class="muted">${i + 1}</td><td class="mono">${esc(c.hex)}</td><td class="mono">${esc(c.name)}</td><td>${esc(c.kx)}</td><td>${esc(c.auth)}</td>
            <td>${esc(c.cipher)}${c.mode ? `-${esc(c.mode)}` : ''}</td><td>${c.bits}</td><td>${esc(c.mac)}</td><td>${esc(kd)}</td><td>${strengthBadge(c.strength, c.reasons)}</td></tr>`;
        }).join('');
        h += '</tbody></table>';
      }
    }

    if (r.groups?.legacy || r.groups?.tls13) {
      h += '<h4>Key exchange groups</h4>';
      h += kv([['TLS ≤ 1.2 (server order)', esc((r.groups.legacy || []).map((g) => g.name).join(', ') || '—')], ['TLS 1.3 (server order)', esc((r.groups.tls13 || []).map((g) => g.name).join(', ') || '—')]]);
    }

    const f = r.features || {};
    h += '<h4>Protocol features</h4>';
    h += kv([
      ['Secure renegotiation (RFC 5746)', yn(f.secureRenegotiation)], ['TLS_FALLBACK_SCSV', yn(f.fallbackScsv)],
      ['Extended master secret', yn(f.extendedMasterSecret)], ['Encrypt-then-MAC', yn(f.encryptThenMac)],
      ['Session tickets', yn(f.sessionTicket)], ['OCSP stapling', yn(f.ocspStapling)], ['ALPN', esc(f.alpn || '—')],
      ['TLS compression (CRIME)', ynBad(f.compression)], ['Heartbeat extension', ynBad(f.heartbeat)],
      ['Extension intolerance', esc((f.extensionIntolerant || []).join(', ') || 'none')],
    ]);

    h += '<h4>Certificate</h4>';
    if (r.cert) {
      const tr = r.cert.trust;
      const trustTxt = !tr ? 'not checked' : tr.trusted ? `${badge('good', '✔', 'trusted')} via ${esc(tr.anchor)}` : `${badge(tr.status === 'bad-signature' ? 'critical' : 'serious', '▲', tr.status)} ${esc(tr.detail || '')}`;
      h += `<p class="muted">Retrieved over ${esc(r.cert.source)}. Host name match: ${r.cert.hostMatch === null ? 'not checked (IP target without SNI)' : r.cert.hostMatch ? 'yes' : 'NO'}.</p>`;
      h += kv([['Chain trust', trustTxt], ['Validation path', tr?.path ? esc(tr.path.join(' → ')) : '']]);
      r.cert.chain.forEach((c, i) => {
        const days = Math.round((Date.parse(c.notAfter) - Date.now()) / 864e5);
        h += `<div class="card" style="margin-bottom:8px"><b>#${i} ${esc(c.subject?.CN || c.subject?.text || '?')}</b>` + kv([
          ['Subject', esc(c.subject?.text)], ['Issuer', esc(c.issuer?.text)], ['Valid', `${esc(c.notBefore)} → ${esc(c.notAfter)} <span class="muted">(${days < 0 ? 'expired' : days + ' days left'})</span>`],
          ['Key', esc(`${c.key?.type || '?'} ${c.key?.bits || ''}${c.key?.curve ? ' ' + c.key.curve : ''}`)], ['Signature', esc(c.signatureAlgorithm)],
          ['SAN', esc((c.san || []).join(', '))], ['Self-signed', c.selfSigned ? 'yes' : 'no'], ['CA', c.isCA ? 'yes' : 'no'],
          ['Serial', `<span class="mono">${esc(c.serial)}</span>`], ['SHA-256', `<span class="mono" style="word-break:break-all">${esc(c.fingerprintSHA256)}</span>`],
          ['Parse error', esc(c.parseError)],
        ]) + '</div>';
      });
    } else h += `<p class="muted">No certificate retrieved${r.tls13CertError ? ` (TLS 1.3: ${esc(r.tls13CertError)})` : ''}.</p>`;
  }
  $('#dBody').innerHTML = h;
  $('#drawer').hidden = false;
}
$('#dClose').addEventListener('click', () => { $('#drawer').hidden = true; });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') $('#drawer').hidden = true; });

// ---------- scan control & live updates ----------
let stopping = false; // Stop clicked, waiting for the scan to report stopped
function setStatus(s) {
  state.scan = s;
  const pill = $('#statusPill');
  pill.textContent = s ? s.status : 'idle';
  pill.className = `pill ${s ? s.status : ''}`;
  const running = s && (s.status === 'running' || s.status === 'pending');
  $('#btnStart').disabled = !!running;
  if (!running) { stopping = false; $('#btnStop').textContent = 'Stop'; }
  $('#btnStop').disabled = !running || stopping;
  // Two bars. Analysis runs alongside discovery, so until discovery is over its total still grows
  const d = s?.discovery || { done: 0, total: 0, open: 0 }; const a = s?.analysis || { done: 0, total: 0 };
  const num = (n) => n.toLocaleString();
  const completed = s?.status === 'completed';
  const discovered = completed || (d.total > 0 && d.done >= d.total);
  setBar('discovery', d, discovered, !s ? '' : !d.total ? (running ? 'resolving targets…' : '') : `${num(d.done)} / ${num(d.total)} · ${num(d.open)} open`);
  setBar('analysis', a, completed, !s ? '' : a.total ? `${num(a.done)} / ${num(a.total)}${running && !discovered ? ' so far' : ''}` : completed ? 'no open ports' : running ? 'waiting for open ports' : '');
  $('#progressText').textContent = s?.finishedAt ? `${completed ? 'Finished' : 'Ended'} ${new Date(s.finishedAt).toLocaleString()}` : '';
}
/** One phase's bar: filled to done/total, green once the phase is complete. A stopped scan's bars stay where they were. */
function setBar(phase, { done, total }, complete, text) {
  const pct = complete ? 100 : total ? Math.min(100, (done / total) * 100) : 0;
  const bar = $(`#${phase}Bar`);
  bar.firstElementChild.style.width = `${pct}%`;
  bar.classList.toggle('complete', complete);
  bar.setAttribute('aria-valuenow', Math.floor(pct)); bar.setAttribute('aria-valuetext', text);
  $(`#${phase}Text`).textContent = text;
}

$('#btnStart').addEventListener('click', async () => {
  try {
    await saveConfigFromForm(true);
    const { id } = await api('/api/scan/start', { method: 'POST' });
    state.results = []; state.changes = []; state.viewingId = id; state.live = true; $('#log').innerHTML = '';
    renderAll(); showTab('results');
  } catch (e) { alertMsg(e.message); }
});
$('#btnStop').addEventListener('click', async () => {
  stopping = true; $('#btnStop').disabled = true; $('#btnStop').textContent = 'Stopping…';
  try { await api('/api/scan/stop', { method: 'POST' }); }
  catch (e) { stopping = false; $('#btnStop').disabled = false; $('#btnStop').textContent = 'Stop'; alertMsg(e.message); }
});
function alertMsg(m) { $('#progressText').textContent = `Error: ${m}`; }

function logLine(l) {
  const el = $('#log');
  const atBottom = el.scrollTop + el.clientHeight >= el.scrollHeight - 20;
  el.insertAdjacentHTML('beforeend', `<span class="${esc(l.level)}">${esc(l.ts.slice(11, 19))} ${esc(l.msg)}</span>\n`);
  if (atBottom) el.scrollTop = el.scrollHeight;
}

let renderTimer = null;
const renderSoon = () => { if (!renderTimer) renderTimer = setTimeout(() => { renderTimer = null; renderAll(); }, 400); };

function connectEvents() {
  const es = new EventSource('/api/events');
  es.addEventListener('progress', (e) => {
    const s = JSON.parse(e.data);
    if (state.live && s.status === 'running' && s.id !== state.viewingId) { state.viewingId = s.id; state.results = []; renderSoon(); }
    setStatus(s);
  });
  es.addEventListener('log', (e) => logLine(JSON.parse(e.data)));
  es.addEventListener('result', (e) => {
    const { scanId, result } = JSON.parse(e.data);
    if (state.live && state.viewingId === scanId) { state.results.push(result); renderSoon(); }
  });
  es.addEventListener('done', (e) => { const s = JSON.parse(e.data); if (s.id === state.viewingId) state.changes = s.changes || []; setStatus(s); renderSoon(); });
  es.addEventListener('probe', (e) => onProbe(JSON.parse(e.data)));
}

// ---------- history ----------
async function loadHistory() {
  const list = await api('/api/scans');
  $('#historyTable tbody').innerHTML = list.map((s) => `<tr>
    <td>${esc(new Date(s.startedAt).toLocaleString())}</td><td>${s.finishedAt ? esc(new Date(s.finishedAt).toLocaleString()) : ''}</td>
    <td>${esc(s.status)}</td><td class="num">${s.endpoints}</td><td class="num">${s.tlsEndpoints}</td>
    <td>${GRADE_ORDER.filter((g) => s.grades[g]).map((g) => `${gradeEl(g)}×${s.grades[g]}`).join(' ')}</td>
    <td class="num">${s.changes ? badge('warning', 'Δ', String(s.changes)) : '<span class="muted">—</span>'}</td>
    <td style="white-space:nowrap"><button data-load="${esc(s.id)}">View</button> <a class="btnlink" href="/api/scans/${esc(s.id)}.csv">CSV</a> <a class="btnlink" href="/api/scans/${esc(s.id)}.json">JSON</a> <button data-del="${esc(s.id)}">Delete</button></td></tr>`).join('')
    || '<tr><td colspan="8" class="muted center">No saved scans.</td></tr>';
  $$('[data-load]').forEach((b) => b.addEventListener('click', async (e) => {
    e.stopPropagation();
    const d = await api(`/api/scans/${b.dataset.load}`);
    state.results = d.results; state.changes = d.changes || []; state.viewingId = d.id; state.live = state.scan?.id === d.id && state.scan?.status === 'running';
    renderAll(); showTab('results');
  }));
  $$('[data-del]').forEach((b) => b.addEventListener('click', async (e) => {
    e.stopPropagation();
    if (!confirm('Delete this scan?')) return;
    await api(`/api/scans/${b.dataset.del}`, { method: 'DELETE' }).catch((err) => alertMsg(err.message));
    loadHistory();
  }));
}

// ---------- configuration form ----------
function fillForm(c) {
  const f = $('#configForm');
  for (const el of f.elements) {
    if (!el.name) continue;
    if (el.name.startsWith('p:')) el.checked = !!c.protocols[el.name.slice(2)];
    else if (el.name.startsWith('m:')) el.checked = (c.modules || {})[el.name.slice(2)] !== false;
    else if (el.type === 'checkbox') el.checked = !!c[el.name];
    else if (c[el.name] !== undefined) el.value = c[el.name];
  }
}
function readForm() {
  const f = $('#configForm');
  const c = { protocols: {}, modules: {} };
  for (const el of f.elements) {
    if (!el.name) continue;
    if (el.name.startsWith('p:')) c.protocols[el.name.slice(2)] = el.checked;
    else if (el.name.startsWith('m:')) c.modules[el.name.slice(2)] = el.checked;
    else if (el.type === 'checkbox') c[el.name] = el.checked;
    else if (el.type === 'number') c[el.name] = Number(el.value);
    else c[el.name] = el.value;
  }
  return c;
}
async function saveConfigFromForm(quiet) {
  const { config, warnings, summary } = await api('/api/config', { method: 'PUT', body: JSON.stringify(readForm()) });
  state.config = config; fillForm(config);
  const msg = $('#saveMsg');
  if (warnings && warnings.length) {
    msg.innerHTML = `<span style="color:var(--serious)">▲ Saved, but ${warnings.length} problem(s) — these lines will be skipped:</span><br>${warnings.map((w) => esc(w)).join('<br>')}`;
    if (quiet) showTab('config');
  } else if (!quiet) msg.textContent = `Saved ${new Date().toLocaleTimeString()} · ${summary || ''}`;
}
$('#configForm').addEventListener('submit', (e) => { e.preventDefault(); saveConfigFromForm(false).catch((err) => { $('#saveMsg').textContent = err.message; }); });
$('#btnDefaults').addEventListener('click', () => { fillForm(state.defaults); $('#saveMsg').textContent = 'Defaults loaded — press Save to keep them.'; });
const setPorts = (c) => { const f = $('#configForm').elements; f.ports.value = c.ports; f.udpPorts.value = c.udpPorts; };
$('#btnDefaultPorts').addEventListener('click', () => { setPorts(state.defaults); $('#portsMsg').textContent = 'Default ports loaded — press Save configuration to keep them.'; });
$('#configForm').addEventListener('submit', () => { $('#portsMsg').textContent = ''; });

/** Default ports that an update brought and that were added to the saved lists: shown until dismissed or undone. */
function renderPortsAdded(a) {
  const el = $('#portsAdded');
  el.hidden = !a;
  if (!a) return;
  $('#portsAddedText').innerHTML = `<b>New default ports were added to your configuration</b> by an update on ${esc(new Date(a.at).toLocaleDateString())}. ${[a.ports && `TCP: <span class="mono">${esc(a.ports)}</span>`, a.udpPorts && `UDP: <span class="mono">${esc(a.udpPorts)}</span>`].filter(Boolean).join(' · ')}`;
}
const settlePortsAdded = (undo) => async () => {
  try {
    const { config } = await api('/api/config/ports-added', { method: 'POST', body: JSON.stringify({ undo }) });
    state.config = config; renderPortsAdded(null);
    if (undo) { setPorts(config); $('#portsMsg').textContent = 'The added ports were removed again.'; }
  } catch (err) { alertMsg(err.message); }
};
$('#portsAddedKeep').addEventListener('click', settlePortsAdded(false));
$('#portsAddedUndo').addEventListener('click', settlePortsAdded(true));

// ---------- module details (generic, any JSON) ----------
const humanKey = (k) => String(k).replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[_-]+/g, ' ').replace(/^./, (c) => c.toUpperCase());
function detailsTree(d, depth = 0) {
  if (d === null || d === undefined || d === '') return '<span class="muted">—</span>';
  if (typeof d === 'boolean') return d ? badge('neutral', '✔', 'yes') : badge('neutral', '○', 'no');
  if (typeof d !== 'object') return esc(d);
  if (Array.isArray(d)) {
    if (!d.length) return '<span class="muted">none</span>';
    if (d.every((x) => typeof x !== 'object' || x === null)) return esc(d.join(', '));
    // array of objects with a strength/name: render as table
    const cols = [...new Set(d.flatMap((x) => Object.keys(x || {})))].filter((c) => !['reasons'].includes(c)).slice(0, 8);
    return `<table class="ciphers"><thead><tr>${cols.map((c) => `<th>${esc(humanKey(c))}</th>`).join('')}</tr></thead><tbody>${d.map((x) => `<tr>${cols.map((c) => {
      const v = x?.[c];
      if (c === 'strength' && STRENGTH[v]) return `<td>${strengthBadge(v, x.reasons)}</td>`;
      return `<td>${typeof v === 'object' && v !== null ? esc(JSON.stringify(v)) : typeof v === 'boolean' ? (v ? '✔' : '—') : esc(v ?? '')}</td>`;
    }).join('')}</tr>`).join('')}</tbody></table>`;
  }
  const entries = Object.entries(d).filter(([, v]) => v !== undefined);
  if (depth > 2) return `<code>${esc(JSON.stringify(d))}</code>`;
  return `<div class="kv">${entries.map(([k, v]) => `<div>${esc(humanKey(k))}</div><div>${detailsTree(v, depth + 1)}</div>`).join('')}</div>`;
}

// ---------- probe ----------
const probeState = { current: null, list: [] };
const pf = $('#probeForm');
const syncProbeForm = () => { $('.customTcp').hidden = pf.tcpPreset.value !== 'custom'; $('.customUdp').hidden = pf.udpPreset.value !== 'custom'; };
pf.tcpPreset.addEventListener('change', syncProbeForm); pf.udpPreset.addEventListener('change', syncProbeForm);
const probeBody = () => ({
  host: pf.host.value.trim(),
  tcp: pf.tcpPreset.value === 'custom' ? pf.tcpCustom.value : pf.tcpPreset.value,
  udp: pf.udpPreset.value === 'custom' ? pf.udpCustom.value : pf.udpPreset.value,
  timeoutMs: Number(pf.timeoutMs.value), concurrency: Number(pf.concurrency.value), retries: Number(pf.retries.value), identify: pf.identify.checked,
});
const fmtDuration = (s) => (s < 90 ? `${s} s` : s < 5400 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`);
let estTimer = null;
async function updateEstimate() {
  try {
    const e = await api('/api/probe/estimate', { method: 'POST', body: JSON.stringify(probeBody()) });
    const parts = [e.tcpCount && `${e.tcpCount.toLocaleString()} TCP`, e.udpCount && `${e.udpCount.toLocaleString()} UDP`].filter(Boolean).join(' + ') || 'no ports';
    const slow = e.seconds >= 300;
    $('#probeEstimate').innerHTML = `${slow ? badge('warning', '●', 'slow') : ''} Estimated worst case: <b>${fmtDuration(e.seconds)}</b> for ${parts} port(s)`
      + ' <span class="muted">(every port silent, every retry used; closed TCP ports answer at once, so TCP is usually much faster)</span>'
      + (e.udpCount && !e.listsSilentUdp ? '<br><span class="muted">Large UDP sweep: silent ports are counted, not listed. Over the internet or through a firewall most ports stay silent, so expect few useful results; it works best on a LAN.</span>' : '');
  } catch (err) { $('#probeEstimate').textContent = err.message; }
}
const estimateSoon = () => { clearTimeout(estTimer); estTimer = setTimeout(updateEstimate, 250); };
for (const n of ['tcpPreset', 'udpPreset', 'tcpCustom', 'udpCustom', 'timeoutMs', 'concurrency', 'retries']) { pf[n].addEventListener('input', estimateSoon); pf[n].addEventListener('change', estimateSoon); }
estimateSoon();
pf.addEventListener('submit', async (e) => {
  e.preventDefault();
  const body = probeBody();
  try {
    const { id } = await api('/api/probe', { method: 'POST', body: JSON.stringify(body) });
    probeState.current = id; $('#probeMsg').textContent = '';
    onProbe(await api(`/api/probe/${id}`));
  } catch (err) { $('#probeMsg').textContent = err.message; }
});
$('#probeStop').addEventListener('click', () => probeState.current && api(`/api/probe/${probeState.current}/stop`, { method: 'POST' }));

// Services the scanner analyses on UDP (others, e.g. DNS/NTP, have no encryption to rate)
const UDP_SCANNABLE = new Set(['ike', 'ike-natt', 'ipmi', 'snmp', 'quic', 'dtls', 'rdp-udp (dtls)', 'coap-dtls', 'openvpn', 'wireguard', 'sqlbrowser', 'sip', 'l2tp', 'bacnet', 'knx', 'kasa', 'lifx', 'wiz', 'sma', 'goodwe', 'jura', 'miio', 'midea', 'gree']);
const DEFAULT_PORT_SVC = { 22: 'ssh', 25: 'smtp', 587: 'smtp', 110: 'pop3', 143: 'imap', 21: 'ftp', 389: 'ldap', 5432: 'postgres', 3306: 'mysql', 3389: 'rdp', 445: 'smb', 139: 'smb', 1433: 'mssql', 88: 'kerberos', 1723: 'pptp', 1194: 'openvpn', 5060: 'sip' };
const HINTABLE = new Set(['ssh', 'smtp', 'pop3', 'imap', 'ftp', 'ldap', 'postgres', 'mysql', 'rdp', 'xmpp', 'nntp', 'sieve', 'vnc', 'smb', 'mssql', 'telnet', 'http']);
function probeHint(e) {
  if (e.transport === 'udp') {
    const s = { 'ike-natt': 'ike', 'rdp-udp (dtls)': 'dtls', 'coap-dtls': 'dtls' }[e.service] || e.service;
    return UDP_SCANNABLE.has(e.service) ? s : null;
  }
  return e.service && HINTABLE.has(e.service) && DEFAULT_PORT_SVC[e.port] !== e.service && !e.guess ? e.service : null;
}

function onProbe(s) {
  const i = probeState.list.findIndex((x) => x.id === s.id);
  if (i >= 0) probeState.list[i] = s; else probeState.list.unshift(s);
  if (!probeState.current || probeState.current === s.id) { probeState.current = s.id; renderProbe(s); }
  renderProbeHistory();
}
function renderProbe(s) {
  const running = s.status === 'running';
  $('#probeStart').disabled = running; $('#probeStop').hidden = !running;
  const tPct = s.tcp.total ? Math.round((s.tcp.done / s.tcp.total) * 100) : 100;
  const uPct = s.udp.total ? Math.round((s.udp.done / s.udp.total) * 100) : 100;
  const prevChecked = new Set($$('#probeResult input[data-pk]:checked').map((x) => x.dataset.pk));
  const firstRender = !$('#probeResult').dataset.id || $('#probeResult').dataset.id !== s.id;
  const rows = [...s.tcp.open, ...s.udp.open, ...s.udp.openFiltered.map((x) => ({ ...x, openFiltered: true }))];
  const pk = (e) => `${e.transport}/${e.port}`;
  let h = `<div class="card"><h3>${esc(s.host)} ${altNames(s).map((n) => `<span class="muted mono">${esc(n)}</span>`).join(' ')} <span class="pill ${esc(s.status)}">${esc(s.status)}</span></h3>`;
  if (s.addresses?.length > 1) h += `<p class="muted">Resolved to ${esc(s.addresses.join(', '))}; probing ${esc(s.ip)}. Probe the others by IP if needed.</p>`;
  if (s.error) h += `<p>${badge('serious', '▲', 'error')} ${esc(s.error)}</p>`;
  h += `<p class="muted">TCP ${s.tcp.done}/${s.tcp.total} (${tPct}%) · ${s.tcp.open.length} open, ${s.tcp.closed} closed, ${s.tcp.filtered} filtered`
    + (s.udp.total ? ` · UDP ${s.udp.done}/${s.udp.total} (${uPct}%) · ${s.udp.open.length} open, ${s.udp.openFiltered.length + (s.udp.silent || 0)} open|filtered${s.udp.silent ? ` (${s.udp.silent.toLocaleString()} silent ports not listed)` : ''}, ${s.udp.closed} closed` : '')
    + (running && s.startedAt ? ` · elapsed ${fmtDuration(Math.round((Date.now() - Date.parse(s.startedAt)) / 1000))}` : '')
    + `${s.phase ? ` · phase: ${esc(s.phase)}` : ''}</p>`;
  if (rows.length) {
    h += `<table class="grid probe"><thead><tr><th><input type="checkbox" id="pAll"></th><th>Port</th><th>State</th><th>Service</th><th>Details</th><th>Scanner hint</th></tr></thead><tbody>`;
    h += rows.map((e) => {
      const hint = probeHint(e);
      const scannable = e.transport === 'tcp' || hint;
      const def = e.transport === 'tcp' ? !e.openFiltered : !e.openFiltered && !!hint;
      const checked = firstRender ? def : prevChecked.has(pk(e));
      return `<tr><td>${scannable ? `<input type="checkbox" data-pk="${esc(pk(e))}" ${checked ? 'checked' : ''}>` : ''}</td>
        <td class="num">${e.port}/${e.transport}</td>
        <td>${e.openFiltered ? badge('neutral', '?', 'open|filtered') : badge('good', '●', 'open')}</td>
        <td>${esc(e.service || '')}${e.tls ? ` ${badge('good', '🔒', 'TLS')}` : ''}${e.guess ? ' <span class="muted">(by port)</span>' : ''}</td>
        <td class="muted">${esc(e.detail || '')}${!scannable ? ' · no encryption analysis for this UDP service' : ''}</td>
        <td class="mono">${hint ? esc(`/${hint}`) : ''}</td></tr>`;
    }).join('') + '</tbody></table>';
    h += `<div class="formactions"><button class="primary" id="pApply" ${running ? 'disabled' : ''}>Add selected ports to scan targets</button>
      <label class="inline"><input type="checkbox" id="pScanNow"> and start a scan</label><span id="pApplyMsg" class="muted"></span></div>
      <p class="hint">Adds (or replaces) a line <code>${esc(s.host)}:ports</code> in the targets, so this host is scanned on exactly those ports instead of the default list.</p>`;
  } else if (!running) h += '<p class="muted">No open ports found.</p>';
  h += '</div>';
  $('#probeResult').innerHTML = h;
  $('#probeResult').dataset.id = s.id;
  const all = $('#pAll');
  if (all) all.addEventListener('change', () => $$('#probeResult input[data-pk]').forEach((x) => { x.checked = all.checked; }));
  const btn = $('#pApply');
  if (btn) btn.addEventListener('click', async () => {
    const sel = new Set($$('#probeResult input[data-pk]:checked').map((x) => x.dataset.pk));
    const ports = rows.filter((e) => sel.has(pk(e))).map((e) => ({ port: e.port, transport: e.transport, service: probeHint(e) }));
    try {
      const r = await api(`/api/probe/${s.id}/apply`, { method: 'POST', body: JSON.stringify({ host: s.host, ports }) });
      state.config = r.config; fillForm(r.config);
      $('#pApplyMsg').innerHTML = `${r.replaced ? `Replaced <code>${esc(r.replaced)}</code> with` : 'Added'} <code>${esc(r.line)}</code>${r.warnings?.length ? ` · ${badge('serious', '▲', 'config problems')} ${esc(r.warnings.join('; '))}` : ''}`;
      if ($('#pScanNow').checked) { const { id } = await api('/api/scan/start', { method: 'POST' }); state.results = []; state.changes = []; state.viewingId = id; state.live = true; renderAll(); showTab('results'); }
    } catch (err) { $('#pApplyMsg').textContent = err.message; }
  });
}
function renderProbeHistory() {
  $('#probeHistory').innerHTML = probeState.list.length
    ? `<table class="grid"><tbody>${probeState.list.map((p) => `<tr data-probe="${esc(p.id)}"><td>${esc(new Date(p.startedAt || Date.now()).toLocaleString())}</td><td>${esc(p.host)}</td>
      <td>${esc(p.status)}</td><td class="num">${p.tcp.open.length} TCP · ${p.udp.open.length} UDP open</td></tr>`).join('')}</tbody></table>`
    : '<p class="muted">None yet (probes are kept in memory until the dashboard restarts).</p>';
  $$('#probeHistory tr[data-probe]').forEach((tr) => tr.addEventListener('click', () => {
    probeState.current = tr.dataset.probe; renderProbe(probeState.list.find((x) => x.id === tr.dataset.probe));
  }));
}

// ---------- boot ----------
(async function init() {
  const { config, defaults, portsAdded } = await api('/api/config');
  state.config = config; state.defaults = defaults; fillForm(config); renderPortsAdded(portsAdded);
  const cur = await api('/api/scan/current');
  if (cur) {
    setStatus(cur); state.results = cur.results; state.changes = cur.changes || []; state.viewingId = cur.id; state.live = cur.status === 'running';
    (cur.log || []).forEach(logLine);
  } else {
    const list = await api('/api/scans');
    if (list.length) { const d = await api(`/api/scans/${list[0].id}`); state.results = d.results; state.changes = d.changes || []; state.viewingId = d.id; state.live = true; setStatus(d); }
  }
  renderAll();
  connectEvents();
  probeState.list = await api('/api/probes').catch(() => []);
  if (probeState.list.length) { probeState.current = probeState.list[0].id; renderProbe(probeState.list[0]); }
  renderProbeHistory();
})();
