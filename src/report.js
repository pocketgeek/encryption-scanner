'use strict';
// PDF report of one scan, honouring the dashboard's filters. Rendered by src/pdf.js
// (pure JS, no browser or external tools).
const { Doc, TAG_SIZE } = require('./pdf');

const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const SEV_COLOR = { critical: '#b3261e', high: '#b4520e', medium: '#9a7400', low: '#6b6b6b', info: '#6b6b6b' };
const GRADE_ORDER = ['A+', 'A', 'A-', 'B', 'C', 'F', '?'];
const GRADE_COLOR = { 'A+': '#0a7d1f', A: '#0a7d1f', 'A-': '#4c8c2b', B: '#9a7400', C: '#b4520e', F: '#b3261e' };
const TLS = ['SSLv2', 'SSLv3', 'TLS1.0', 'TLS1.1', 'TLS1.2', 'TLS1.3'];
const isEnc = (r) => !!(r.encrypted ?? (r.tls || r.ssh));
const worstSev = (r) => Math.max(-1, ...(r.findings || []).map((f) => SEV_RANK[f.severity] ?? 0));
const portLabel = (r) => `${r.port}${r.transport === 'udp' ? '/udp' : ''}`;
const sshAlgs = (r) => (r.ssh?.algorithms ? Object.values(r.ssh.algorithms).flat() : []);
const PQ_RE = /mlkem|kyber|sntrup|ml-kem/i;

/** Same filtering as the dashboard's results table. */
const isIpText = (h) => /^[\d.]+$/.test(h || '') || String(h || '').includes(':');
/** Display name of an endpoint: the target name, else its first reverse-DNS / mDNS / NetBIOS name, else the IP. */
function displayName(r) { return r.host && !isIpText(r.host) ? r.host : (r.ptr || [])[0] || r.ip || r.host; }
/** Shown under the display name: the IP (when a name is shown) and any further names. */
function altNames(r) {
  const h = String(displayName(r)).toLowerCase();
  const p = (r.ptr || []).filter((n) => n.toLowerCase() !== h);
  return [...(r.ip && r.ip !== displayName(r) ? [r.ip] : []), ...p.slice(0, 2), ...(p.length > 2 ? [`+${p.length - 2} more`] : [])];
}

const natural = new Intl.Collator('en', { numeric: true, sensitivity: 'base' }).compare; // "host2" before "host10", 10.0.0.2 before 10.0.0.10
/** The address all of a host's endpoints share, whichever name each was scanned under. */
const hostKey = (r) => r.ip || r.host || '';
/**
 * Endpoints in host order: every host's endpoints together, hosts by name, or by address when
 * they have no name (numbers sort before letters, so those come first). A name on several
 * addresses lists them in address order. Within a host: endpoints scanned under a name before
 * those scanned by the bare address, then by port, TCP before UDP.
 */
function byHost(results) {
  const nameOf = (r) => { const n = displayName(r); return n && !isIpText(n) ? n : null; };
  const label = new Map(); // address -> the name the host is listed under: the first of its names
  for (const r of results) { const n = nameOf(r); if (n && (!label.has(hostKey(r)) || natural(n, label.get(hostKey(r))) < 0)) label.set(hostKey(r), n); }
  const listed = (r) => label.get(hostKey(r)) || hostKey(r);
  return results.slice().sort((a, b) => natural(listed(a), listed(b)) || natural(hostKey(a), hostKey(b))
    || (nameOf(a) ? 0 : 1) - (nameOf(b) ? 0 : 1) || natural(String(displayName(a)), String(displayName(b)))
    || a.port - b.port || (a.transport === 'udp' ? 1 : 0) - (b.transport === 'udp' ? 1 : 0));
}
/** How the scanner came to an endpoint that was not itself a target. */
const FOUND = { name: 'found by server name', address: 'by address, no server name', sqlbrowser: 'port given by SQL Server Browser' };

/** A change's endpoint: the hostname (from the results when the scan was by IP) over the address. */
function changeEndpointCell(c, results) {
  const m = String(c.endpoint || '').match(/^(.+?)(?: \((.+)\))?:(\d+)(\/udp)?$/);
  if (!m && !c.host) return c.endpoint || '';
  const host = c.host || m[1]; const ip = c.ip || m[2] || m[1]; const port = c.port || Number(m[3]);
  const udp = c.transport ? c.transport === 'udp' : !!m[4];
  const r = results.find((x) => (x.host === host || x.ip === ip) && x.port === port && ((x.transport || 'tcp') === 'udp') === udp);
  const name = r ? displayName(r) : host;
  const addr = `${ip}:${port}${udp ? '/udp' : ''}`;
  return name && name !== ip ? { lines: [{ text: name }, { text: addr, color: '#666666', size: 7 }] } : addr;
}

/** A finding the report lists. Informational notes are left out, except those that say what an unencrypted port is. */
const reported = (x) => x.severity !== 'info' || x.category === 'plaintext';

/**
 * Every finding of these results, [{ title, severity, endpoints }]: one entry per finding, with
 * the worst severity it has anywhere and the number of times it occurs, most severe first and
 * then most frequent. Titles that differ only in a parenthesised number count as one finding.
 */
function findingSummary(results) {
  const fc = new Map();
  for (const r of results) for (const x of r.findings || []) {
    if (!reported(x)) continue;
    const k = x.title.replace(/\(.*?\d+.*?\)/, '').replace(/chain #\d+/, 'chain').trim();
    const c = fc.get(k) || { n: 0, sev: x.severity }; c.n++; if (SEV_RANK[x.severity] > SEV_RANK[c.sev]) c.sev = x.severity; fc.set(k, c);
  }
  return [...fc].sort((a, b) => SEV_RANK[b[1].sev] - SEV_RANK[a[1].sev] || b[1].n - a[1].n).map(([title, { n, sev }]) => ({ title, severity: sev, endpoints: n }));
}

function applyFilters(results, f = {}) {
  const q = String(f.q || '').trim().toLowerCase();
  return results.filter((r) => {
    if (!isEnc(r) && !r.error && f.nontls === '0') return false; // unencrypted ports are included unless nontls=0
    if (f.grade && (f.grade === '__none' ? GRADE_ORDER.includes(r.grade) : r.grade !== f.grade)) return false; // __none: not graded
    if (f.proto === '__none' ? isEnc(r) || r.error || r.notProbed : f.proto && !(r.protocolList || []).includes(f.proto)) return false;
    if (f.service && (r.service || 'unknown') !== f.service) return false; // rows saved without a service count as unknown
    if (f.issues === '1' && worstSev(r) < 3) return false;
    if (f.nopq === '1' && !(pqOf(r) === false || (!isEnc(r) && !r.error && !r.notProbed))) return false;
    if (q) {
      const hay = [r.host, r.ip, ...(r.ptr || []), r.port, r.service, r.grade, r.error, r.banner, r.cert?.chain?.[0]?.subject?.text, r.transport,
        ...(r.findings || []).map((x) => x.title), ...Object.values(r.protocols || {}).flatMap((p) => (p.ciphers || []).map((c) => c.name)),
        ...sshAlgs(r).map((a) => a.name), ...(r.ssh?.hostKeys || []).map((k) => k.fingerprint)].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function pqOf(r) {
  if (r.ssh?.algorithms) return r.ssh.algorithms.kex.some((a) => PQ_RE.test(a.name));
  if (r.tls) {
    const g = [...(r.groups?.tls13 || []), ...(r.groups?.legacy || [])];
    if (g.length) return g.some((x) => PQ_RE.test(x.name || ''));
    return r.protocols?.['TLS1.3']?.supported ? null : false;
  }
  if (r.proto?.details && (r.proto.name === 'quic' || r.proto.name === 'dtls')) { const s = JSON.stringify(r.proto.details); if (/group/i.test(s)) return PQ_RE.test(s); }
  return null;
}

const sevCell = (s) => ({ text: s.toUpperCase(), badge: SEV_COLOR[s] || '#777777' });
const gradeCell = (g) => (g ? { text: g, badge: GRADE_COLOR[g] || '#777777' } : '-');
const when = (t) => (t ? new Date(t).toLocaleString() : '-');

/** Build the PDF. scan: stored scan document; opts.filters: dashboard filter values. */
function reportPDF(scan, opts = {}) {
  const all = scan.results || [];
  const rs = byHost(applyFilters(all, opts.filters)); // the endpoint table and the details both follow this order
  const doc = new Doc({ footer: (p, n) => `Encryption Scanner report · scan ${scan.id} · page ${p} of ${n}` });
  const M = doc.M;

  // ---- title ----
  doc.text('Encryption Scanner report', M, doc.y, { font: 'F2', size: 20 }); doc.y += 28;
  const f = opts.filters || {};
  const filterText = [f.q && `search "${f.q}"`, f.grade && (f.grade === '__none' ? 'not graded' : `grade ${f.grade}`), f.proto && (f.proto === '__none' ? 'no encryption' : `protocol ${f.proto}`), f.service && `service ${f.service}`,
    f.issues === '1' && 'only high/critical findings', f.nontls === '0' && 'unencrypted open ports hidden', f.nopq === '1' && 'only without post-quantum key exchange'].filter(Boolean);
  doc.paragraph(`Scan ${scan.id} · started ${when(scan.startedAt)} · finished ${when(scan.finishedAt)} · status ${scan.status}${scan.trigger ? ` (${scan.trigger})` : ''}`, { color: '#555555' });
  doc.paragraph(`Report generated ${new Date().toLocaleString()} · ${rs.length} of ${all.length} endpoint(s)${filterText.length ? ` · filters: ${filterText.join(', ')}` : ''}`, { color: '#555555', gap: 10 });

  // ---- tiles ----
  const enc = rs.filter(isEnc);
  const plain = rs.filter((r) => !isEnc(r) && !r.error && !r.notProbed); // notProbed: nothing was sent (printers, industrial)
  const crit = rs.filter((r) => worstSev(r) === 4).length; const high = rs.filter((r) => worstSev(r) === 3).length;
  const certIssues = rs.filter((r) => r.certStatus === 'bad' || r.certStatus === 'warn').length;
  const pq = rs.map(pqOf).filter((v) => v !== null);
  const tiles = [[rs.length, 'Endpoints'], [enc.length, 'Encrypted'], [plain.length, 'Unencrypted'], [crit, 'Critical findings'],
    [high, 'High findings'], [certIssues, 'Certificate issues'], [pq.length ? `${pq.filter(Boolean).length}/${pq.length}` : '-', 'Post-quantum KEX']];
  const tw = (doc.contentWidth - (tiles.length - 1) * 6) / tiles.length;
  tiles.forEach(([v, l], i) => {
    const x = M + i * (tw + 6);
    doc.strokeRect(x, doc.y, tw, 44, '#d0d0d0');
    doc.text(String(v), x + 7, doc.y + 6, { font: 'F2', size: 16, color: (i === 2 && plain.length) || (i === 3 && crit) ? SEV_COLOR.critical : (i === 4 && high) ? SEV_COLOR.high : '#1a1a1a' });
    const ls = Math.min(7, (7 * (tw - 12)) / doc.measure(l, 'F1', 7)); // shrink long labels to fit the box
    doc.text(l, x + 6, doc.y + 29, { size: ls, color: '#555555' });
  });
  doc.y += 54;

  // ---- protocols, grades, findings ----
  const protos = new Map();
  for (const r of rs) for (const p of r.protocolList || []) protos.set(p, (protos.get(p) || 0) + 1);
  const pmax = Math.max(1, rs.length);
  doc.table([{ title: 'Protocol', width: 0.35 }, { title: 'Endpoints', width: 0.65 }],
    [...protos].sort((a, b) => b[1] - a[1]).map(([p, n]) => [p, { text: String(n), bar: n / pmax }])
      .concat(plain.length ? [[{ text: 'No encryption', color: SEV_COLOR.critical, font: 'F2' }, { text: String(plain.length), bar: plain.length / pmax }]] : [])
      .concat(protos.size || plain.length ? [] : [['none', '']]), { heading: 'Protocol support' });

  const grades = GRADE_ORDER.map((g) => [g, rs.filter((r) => r.grade === g).length]).filter(([, n]) => n);
  const ungraded = rs.filter((r) => !GRADE_ORDER.includes(r.grade)).length;
  const gmax = Math.max(1, rs.length);
  doc.table([{ title: 'Grade', width: 0.35 }, { title: 'Endpoints', width: 0.65 }], grades.map(([g, n]) => [gradeCell(g), { text: String(n), bar: n / gmax }])
    .concat(ungraded ? [[{ text: 'Not graded', color: '#666666' }, { text: String(ungraded), bar: ungraded / gmax }]] : [])
    .concat(grades.length || ungraded ? [] : [['none', '']]), { heading: 'Grades' });

  const findings = findingSummary(rs);
  if (findings.length) {
    doc.table([{ title: 'Severity', width: 70 }, { title: 'Finding', width: 1 }, { title: 'Endpoints', width: 55 }], findings.map((x) => [sevCell(x.severity), x.title, String(x.endpoints)]), { heading: 'All findings' });
  }

  const changes = (scan.changes || []).filter((c) => c.severity !== 'info' || /New endpoint|no longer/.test(c.title));
  if (changes.length) {
    doc.table([{ title: 'Severity', width: 70 }, { title: 'Endpoint', width: 0.3 }, { title: 'Change', width: 0.7 }],
      changes.map((c) => [sevCell(c.severity), changeEndpointCell(c, all), { lines: [{ text: c.title }, ...(c.detail ? [{ text: c.detail, color: '#555555', size: 7 }] : [])] }]), { heading: 'Changes since previous scan' });
  }

  // ---- endpoint summary ----
  const tagWidth = doc.measure('CRITICAL', 'F2', TAG_SIZE) + 10; // every finding starts at the same place, after the widest severity
  // widths in points, sized for what the columns usually hold ("22443/udp", "no encryption", "2027-02-22 · trusted"); the findings get the rest
  doc.table([{ title: 'Host / IP', width: 100, merge: true }, { title: 'Port', width: 50 }, { title: 'Service', width: 46 }, { title: 'Grade', width: 34 },
    { title: 'Protocols', width: 69 }, { title: 'Certificate', width: 79 }, { title: 'Findings', width: 1 }],
  rs.map((r) => {
    const leaf = r.cert?.chain?.[0];
    // every finding by name, with its severity in front, most severe first
    const found = (r.findings || []).filter(reported).sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity])
      .map((x) => ({ text: x.title, size: 7.5, tag: { text: x.severity.toUpperCase(), bg: SEV_COLOR[x.severity] || '#777777', width: tagWidth } }));
    // one group per host: its name is shown once, on its first endpoint
    return { group: hostKey(r), cells: [
      { lines: [{ text: displayName(r) }, ...[...altNames(r), ...(FOUND[r.found] ? [FOUND[r.found]] : [])].map((n) => ({ text: n, color: '#666666', size: 7 }))] },
      portLabel(r), r.service || '',
      isEnc(r) || r.grade ? gradeCell(r.grade) : r.error ? { text: 'error', color: SEV_COLOR.critical } : '-',
      { lines: [...((r.protocolList || []).length ? [{ text: r.protocolList.join(', ') }] : []), ...(!isEnc(r) && r.plaintext ? [r.http?.redirectsToHttps ? { text: 'redirects to HTTPS', color: '#555555' } : { text: 'no encryption', color: SEV_COLOR.critical, font: 'F2' }] : []), ...(r.notProbed ? [{ text: 'not probed', color: '#555555' }] : [])] },
      leaf ? { lines: [{ text: leaf.subject?.CN || leaf.subject?.text || '' }, { text: `${String(leaf.notAfter || '').slice(0, 10)} · ${r.cert.trust?.status || ''}`, color: '#666666', size: 7 }] } : '',
      found.length ? { lines: found } : r.error ? { text: r.error, color: '#666666', size: 7 } : r.notProbed ? { text: r.note, color: '#666666', size: 7 } : '-',
    ] };
  }), { zebra: true, heading: 'Endpoints' });

  // ---- endpoint details ----
  doc.newPage();
  doc.heading('Endpoint details');
  for (const r of rs) {
    doc.need(60);
    let x = M;
    doc.text(`${displayName(r)}:${portLabel(r)}`, x, doc.y, { font: 'F2', size: 10.5 });
    x += doc.measure(`${displayName(r)}:${portLabel(r)}`, 'F2', 10.5) + 8;
    if (r.grade) x += doc.badge(r.grade, x, doc.y + 1, { bg: GRADE_COLOR[r.grade] || '#777777', size: 8 }) + 6;
    doc.text([...altNames(r), r.service, (r.protocolList || []).join(', ')].filter(Boolean).join(' · '), x, doc.y + 1.5, { size: 8, color: '#555555' });
    doc.y += 16;
    if (r.error) doc.paragraph(`Error: ${r.error}`, { color: SEV_COLOR.critical, indent: 8 });
    const fs_ = (r.findings || []).filter(reported);
    if (fs_.length) {
      doc.table([{ title: 'Severity', width: 70 }, { title: 'Finding', width: 1 }],
        fs_.map((y) => [sevCell(y.severity), { lines: [{ text: y.title, font: 'F2' }, ...(y.detail ? [{ text: y.detail, color: '#555555', size: 7.5 }] : [])] }]));
    } else if (isEnc(r)) doc.paragraph('No findings.', { color: '#0a7d1f', indent: 8 });
    if ((r.changes || []).length) doc.paragraph(`Changes since previous scan: ${r.changes.map((c) => c.title).join('; ')}`, { indent: 8, size: 8 });
    const weak = [];
    for (const p of TLS) for (const c of r.protocols?.[p]?.ciphers || []) if (['insecure', 'weak'].includes(c.strength)) weak.push([p, c.name, c.strength]);
    for (const a of sshAlgs(r)) if (['insecure', 'weak'].includes(a.strength)) weak.push(['SSH', a.name, a.strength]);
    if (weak.length) {
      doc.table([{ title: 'Protocol', width: 60 }, { title: 'Weak or insecure algorithm', width: 1, font: 'F4' }, { title: 'Rating', width: 60 }],
        weak.slice(0, 40).map(([p, n, s]) => [p, n, { text: s, color: s === 'insecure' ? SEV_COLOR.critical : SEV_COLOR.high, font: 'F2' }]), { size: 7.5 });
      if (weak.length > 40) doc.paragraph(`…and ${weak.length - 40} more (see the JSON export).`, { size: 8, color: '#555555', indent: 8 });
    }
    const leaf = r.cert?.chain?.[0];
    if (leaf) {
      const days = Math.round((Date.parse(leaf.notAfter) - Date.now()) / 864e5);
      doc.paragraph(`Certificate: ${leaf.subject?.text} · issuer ${leaf.issuer?.text} · ${leaf.key?.type || ''} ${leaf.key?.bits || ''} · expires ${String(leaf.notAfter || '').slice(0, 10)} (${days < 0 ? 'expired' : `${days} days`}) · trust: ${r.cert.trust?.status || 'not checked'}${r.cert.hostMatch === false ? ' · NAME MISMATCH' : ''}`, { size: 8, indent: 8 });
    }
    if (r.ssh?.hostKeys?.length) doc.paragraph(`SSH host keys: ${r.ssh.hostKeys.map((k) => `${k.keyType} ${k.bits} ${k.fingerprint}`).join(' · ')}`, { size: 8, indent: 8 });
    doc.y += 4;
    doc.line(M, doc.y, M + doc.contentWidth, doc.y, '#bbbbbb', 0.5);
    doc.y += 8;
  }
  if (!rs.length) doc.paragraph('No endpoints match the current filters.', { color: '#555555' });
  doc.paragraph('Full cipher, algorithm and certificate details are in the JSON export of this scan.', { size: 8, color: '#555555' });
  return doc.toBuffer({ title: `Encryption Scanner report ${scan.id}`, author: 'Encryption Scanner' });
}

module.exports = { reportPDF, applyFilters, findingSummary, byHost };
