'use strict';
// Differences between a scan and the previous completed scan of the same targets.
// Flags certificate / SSH host-key changes (possible interception or unplanned
// re-keying), grade drops, newly appearing weaknesses and endpoints that came or went.

const GRADE_ORDER = ['A+', 'A', 'A-', 'B', 'C', 'F'];
const key = (r) => `${r.host}|${r.ip || ''}|${r.port}|${r.transport || 'tcp'}`;
const label = (r) => `${r.host}${r.ip && r.ip !== r.host ? ` (${r.ip})` : ''}:${r.port}${r.transport === 'udp' ? '/udp' : ''}`;
const leafFp = (r) => r.cert?.chain?.[0]?.fingerprintSHA256 || r.rdp?.standardSecurity?.serverKey?.chain?.[0]?.fingerprintSHA256 || null;
const hostKeys = (r) => Object.fromEntries((r.ssh?.hostKeys || []).filter((k) => k.fingerprint).map((k) => [k.type, k.fingerprint]));
const weak = (r) => new Set((r.findings || []).filter((f) => ['critical', 'high', 'medium'].includes(f.severity) && f.category !== 'connectivity').map((f) => f.title));
// The security of the endpoint was not seen: the server turned the scanner away (VNC "Too many security
// failures") or never answered a handshake (QUIC). Scans saved before results were marked inconclusive
// are known by what they recorded.
const inconclusive = ({ proto }) => !!(proto?.inconclusive || (proto?.name === 'vnc' && proto.details?.failureReason)
  || (proto?.name === 'quic' && !proto.details?.handshake?.cipher && !proto.details?.ciphers?.length));

/**
 * prev: { id, finishedAt, results } ; results: current results array.
 * Returns [{ severity, kind, endpoint, title, detail }] and sets r.changes on current results.
 */
function diffScans(prev, results) {
  const out = [];
  const before = new Map((prev.results || []).map((r) => [key(r), r]));
  const seen = new Set();
  for (const r of results) {
    const k = key(r);
    seen.add(k);
    const p = before.get(k);
    const add = (severity, kind, title, detail = '') => {
      const c = { severity, kind, endpoint: label(r), host: r.host, ip: r.ip, port: r.port, transport: r.transport || 'tcp', title, detail };
      out.push(c); (r.changes = r.changes || []).push(c);
    };
    if (!p) { if (before.size) add('info', 'new-endpoint', 'New endpoint (not in previous scan)'); continue; }
    if (p.error && !r.error) continue; // previous run failed: nothing reliable to compare
    if (r.error) continue;
    if (inconclusive(p) || inconclusive(r)) continue;
    const a = leafFp(p); const b = leafFp(r);
    if (a && b && a !== b) {
      const pc = p.cert?.chain?.[0]; const rc = r.cert?.chain?.[0];
      const sameKey = pc?.key && rc?.key && pc.key.type === rc.key.type && pc.key.bits === rc.key.bits && pc.issuer?.text === rc.issuer?.text;
      add(sameKey ? 'low' : 'medium', 'certificate', 'Certificate changed',
        `${pc?.subject?.text || '?'} (issuer ${pc?.issuer?.text || '?'}, expires ${pc?.notAfter?.slice(0, 10) || '?'}) → ${rc?.subject?.text || '?'} (issuer ${rc?.issuer?.text || '?'}, expires ${rc?.notAfter?.slice(0, 10) || '?'})`);
    }
    const hp = hostKeys(p); const hr = hostKeys(r);
    for (const [type, fp] of Object.entries(hr)) {
      if (hp[type] && hp[type] !== fp) add('high', 'host-key', `SSH host key changed (${type})`, `${hp[type]} → ${fp}. Expected only after a server rebuild or deliberate re-key; otherwise investigate.`);
    }
    if (p.grade && r.grade && GRADE_ORDER.includes(p.grade) && GRADE_ORDER.includes(r.grade) && GRADE_ORDER.indexOf(r.grade) > GRADE_ORDER.indexOf(p.grade)) {
      add('medium', 'grade', `Grade dropped ${p.grade} → ${r.grade}`);
    } else if (p.grade && r.grade && GRADE_ORDER.indexOf(r.grade) < GRADE_ORDER.indexOf(p.grade) && GRADE_ORDER.includes(r.grade)) {
      add('info', 'grade', `Grade improved ${p.grade} → ${r.grade}`);
    }
    const wp = weak(p);
    const fresh = [...weak(r)].filter((t) => !wp.has(t));
    for (const t of fresh) add('medium', 'finding', `New weakness: ${t}`);
    const pp = new Set(p.protocolList || []);
    const newProto = (r.protocolList || []).filter((x) => !pp.has(x));
    if (newProto.length) add('info', 'protocol', `Protocols added: ${newProto.join(', ')}`);
    const gone = [...pp].filter((x) => !(r.protocolList || []).includes(x));
    if (gone.length) add('info', 'protocol', `Protocols removed: ${gone.join(', ')}`);
  }
  for (const [k, p] of before) {
    if (!seen.has(k) && !p.error) out.push({ severity: 'info', kind: 'gone-endpoint', endpoint: label(p), title: 'Endpoint no longer found (closed, filtered or removed from targets)', detail: '' });
  }
  return out;
}

module.exports = { diffScans };
