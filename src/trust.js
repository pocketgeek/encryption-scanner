'use strict';
// Certificate chain trust validation against the system CA store (+ Node's bundled
// Mozilla roots + any extra CAs from config). Uses node:crypto X509Certificate only to
// parse and check signatures; no TLS library is involved.
const tls = require('tls');
const { X509Certificate } = require('crypto');

let roots = null; let extraKey = null;
function loadRoots(extraPem) {
  if (roots && extraKey === (extraPem || '')) return roots;
  const pems = new Set();
  try { for (const p of tls.getCACertificates('system')) pems.add(p); } catch { /* old node */ }
  for (const p of tls.rootCertificates) pems.add(p);
  const extra = String(extraPem || '').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
  for (const p of extra) pems.add(p);
  roots = [];
  for (const p of pems) { try { roots.push({ cert: new X509Certificate(p), extra: extra.includes(p) }); } catch { /* skip bad */ } }
  extraKey = extraPem || '';
  return roots;
}

const subj = (c) => c.subject.replace(/\n/g, ', ');
function issuedBy(child, parent) {
  try { return child.checkIssued(parent) && child.verify(parent.publicKey); } catch { return false; }
}

/**
 * chainDer: Buffer[] as sent by the server (leaf first).
 * Returns { status, trusted, path: [subjects], anchor, detail, extraCA }.
 * status: trusted | self-signed | untrusted-root | incomplete-chain | bad-signature | unparseable
 */
function verifyChain(chainDer, extraPem) {
  let chain;
  try { chain = chainDer.map((d) => new X509Certificate(d)); } catch (e) { return { status: 'unparseable', trusted: false, detail: e.message }; }
  if (!chain.length) return { status: 'unparseable', trusted: false, detail: 'no certificate' };
  const store = loadRoots(extraPem);
  const path = [chain[0]];
  const used = new Set([0]);
  let cur = chain[0];
  for (let depth = 0; depth < 10; depth++) {
    // Trust anchor reached? (issuer is a root in the store; compare by key, not by bytes)
    const anchor = store.find((r) => issuedBy(cur, r.cert));
    if (anchor) {
      return { status: 'trusted', trusted: true, path: path.map(subj).concat(path[path.length - 1].fingerprint256 === anchor.cert.fingerprint256 ? [] : [subj(anchor.cert)]),
        anchor: subj(anchor.cert), extraCA: anchor.extra };
    }
    const idx = chain.findIndex((c, i) => !used.has(i) && issuedBy(cur, c));
    if (idx < 0) break;
    used.add(idx); path.push(chain[idx]); cur = chain[idx];
    if (cur.checkIssued(cur)) break; // self-signed top
  }
  const top = path[path.length - 1];
  const selfSigned = top.checkIssued(top) && issuedBy(top, top);
  if (selfSigned && path.length === 1) return { status: 'self-signed', trusted: false, path: path.map(subj), detail: 'Self-signed certificate; clients cannot verify the server.' };
  if (selfSigned) return { status: 'untrusted-root', trusted: false, path: path.map(subj), detail: `Chain ends at "${subj(top)}", which is not in the trusted CA store (private CA? add it under Configuration → Extra trusted CAs).` };
  if (top.checkIssued(top) || path.length < chain.length) {
    // something in the chain doesn't verify
    const bad = chain.find((c, i) => i > 0 && !used.has(i));
    if (bad && cur.checkIssued(bad) && !issuedBy(cur, bad)) return { status: 'bad-signature', trusted: false, path: path.map(subj), detail: `Signature of "${subj(cur)}" does not verify against its issuer.` };
  }
  return { status: 'incomplete-chain', trusted: false, path: path.map(subj),
    detail: `Issuer "${top.issuer.replace(/\n/g, ', ')}" was not sent by the server and is not a trusted root. Missing intermediate certificate (browsers may cope via AIA fetching; most other clients fail).` };
}

function trustFindings(t) {
  if (!t) return [];
  switch (t.status) {
    case 'trusted': return t.extraCA ? [{ severity: 'info', category: 'certificate', title: 'Chain trusted via a CA you added', detail: t.anchor }] : [];
    case 'self-signed': return [{ severity: 'medium', category: 'certificate', title: 'Self-signed certificate (not trusted)', detail: t.detail }];
    case 'untrusted-root': return [{ severity: 'medium', category: 'certificate', title: 'Certificate chain not trusted (unknown root CA)', detail: t.detail }];
    case 'incomplete-chain': return [{ severity: 'medium', category: 'certificate', title: 'Incomplete certificate chain', detail: t.detail }];
    case 'bad-signature': return [{ severity: 'high', category: 'certificate', title: 'Certificate signature invalid', detail: t.detail }];
    default: return [{ severity: 'info', category: 'certificate', title: 'Could not validate certificate chain', detail: t.detail || '' }];
  }
}

module.exports = { verifyChain, trustFindings, loadRoots };
