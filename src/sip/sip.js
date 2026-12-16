'use strict';
// SIP (RFC 3261) without TLS, over UDP or TCP: an OPTIONS request, which phone systems and
// phones answer without a login. No call or registration is started.
const crypto = require('crypto');
const { udpExchange } = require('../udp');
const { exchange } = require('../exchange');

function optionsRequest(target, transport) {
  const ip = target.ip || target.host; const addr = ip.includes(':') ? `[${ip}]` : ip;
  const id = () => crypto.randomBytes(8).toString('hex');
  return Buffer.from([`OPTIONS sip:${addr}:${target.port} SIP/2.0`, `Via: SIP/2.0/${transport.toUpperCase()} scanner.invalid;branch=z9hG4bK${id()};rport`, 'Max-Forwards: 70',
    `From: <sip:encryption-scanner@scanner.invalid>;tag=${id()}`, `To: <sip:${addr}>`, `Call-ID: ${id()}@scanner.invalid`, 'CSeq: 1 OPTIONS',
    'Contact: <sip:encryption-scanner@scanner.invalid>', 'Accept: application/sdp', 'User-Agent: encryption-scanner', 'Content-Length: 0', '', ''].join('\r\n'), 'latin1');
}

function parse(data) {
  const t = data.toString('latin1');
  const m = t.match(/^SIP\/2\.0 (\d{3}) ?([^\r\n]{0,80})/);
  if (!m) return null;
  const header = (name) => ((t.match(new RegExp(`\\r\\n${name}\\s*:\\s*([^\\r\\n]{1,200})`, 'i')) || [])[1] || '').replace(/[^\x20-\x7e]/g, '').trim() || null;
  return { status: `${m[1]} ${m[2]}`.trim(), software: header('Server') || header('User-Agent'), methods: header('Allow'), authentication: header('(?:WWW|Proxy)-Authenticate') };
}

async function ask(target) {
  const transport = target.transport === 'udp' ? 'udp' : 'tcp';
  const request = optionsRequest(target, transport);
  if (transport === 'udp') { const r = await udpExchange(target, target.port, request, (m) => !!parse(m), { tries: 2 }); return r.data ? parse(r.data) : null; }
  return parse(await exchange(target, request, (b) => b.includes('\r\n\r\n')));
}

const detect = async (target) => !!(await ask(target));

async function analyze(target) {
  const res = { service: 'sip', encrypted: false, protocolList: [], details: {}, findings: [], probes: 1 };
  const r = await ask(target);
  if (!r) { res.error = 'no SIP answer'; return res; }
  res.protocolList = ['SIP'];
  res.details = r;
  res.findings.push({ severity: 'high', category: 'plaintext', title: 'SIP without TLS',
    detail: `${r.software ? `${r.software} answered. ` : ''}Who calls whom is readable on the network, and the Digest logins of phones can be captured and cracked offline. The keys of SRTP calls are often sent in SIP as well, which then protects nothing. Use SIP over TLS (5061) with SRTP.` });
  return res;
}

module.exports = { detect, analyze, optionsRequest, parse };
