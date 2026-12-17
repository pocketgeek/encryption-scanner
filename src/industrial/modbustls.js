'use strict';
// Modbus/TCP Security (802): Modbus inside TLS. The server must ask for a client certificate and
// turn away clients that send none (MB-TCP-Security v36, R-07 and R-10). Whether it does is seen by
// connecting without one and asking for the device identification, as on port 502, which only
// reads. Nothing is written. The TLS itself is analysed by the scanner's own TLS code afterwards.
const tls = require('tls');
const { probe, connect } = require('../tls/conn');
const { fetchTLS13 } = require('../tls/tls13');
const { HS } = require('../tls/constants');
const { LEGACY_SUITE_IDS, suiteInfo } = require('../tls/ciphers');
const { UNITS, request, whole, parse, deviceName } = require('./modbus');

// Suites with a server certificate: with the others, a server cannot ask the client for one
const SUITES = LEGACY_SUITE_IDS.filter((id) => { const s = suiteInfo(id); return ['RSA', 'DSS', 'ECDSA'].includes(s.auth) && !s.export && ['RSA', 'DHE', 'ECDHE'].includes(s.kx); });

/** Does the server ask for a client certificate? null when it does not speak TLS. */
async function asksForCertificate(target) {
  // up to TLS 1.2 the request is sent in the clear; a server with TLS 1.3 only needs its handshake decrypted
  const r = await probe(target, { version: 0x0303, ciphers: SUITES });
  if (r.connectError) throw new Error(`connection failed: ${r.error}`);
  if (!r.tls) return null;
  if (r.serverHello) return r.messages.includes(HS.CERTIFICATE_REQUEST);
  return !!(await fetchTLS13(target)).clientCertRequested;
}

/**
 * One Modbus request over TLS without a client certificate: { answer } as parse() gives it,
 * { refused: true } when the server ended the connection, or {} when it stayed silent.
 * Uses Node's TLS, as the web checks do, only to carry the request.
 */
async function exchangeTLS(target, unit) {
  const sock = await connect(target.ip || target.host, target.port, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats);
  return new Promise((resolve) => {
    const q = request(unit);
    let data = Buffer.alloc(0);
    const s = tls.connect({ socket: sock, servername: target.sni || undefined, rejectUnauthorized: false, minVersion: 'TLSv1',
      ciphers: 'ALL:COMPLEMENTOFALL:@SECLEVEL=0' }); // also the suites without encryption, which the specification allows
    const done = (r) => { clearTimeout(timer); s.destroy(); sock.destroy(); resolve(r); };
    const timer = setTimeout(() => done({}), Math.min(4000, target.readTimeout || 6000));
    s.on('secureConnect', () => s.write(q.data));
    s.on('data', (d) => { data = Buffer.concat([data, d]); if (whole(data)) { const answer = parse(data, q.id); done(answer ? { answer } : {}); } });
    s.on('error', () => done({ refused: true }));
    s.on('close', () => done({ refused: true }));
  });
}

/** { asks, answer, refused }; null when the port does not speak TLS. */
async function ask(target) {
  const asks = await asksForCertificate(target);
  if (asks === null) return null;
  for (const unit of UNITS) {
    const r = await exchangeTLS(target, unit);
    if (r.answer || r.refused) return { asks, ...r };
  }
  return { asks };
}

// A server that turns the scanner away cannot be heard speaking Modbus. On this port, asking for a certificate is taken as a yes.
const detect = async (target) => { const r = await ask(target).catch(() => null); return !!(r && (r.answer || r.asks)); };

async function analyze(target) {
  const res = { service: 'modbus-tls', encrypted: false, protocolList: [], details: {}, findings: [], probes: 2 };
  const r = await ask(target);
  if (!r) { res.error = 'no TLS answer'; return res; }
  res.encrypted = true; res.tls = true;
  if (!r.answer && !r.asks) { res.otherTLS = 'TLS, but no Modbus answer and no request for a client certificate: probably not Modbus Security, which usually has this port'; return res; }
  if (!r.answer) {
    res.details = { clientCertificate: r.refused ? 'required' : 'requested; without one, Modbus requests get no answer', modbus: 'not confirmed: named by its port or service hint, as it does not talk to clients without a certificate' };
    return res;
  }
  res.protocolList = ['Modbus Security'];
  const { exception, ...device } = r.answer;
  res.details = { clientCertificate: r.asks ? 'requested, not required' : 'not requested', ...(exception === undefined ? device : { identification: `refused (exception ${exception})` }) };
  const fix = 'The Modbus/TCP Security specification has the server refuse such clients. Set the device to require client certificates from your own CA, and give each client a role with only the rights it needs.';
  res.findings.push(exception === undefined
    ? { severity: 'critical', category: 'authentication', title: 'Modbus Security answers without a client certificate',
      detail: `${deviceName(device)}The connection is encrypted, but nobody has to prove who they are: anyone who can reach the port can read from the device, and usually change its values and with them the process it controls. ${fix}` }
    : { severity: 'high', category: 'authentication', title: 'Modbus Security lets clients in without a certificate',
      detail: `The device took the connection and answered the request for its identification with exception ${exception}. Its rules for roles may still refuse reading and writing, which cannot be seen without trying. ${fix}` });
  return res;
}

module.exports = { detect, analyze };
