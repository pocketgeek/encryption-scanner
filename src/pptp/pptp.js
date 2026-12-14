'use strict';
// PPTP (RFC 2637) control-connection probe, TCP 1723. Sends Start-Control-Connection-Request,
// parses the Reply, then politely sends Stop-Control-Connection-Request. Never opens a call
// and never authenticates.
const { connect, IO } = require('../tls/conn');

const MAGIC = 0x1a2b3c4d;
const CTRL = { SCCRQ: 1, SCCRP: 2, StopCCRQ: 3, StopCCRP: 4, ECHO_RQ: 5, ECHO_RP: 6 };
const CTRL_NAMES = { 1: 'Start-Control-Connection-Request', 2: 'Start-Control-Connection-Reply', 3: 'Stop-Control-Connection-Request',
  4: 'Stop-Control-Connection-Reply', 5: 'Echo-Request', 6: 'Echo-Reply', 7: 'Outgoing-Call-Request', 8: 'Outgoing-Call-Reply',
  9: 'Incoming-Call-Request', 10: 'Incoming-Call-Reply', 11: 'Incoming-Call-Connected', 12: 'Call-Clear-Request',
  13: 'Call-Disconnect-Notify', 14: 'WAN-Error-Notify', 15: 'Set-Link-Info' };
const SCCRP_RESULT = { 1: 'Successful channel establishment', 2: 'General error', 3: 'Command channel already exists',
  4: 'Requester is not authorized to establish a command channel', 5: 'The protocol version of the requester is not supported' };
const GENERAL_ERROR = { 0: 'None', 1: 'Not-Connected', 2: 'Bad-Format', 3: 'Bad-Value', 4: 'No-Resource', 5: 'Bad-Call ID', 6: 'PAC-Error' };

function header(len, type) {
  const b = Buffer.alloc(12);
  b.writeUInt16BE(len, 0); b.writeUInt16BE(1, 2); b.writeUInt32BE(MAGIC, 4); b.writeUInt16BE(type, 8);
  return b;
}

function fixedString(s, n) { const b = Buffer.alloc(n); Buffer.from(s, 'latin1').copy(b, 0, 0, n - 1); return b; }

/** Start-Control-Connection-Request (156 bytes). */
function buildSCCRQ(opts = {}) {
  const body = Buffer.alloc(144);
  body.writeUInt16BE(0x0100, 0); // protocol version 1.0
  body.writeUInt32BE(opts.framing ?? 3, 4); // async + sync
  body.writeUInt32BE(opts.bearer ?? 3, 8); // analog + digital
  body.writeUInt16BE(0, 12); // max channels (0 for PNS)
  body.writeUInt16BE(0, 14); // firmware revision
  fixedString(opts.hostName || '', 64).copy(body, 16);
  fixedString(opts.vendor || '', 64).copy(body, 80);
  return Buffer.concat([header(156, CTRL.SCCRQ), body]);
}

/** Stop-Control-Connection-Request (16 bytes), reason 1 = General request to clear. */
function buildStopCCRQ(reason = 1) {
  return Buffer.concat([header(16, CTRL.StopCCRQ), Buffer.from([reason, 0, 0, 0])]);
}

const cstr = (b) => { const i = b.indexOf(0); return (i < 0 ? b : b.subarray(0, i)).toString('latin1').replace(/[^\x20-\x7e]/g, '').trim(); };

/** Parse one PPTP control message. Returns null if the buffer does not hold a complete message. Throws on non-PPTP. */
function parseMessage(buf) {
  if (buf.length < 12) return null;
  const len = buf.readUInt16BE(0);
  if (buf.readUInt32BE(4) !== MAGIC) throw new Error('bad PPTP magic cookie');
  if (len < 12 || len > 4096) throw new Error(`bad PPTP length ${len}`);
  if (buf.length < len) return null;
  const msg = { length: len, pptpType: buf.readUInt16BE(2), type: buf.readUInt16BE(8) };
  msg.typeName = CTRL_NAMES[msg.type] || `type_${msg.type}`;
  const b = buf.subarray(12, len);
  if (msg.type === CTRL.SCCRP && b.length >= 144) {
    const v = b.readUInt16BE(0);
    Object.assign(msg, {
      protocolVersion: `${v >> 8}.${v & 0xff}`, protocolVersionRaw: v,
      resultCode: b[2], result: SCCRP_RESULT[b[2]] || `result_${b[2]}`,
      errorCode: b[3], error: GENERAL_ERROR[b[3]] || `error_${b[3]}`,
      framingCapabilities: b.readUInt32BE(4), bearerCapabilities: b.readUInt32BE(8),
      maxChannels: b.readUInt16BE(12), firmwareRevision: b.readUInt16BE(14),
      hostName: cstr(b.subarray(16, 80)), vendor: cstr(b.subarray(80, 144)),
    });
    msg.framing = [(msg.framingCapabilities & 1) && 'asynchronous', (msg.framingCapabilities & 2) && 'synchronous'].filter(Boolean);
    msg.bearer = [(msg.bearerCapabilities & 1) && 'analog', (msg.bearerCapabilities & 2) && 'digital'].filter(Boolean);
    msg.firmwareRevisionHex = `0x${msg.firmwareRevision.toString(16).padStart(4, '0')}`;
  } else if (msg.type === CTRL.StopCCRP && b.length >= 2) {
    msg.resultCode = b[0]; msg.errorCode = b[1];
  }
  return msg;
}

const complete = (buf) => { try { return !!parseMessage(buf); } catch { return true; } };

function connectTarget(target) {
  return connect(target.ip || target.host, target.port || 1723, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats);
}

/** Runs SCCRQ -> SCCRP -> StopCCRQ. Returns { reply } or { error, state }. */
async function handshake(target) {
  let sock;
  try { sock = await connectTarget(target); } catch (e) { return { error: e.message, state: e.code === 'ECONNREFUSED' ? 'closed' : 'error' }; }
  const io = new IO(sock, target.readTimeout || 8000);
  try {
    io.write(buildSCCRQ());
    const r = await io.read(complete);
    if (!r.data.length) return { error: `no reply (${r.reason})`, state: 'open', reason: r.reason };
    let reply;
    try { reply = parseMessage(r.data); } catch (e) { return { error: e.message, state: 'open', notPPTP: true, banner: r.data.subarray(0, 64).toString('latin1') }; }
    if (!reply) return { error: `truncated reply (${r.reason})`, state: 'open' };
    let stop = null;
    if (reply.type === CTRL.SCCRP && reply.resultCode === 1) {
      io.write(buildStopCCRQ());
      const s = await io.read(complete, Math.min(target.readTimeout || 8000, 3000));
      try { stop = s.data.length ? parseMessage(s.data) : null; } catch { stop = null; }
    }
    return { reply, stop, state: 'open' };
  } finally { io.close(); }
}

async function detect(target) {
  try { const r = await handshake(target); return !!(r.reply && r.reply.type === CTRL.SCCRP); } catch { return false; }
}

async function analyze(target, opts = {}) {
  const res = { service: 'pptp', encrypted: null, protocolList: [], details: {}, findings: [] };
  try {
    const r = await handshake(target);
    if (!r.reply || r.reply.type !== CTRL.SCCRP) {
      res.details.state = r.state || 'open';
      if (r.reply) res.details.unexpectedMessage = r.reply.typeName;
      if (r.notPPTP) res.details.notPPTP = true;
      res.error = r.error || `unexpected ${r.reply && r.reply.typeName}`;
      return res;
    }
    const m = r.reply;
    res.encrypted = true;
    res.protocolList = ['PPTP'];
    res.details = {
      state: 'open', protocolVersion: m.protocolVersion, resultCode: m.resultCode, result: m.result,
      errorCode: m.errorCode, error: m.error, framingCapabilities: m.framing, bearerCapabilities: m.bearer,
      framingCapabilitiesRaw: m.framingCapabilities, bearerCapabilitiesRaw: m.bearerCapabilities,
      maxChannels: m.maxChannels, firmwareRevision: m.firmwareRevisionHex, hostName: m.hostName, vendor: m.vendor,
      stopReply: r.stop ? r.stop.typeName : null,
    };
    const who = [m.vendor, m.hostName && `host ${m.hostName}`].filter(Boolean).join(', ');
    res.findings.push({ severity: 'high', category: 'pptp', title: 'PPTP VPN service offered',
      detail: `A PPTP server answered on this port${who ? ` (${who})` : ''}. PPTP authenticates with MS-CHAPv2, whose captured handshake reduces to a single `
        + 'DES key (2^56) and is cracked reliably, after which the MPPE session keys follow. MPPE itself is RC4 with no integrity protection '
        + '(bit-flipping, key reuse). PPTP encryption must be treated as broken; replace it with IKEv2/IPsec, WireGuard or OpenVPN.' });
    res.findings.push({ severity: 'info', category: 'pptp', title: 'PPTP encryption is MPPE (RC4)',
      detail: 'encrypted is reported as true because MPPE is negotiated in practice, but it does not provide meaningful confidentiality against an attacker who records the session.' });
    if (m.resultCode !== 1) {
      res.findings.push({ severity: 'info', category: 'pptp', title: 'PPTP control connection refused', detail: `Result: ${m.result}; error: ${m.error}. The service is still exposed.` });
    }
    if (m.vendor || m.hostName || m.firmwareRevision) {
      res.findings.push({ severity: 'low', category: 'pptp', title: 'PPTP discloses host name / vendor / firmware',
        detail: `host name "${m.hostName}", vendor "${m.vendor}", firmware ${m.firmwareRevisionHex}` });
    }
  } catch (e) { res.error = e.message; }
  return res;
}

module.exports = { detect, analyze, buildSCCRQ, buildStopCCRQ, parseMessage, MAGIC, CTRL };
