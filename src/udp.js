'use strict';
// Shared UDP request/response helper for the modules that speak UDP (IPMI, SNMP, SIP, L2TP ...).
// One dgram socket per probe, connect()ed to the target so that an ICMP
// port-unreachable surfaces as ECONNREFUSED (reported as { closed: true }).
const dgram = require('dgram');
const net = require('net');

/**
 * Send `packet` to target:port and wait for a datagram accepted by `match(msg)`.
 * Retransmits (same socket) up to `tries` times, `timeout` ms apart. Of a list of packets, each try sends the next one.
 * `opts.followUp(msg)` may return a last packet to send from the same port before it is closed.
 * Resolves { data, rinfo } | { closed: true } | { timeout: true } | { error }. Never rejects.
 */
function udpExchange(target, port, packet, match = () => true, opts = {}) {
  const ip = target.ip || target.host;
  const timeout = Math.max(100, Math.min(opts.timeout || target.readTimeout || 2000, 10000));
  const tries = Math.max(1, opts.tries || 2);
  return new Promise((resolve) => {
    let sock;
    try { sock = dgram.createSocket(net.isIPv6(ip) ? 'udp6' : 'udp4'); }
    catch (e) { resolve({ error: e.message }); return; }
    let timer = null; let sent = 0; let finished = false;
    const done = (v) => {
      if (finished) return;
      finished = true; clearTimeout(timer);
      try { sock.close(); } catch { /* ignore */ }
      resolve(v);
    };
    sock.on('error', (e) => done(e.code === 'ECONNREFUSED' ? { closed: true } : { error: e.code || e.message }));
    sock.on('message', (msg, rinfo) => {
      let ok = false;
      try { ok = match(msg); } catch { ok = false; }
      if (!ok || finished) return;
      let last = null;
      try { last = opts.followUp ? opts.followUp(msg) : null; } catch { last = null; }
      if (last) sock.send(last, () => done({ data: msg, rinfo })); else done({ data: msg, rinfo });
    });
    const send = () => {
      if (finished) return;
      const next = Array.isArray(packet) ? packet[sent % packet.length] : packet;
      sent++;
      sock.send(next, (e) => { if (e) done(e.code === 'ECONNREFUSED' ? { closed: true } : { error: e.code || e.message }); });
      timer = setTimeout(() => (sent < tries ? send() : done({ timeout: true })), timeout);
    };
    try { sock.connect(port, ip, (e) => (e ? done({ error: e.message }) : send())); }
    catch (e) { done({ error: e.message }); }
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

module.exports = { udpExchange, sleep };
