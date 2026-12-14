'use strict';
// A connect()ed UDP "session" for multi-datagram exchanges (DTLS flights, QUIC
// handshakes). Unlike src/udp.js (single request/response), the caller drives the
// dialog: send() any number of datagrams, recv() them one at a time with a timeout.
// An ICMP port-unreachable surfaces as ECONNREFUSED -> session.refused = true.
const dgram = require('dgram');
const dns = require('dns').promises;
const net = require('net');

/** Resolves { send, recv, close, refused, error } or throws on socket/DNS failure. */
async function openUdp(target, defPort) {
  const host = target.ip || target.host;
  const port = target.port || defPort;
  const addr = net.isIP(host) ? host : (await dns.lookup(host)).address;
  const sock = dgram.createSocket(net.isIPv6(addr) ? 'udp6' : 'udp4');
  const queue = []; let waiter = null; let closed = false;
  const s = { refused: false, error: null, address: addr, port };
  const wake = () => { if (waiter) { const w = waiter; waiter = null; clearTimeout(w.timer); w.resolve(queue.length ? queue.shift() : null); } };
  sock.on('message', (m) => { queue.push(m); wake(); });
  sock.on('error', (e) => {
    if (e.code === 'ECONNREFUSED') s.refused = true; else s.error = e.code || e.message;
    wake();
  });
  await new Promise((resolve, reject) => {
    const onErr = (e) => reject(e);
    sock.once('error', onErr);
    sock.connect(port, addr, () => { sock.off('error', onErr); resolve(); });
  });
  s.send = (buf) => {
    if (closed) return;
    sock.send(buf, (e) => { if (e) { if (e.code === 'ECONNREFUSED') s.refused = true; else s.error = e.code || e.message; wake(); } });
  };
  /** Next datagram, or null on timeout / refused / error. */
  s.recv = (ms) => new Promise((resolve) => {
    if (queue.length) { resolve(queue.shift()); return; }
    if (closed || s.refused || s.error) { resolve(null); return; }
    waiter = { resolve, timer: setTimeout(() => { waiter = null; resolve(null); }, Math.max(1, ms)) };
  });
  s.close = () => { if (closed) return; closed = true; wake(); try { sock.close(); } catch { /* ignore */ } };
  return s;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

module.exports = { openUdp, sleep };
