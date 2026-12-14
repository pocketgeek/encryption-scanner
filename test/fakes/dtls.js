'use strict';
// Scripted fake DTLS server for offline tests (binds to loopback only).
// cfg: { versions:[0xfefd,...], suites:[ids in server order], serverPref:true, cookie:true,
//        dropFirstFlight:true, fragment:true, dhBits, ems:true, reneg:true, cert:Buffer, silent }
const dgram = require('dgram');
const crypto = require('crypto');
const { parseRecords, Reassembler, record } = require('../../src/dtls/dtls');

const u16 = (n) => Buffer.from([(n >> 8) & 0xff, n & 0xff]);
const u24 = (n) => Buffer.from([(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
const frag = (type, seq, body, off, len) => Buffer.concat([Buffer.from([type]), u24(body.length), u16(seq), u24(off), u24(len), body.subarray(off, off + len)]);

function parseCH(b) {
  let o = 0;
  const version = b.readUInt16BE(o); o += 2 + 32;
  o += 1 + b[o]; // session id
  const cookie = b.subarray(o + 1, o + 1 + b[o]); o += 1 + b[o];
  const cl = b.readUInt16BE(o); o += 2;
  const ciphers = []; for (let i = 0; i < cl; i += 2) ciphers.push(b.readUInt16BE(o + i));
  o += cl; o += 1 + b[o];
  const exts = new Map();
  if (o + 2 <= b.length) {
    const end = o + 2 + b.readUInt16BE(o); o += 2;
    while (o + 4 <= end) { const t = b.readUInt16BE(o); const l = b.readUInt16BE(o + 2); exts.set(t, b.subarray(o + 4, o + 4 + l)); o += 4 + l; }
  }
  return { version, cookie, ciphers, exts };
}

function createDTLS(cfg) {
  const s = dgram.createSocket('udp4');
  const peers = new Map();
  const COOKIE = Buffer.from('c0c0c0c0c0c0c0c0', 'hex');
  s.stats = { hellos: 0, flights: 0, dropped: 0 };
  s.on('message', (msg, rinfo) => {
    if (cfg.silent) return;
    const key = `${rinfo.address}:${rinfo.port}`;
    const st = peers.get(key) || { seq: 0, sent: 0 };
    peers.set(key, st);
    const ra = new Reassembler();
    for (const r of parseRecords(msg)) if (r.type === 22) ra.addRecord(r.payload);
    const ch = ra.complete().find((m) => m.type === 1);
    if (!ch) return;
    s.stats.hellos++;
    const p = parseCH(ch.body);
    const rv = p.version;
    const send = (bufs) => { for (const b of bufs) s.send(b, rinfo.port, rinfo.address); };
    const rec = (type, payload) => record(type, rv, 0, st.seq++, payload);
    if (cfg.cookie !== false && !p.cookie.equals(COOKIE)) {
      const body = Buffer.concat([u16(rv), Buffer.from([COOKIE.length]), COOKIE]);
      send([rec(22, frag(3, 0, body, 0, body.length))]);
      return;
    }
    const sv = p.exts.get(43);
    if (sv && sv.includes(0xfc) && (cfg.versions || []).includes(0xfefc)) { // DTLS 1.3 (RFC 9147)
      const pick13 = (cfg.suites13 || [0x1301]).find((id) => p.ciphers.includes(id));
      if (pick13 == null) { send([rec(21, Buffer.from([2, 40]))]); return; }
      const HRR = Buffer.from('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c', 'hex');
      const ext = (t, d) => Buffer.concat([u16(t), u16(d.length), d]);
      const shBody = (random, exts) => { const e = Buffer.concat(exts); return Buffer.concat([u16(0xfefd), random, Buffer.from([0]), u16(pick13), Buffer.from([0]), u16(e.length), e]); };
      if (cfg.hrr13 && !p.exts.has(44)) {
        const body = shBody(HRR, [ext(43, u16(0xfefc)), ext(51, u16(24)), ext(44, Buffer.concat([u16(4), Buffer.from('c00c1e13', 'hex')]))]);
        send([rec(22, frag(2, ch.seq, body, 0, body.length))]);
        return;
      }
      if (cfg.hrr13 && (!p.exts.get(44).equals(Buffer.from('0004c00c1e13', 'hex')) || p.exts.get(51).readUInt16BE(2) !== 24)) { send([rec(21, Buffer.from([2, 47]))]); return; }
      const ks = p.exts.get(51); const grp = ks.readUInt16BE(2);
      const body = shBody(crypto.randomBytes(32), [ext(43, u16(0xfefc)), ext(51, Buffer.concat([u16(grp), u16(32), Buffer.alloc(32, 7)]))]);
      // ServerHello, then an encrypted unified-header record (RFC 9147 4.1)
      send([Buffer.concat([rec(22, frag(2, ch.seq, body, 0, body.length)), Buffer.from([0x2c, 0x01, 0x00, 0x04, 1, 2, 3, 4])])]);
      return;
    }
    if (!(cfg.versions || [0xfefd]).includes(p.version)) { send([rec(21, Buffer.from([2, 70]))]); return; }
    const pick = cfg.serverPref ? cfg.suites.find((id) => p.ciphers.includes(id)) : p.ciphers.find((id) => cfg.suites.includes(id));
    if (pick == null) { send([rec(21, Buffer.from([2, 40]))]); return; }
    if (cfg.dropFirstFlight && !st.dropped) { st.dropped = true; s.stats.dropped++; return; }
    s.stats.flights++;
    const exts = [];
    if (cfg.ems !== false && p.exts.has(23)) exts.push(Buffer.concat([u16(23), u16(0)]));
    if (cfg.reneg !== false && p.exts.has(0xff01)) exts.push(Buffer.concat([u16(0xff01), u16(1), Buffer.from([0])]));
    const extBuf = Buffer.concat(exts);
    const sh = Buffer.concat([u16(p.version), crypto.randomBytes(32), Buffer.from([0]), u16(pick), Buffer.from([0]), u16(extBuf.length), extBuf]);
    const cert = cfg.cert;
    const certMsg = Buffer.concat([u24(cert.length + 3), u24(cert.length), cert]);
    const msgSeq = ch.seq; // RFC 6347: reply message_seq follows the ClientHello
    let ske;
    const isDHE = cfg.dhSuites && cfg.dhSuites.includes(pick);
    if (isDHE) {
      const pr = Buffer.alloc(cfg.dhBits / 8, 0xff);
      ske = Buffer.concat([u16(pr.length), pr, u16(1), Buffer.from([2]), u16(1), Buffer.from([5]), u16(0x0401), u16(4), Buffer.alloc(4)]);
    } else {
      const pt = Buffer.alloc(65, 4);
      ske = Buffer.concat([Buffer.from([3]), u16(23), Buffer.from([65]), pt, u16(0x0403), u16(4), Buffer.alloc(4)]);
    }
    const shRec = rec(22, frag(2, msgSeq, sh, 0, sh.length));
    let certRecs;
    if (cfg.fragment) {
      const half = Math.floor(certMsg.length / 2);
      certRecs = [rec(22, frag(11, msgSeq + 1, certMsg, half, certMsg.length - half)), rec(22, frag(11, msgSeq + 1, certMsg, 0, half))];
    } else certRecs = [rec(22, frag(11, msgSeq + 1, certMsg, 0, certMsg.length))];
    const skeRec = rec(22, frag(12, msgSeq + 2, ske, 0, ske.length));
    const shdRec = rec(22, frag(14, msgSeq + 3, Buffer.alloc(0), 0, 0));
    // Several datagrams, deliberately out of order when fragmenting.
    if (cfg.fragment) send([Buffer.concat([skeRec, shdRec]), certRecs[0], Buffer.concat([shRec, certRecs[1]])]);
    else send([Buffer.concat([shRec, ...certRecs, skeRec, shdRec])]);
  });
  return s;
}

module.exports = { createDTLS, parseCH };
