'use strict';
// Siemens S7 controllers (TCP 102): opens an ISO-on-TCP connection and sets up S7
// communication, as every client does first. No memory, program or state is read or changed.
const { dialog } = require('../exchange');

// Connection requests to rack 0, slot 2 (S7-300/400) and slot 1 (S7-1200/1500)
const CONNECT = ['0300001611e00000001400c1020100c2020102c0010a', '0300001611e00000001400c1020100c2020101c0010a'];
const SETUP = '0300001902f08032010000000000080000f0000001000101e0';
const complete = (b) => b.length >= 4 && b.length >= b.readUInt16BE(2);

/** 's7' when a controller answers, 'cotp' when only the ISO-on-TCP layer does, else null. */
async function ask(target) {
  let cotp = false;
  for (const request of CONNECT) {
    const r = await dialog(target, async (io) => {
      const send = async (hex) => { io.write(Buffer.from(hex, 'hex')); return (await io.read(complete, Math.min(3000, target.readTimeout || 6000))).data; };
      const cc = await send(request);
      if (cc.length < 7 || cc[0] !== 3 || cc[1] !== 0 || (cc[5] !== 0xd0 && cc[5] !== 0x80)) return null; // connection confirm, or a disconnect: wrong slot
      if (cc[5] === 0x80) return 'cotp';
      const s = await send(SETUP);
      return s.length >= 9 && s[0] === 3 && s[7] === 0x32 ? 's7' : 'cotp';
    });
    if (r === 's7') return r;
    if (r) cotp = true;
  }
  return cotp ? 'cotp' : null;
}

const detect = async (target) => !!(await ask(target));

async function analyze(target) {
  const res = { service: 's7', encrypted: false, protocolList: [], details: {}, findings: [], probes: 2 };
  const r = await ask(target);
  if (!r) { res.error = 'no ISO-on-TCP answer'; return res; }
  res.protocolList = [r === 's7' ? 'S7comm' : 'ISO-on-TCP'];
  res.findings.push(r === 's7'
    ? { severity: 'high', category: 'plaintext', title: 'Siemens S7 protocol reachable', detail: 'The controller accepts classic S7 communication, which has no encryption and, unless a protection level is set, no login: anyone who can reach the port may read and change its data and stop it. Set the protection level, switch off PUT/GET access, and keep the port on a separate network.' }
    : { severity: 'medium', category: 'plaintext', title: 'Industrial protocol without encryption (ISO-on-TCP)', detail: 'The port speaks ISO-on-TCP, which carries Siemens S7 and the MMS protocol of substations, but did not accept S7 communication. Neither encrypts. Keep it on a separate network.' });
  return res;
}

module.exports = { detect, analyze };
