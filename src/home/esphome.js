'use strict';
// ESPHome native API (TCP 6053). A device with an encryption key speaks Noise
// (Noise_NNpsk0_25519_ChaChaPoly_SHA256) and answers a Noise hello with its name; one without
// speaks plain protobuf frames. Both hellos come before any login, and nothing else is asked
// than the device information and, from a device without a login, the list of what it controls:
// a garage door, gate or lock makes it critical.
const { dialog, exchange } = require('../exchange');

const varint = (n) => { const out = []; do { out.push((n & 0x7f) | (n > 0x7f ? 0x80 : 0)); n >>>= 7; } while (n); return Buffer.from(out); };
function readVarint(b, o) {
  let v = 0;
  for (let i = 0; i < 5 && o + i < b.length; i++) { v += (b[o + i] & 0x7f) * 2 ** (7 * i); if (!(b[o + i] & 0x80)) return { v, next: o + i + 1 }; }
  return null;
}
/** A plaintext frame: 0, length, message type, protobuf. */
const frame = (type, body = Buffer.alloc(0)) => Buffer.concat([Buffer.from([0]), varint(body.length), varint(type), body]);
function readFrame(b) {
  if (b[0] !== 0) return null;
  const len = readVarint(b, 1); const type = len && readVarint(b, len.next);
  return type && type.next + len.v <= b.length ? { type: type.v, body: b.subarray(type.next, type.next + len.v) } : null;
}
/** All complete frames at the start of `b`. */
function readFrames(b) {
  const out = [];
  for (let o = 0; o < b.length;) {
    const f = readFrame(b.subarray(o)); if (!f) break;
    out.push(f); o = f.body.byteOffset - b.byteOffset + f.body.length;
  }
  return out;
}
/** What it opens, from its entities (13: cover, with its kind in field 8; 58: lock) and its project name; null if nothing. */
function doorOf(entities, project) {
  const kinds = entities.filter((f) => f.type === 13).map((f) => fields(f.body)[8]);
  return kinds.includes('garage') || /^ratgdo\b/i.test(project || '') ? 'garage door' : kinds.includes('gate') ? 'gate' : entities.some((f) => f.type === 58) ? 'lock' : kinds.includes('door') ? 'door' : null;
}
/** The varint and string fields of a protobuf message, by number. */
function fields(b) {
  const out = {};
  for (let o = 0; o < b.length;) {
    const tag = readVarint(b, o); if (!tag) break;
    const wire = tag.v & 7; const x = wire === 0 || wire === 2 ? readVarint(b, tag.next) : null;
    if (!x) { if (wire === 5) { o = tag.next + 4; continue; } if (wire === 1) { o = tag.next + 8; continue; } break; }
    out[tag.v >>> 3] = wire === 0 ? x.v : b.subarray(x.next, x.next + x.v).toString('utf8').replace(/[^\x20-\x7e]/g, '').slice(0, 60);
    o = wire === 0 ? x.next : x.next + x.v;
  }
  return out;
}

const HELLO = Buffer.concat([Buffer.from([0x0a, 18]), Buffer.from('encryption-scanner'), Buffer.from([0x10, 1, 0x18, 10])]); // client name, API version 1.10

async function ask(target) {
  // Noise hello: an empty frame. The answer is the chosen protocol (1), the name and the MAC address, each ended by a zero byte
  const n = await exchange(target, Buffer.from([1, 0, 0]), (b) => b.length > 0 && (b[0] !== 1 || (b.length >= 3 && b.length >= 3 + b.readUInt16BE(1))));
  if (n.length > 4 && n[0] === 1 && n[3] === 1 && n.length >= 3 + n.readUInt16BE(1)) {
    const end = n.indexOf(0, 4);
    return { noise: true, name: end > 4 ? n.toString('latin1', 4, end).replace(/[^\x20-\x7e]/g, '').slice(0, 60) : null };
  }
  return dialog(target, async (io) => {
    const timeout = Math.min(4000, target.readTimeout || 6000);
    const call = async (request, want) => { io.write(request); const f = readFrame((await io.read((b) => b.length > 0 && (b[0] !== 0 || !!readFrame(b)), timeout)).data); return f && f.type === want ? fields(f.body) : null; };
    const hello = await call(frame(1, HELLO), 2);
    if (!hello || !(1 in hello)) return null;
    const info = await call(frame(9), 10) || {};
    let door = null;
    if (info[1] !== 1) { // 11: list the entities, one message each; 19 ends the list
      io.write(frame(11)); const ends = (b) => readFrames(b).some((f) => f.type === 19);
      door = doorOf(readFrames((await io.read((b) => b.length > 262144 || ends(b), timeout)).data), info[8]);
    }
    return { noise: false, door, api: `${hello[1]}.${hello[2] || 0}`, name: hello[4] || info[2] || null, version: info[4] || (hello[3] || '').match(/\d{4}\.\d+\.\d+\S*/)?.[0] || null, model: info[6] || null, password: info[1] === 1 };
  });
}

const detect = async (target) => !!(await ask(target));

async function analyze(target) {
  const res = { service: 'esphome', encrypted: false, protocolList: [], details: {}, findings: [], probes: 2 };
  const r = await ask(target);
  if (!r) { res.error = 'no ESPHome answer'; return res; }
  if (r.noise) {
    res.encrypted = true; res.protocolList = ['ESPHome (Noise)'];
    res.details = { name: r.name, encryption: 'Noise_NNpsk0_25519_ChaChaPoly_SHA256, with a key that is also the login' };
    return res;
  }
  res.protocolList = ['ESPHome (plaintext)'];
  res.details = { name: r.name, version: r.version, model: r.model, api: r.api, password: r.password ? 'required' : 'none' };
  if (r.door) {
    res.details.controls = `a ${r.door}`;
    res.findings.push({ severity: 'critical', category: 'authentication', title: `ESPHome device opens a ${r.door} for anyone`,
      detail: `The device has no login and says that it controls a ${r.door}: anyone who can reach the port can open it. Set an encryption key ("api: encryption: key:") now, which also keeps strangers out.` });
  }
  res.findings.push({ severity: 'high', category: 'plaintext', title: 'ESPHome API without encryption',
    detail: `${r.password ? 'The device asks for a password, which is sent readable, as are' : 'The device asks for no login: anyone who can reach the port can read its sensors and control it. Readable on the network are'} all its states and commands, and the sound of voice assistants. Set an encryption key ("api: encryption: key:"), which also keeps strangers out.` });
  return res;
}

module.exports = { detect, analyze, frame, readFrame, readFrames, fields };
