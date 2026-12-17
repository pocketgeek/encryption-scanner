'use strict';
// Modbus TCP (502; solar inverters also 1502 and 6607): asks for the device identification (function 43/14), which only reads. Any
// Modbus answer, also "function not supported", confirms the protocol. Nothing is written.
// Modbus inside TLS (802) is in modbustls.js, and sends the same request.
const crypto = require('crypto');
const { exchange } = require('../exchange');

const OBJECTS = { 0: 'vendor', 1: 'product', 2: 'revision', 3: 'vendorUrl', 4: 'productName', 5: 'modelName', 6: 'application' };
const UNITS = [0xff, 1]; // the device itself; some answer only as unit 1
const MORE_UNITS = { 1502: [71], 6607: [0] }; // the units of Kostal's and Huawei's inverters, asked when the others stay silent

/** The request for the device identification: { id, data }. */
function request(unit) {
  const id = crypto.randomInt(1, 65536);
  return { id, data: Buffer.from([id >> 8, id & 0xff, 0, 0, 0, 5, unit, 0x2b, 0x0e, 1, 0]) };
}
const whole = (b) => b.length >= 6 && b.length >= 6 + b.readUInt16BE(4);

function parse(d, id) {
  if (d.length < 9 || d.readUInt16BE(0) !== id || d.readUInt16BE(2) !== 0 || d.length < 6 + d.readUInt16BE(4)) return null;
  if (d[7] === 0xab) return { exception: d[8] };
  if (d[7] !== 0x2b || d[8] !== 0x0e || d.length < 14) return null;
  const out = {};
  for (let i = 0, o = 14; i < d[13] && o + 2 <= d.length; i++) { const len = d[o + 1]; if (OBJECTS[d[o]]) out[OBJECTS[d[o]]] = d.toString('latin1', o + 2, o + 2 + len).replace(/[^\x20-\x7e]/g, '').trim(); o += 2 + len; }
  return out;
}

/** The device in words, to start a finding with; empty when it gave no vendor. */
const deviceName = (r) => (r.vendor ? `${[r.vendor, r.product || r.productName, r.revision].filter(Boolean).join(' ')} answered. ` : '');

async function ask(target) {
  for (const unit of [...UNITS, ...(MORE_UNITS[target.port] || [])]) {
    const q = request(unit);
    const r = parse(await exchange(target, q.data, whole, 2500), q.id);
    if (r) return r;
  }
  return null;
}

const detect = async (target) => !!(await ask(target));

async function analyze(target) {
  const res = { service: 'modbus', encrypted: false, protocolList: [], details: {}, findings: [], probes: 1 };
  const r = await ask(target);
  if (!r) { res.error = 'no Modbus answer'; return res; }
  res.protocolList = ['Modbus TCP'];
  res.details = r.exception !== undefined ? { identification: 'not offered' } : r;
  res.findings.push({ severity: 'critical', category: 'plaintext', title: 'Modbus reachable',
    detail: `${deviceName(r)}Modbus has neither encryption nor a login: anyone who can reach the port can read the device's values and usually change them, and with them the process it controls. Keep it on a separate network behind a firewall that admits only the controllers.` });
  return res;
}

module.exports = { UNITS, request, whole, parse, deviceName, detect, analyze };
