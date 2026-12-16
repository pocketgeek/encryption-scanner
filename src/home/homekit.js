'use strict';
// HomeKit accessories (HAP over IP): an HTTP server that encrypts with ChaCha20-Poly1305 once a
// controller has proved that it is paired. Asking for the accessories without that gets a status
// code of HomeKit's own, 470 Connection Authorization Required.
const { httpRequest } = require('../plaintext');

const detect = async (target) => (await httpRequest(target, '/accessories')).status === 470;

async function analyze(target) {
  const res = { service: 'homekit', encrypted: false, protocolList: [], details: {}, findings: [], probes: 1 };
  if (!(await detect(target))) { res.error = 'no HomeKit answer'; return res; }
  res.encrypted = true; res.protocolList = ['HomeKit (HAP)'];
  res.details = { encryption: 'ChaCha20-Poly1305 after pairing (SRP with the setup code, Curve25519, Ed25519), instead of TLS' };
  return res;
}

module.exports = { detect, analyze };
