'use strict';
// HEOS, the network audio of Denon and Marantz receivers and speakers (TCP 1255): text commands
// answered with JSON, without encryption or a login. Two that only read are sent: the heart beat,
// and the list of players, of which only the model and version are kept.
const { exchange } = require('../exchange');

const clean = (v) => (typeof v === 'string' ? v.replace(/[^\x20-\x7e]/g, '').slice(0, 60) : null);
/** The answer to `command` among the lines received, skipping notices that it is still being worked on. */
function answer(b, command) {
  for (const line of b.toString('utf8').split('\r\n').slice(0, -1)) {
    let j; try { j = JSON.parse(line); } catch { continue; }
    if (j?.heos?.command === command && j.heos.result && !/under process/.test(j.heos.message || '')) return j;
  }
  return null;
}
const ask = async (target, command) => answer(await exchange(target, `heos://${command}\r\n`, (b) => !!answer(b, command) || b.length > 65536), command);

const detect = async (target) => !!(await ask(target, 'system/heart_beat'));

async function analyze(target) {
  const res = { service: 'heos', encrypted: false, protocolList: [], details: {}, findings: [], probes: 2 };
  if (!(await detect(target))) { res.error = 'no HEOS answer'; return res; }
  const players = (await ask(target, 'player/get_players'))?.payload;
  const own = Array.isArray(players) ? players.find((p) => p?.ip === target.ip) || (players.length === 1 ? players[0] : null) : null; // the list has every player of the home
  res.protocolList = ['HEOS'];
  res.details = { model: clean(own?.model), firmware: clean(own?.version) };
  res.findings.push({ severity: 'medium', category: 'plaintext', title: 'HEOS device takes commands from anyone',
    detail: 'The control protocol has neither encryption nor a login: whoever reaches the port can play, stop and change the volume on every HEOS player of the home, and read what is playing. It cannot be switched off, so keep the device on a network of its own.' });
  return res;
}

module.exports = { detect, analyze };
