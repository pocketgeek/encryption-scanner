'use strict';
// Default ports that are new since a configuration was saved are added to it; removed ones stay out.
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ports-'));
process.env.DATA_DIR = dir;
const store = require('../src/store');
const { parsePorts } = require('../src/targets');
const CONFIG = path.join(dir, 'config.json');
const D = store.DEFAULT_CONFIG;
const write = (c) => fs.writeFileSync(CONFIG, JSON.stringify(c));
const read = () => JSON.parse(fs.readFileSync(CONFIG, 'utf8'));
const nums = (s, tr) => parsePorts(s, tr).map((p) => p.port);
const log = console.log; const quiet = (fn) => { const out = []; console.log = (m) => out.push(m); try { return [fn(), out]; } finally { console.log = log; } };
const without = (spec, drop) => spec.split(/,\s*/).filter((x) => !drop.includes(x)).join(', ');

try {
  // nothing saved yet: the defaults, and no file is written
  assert.equal(store.loadConfig().ports, D.ports); assert(!fs.existsSync(CONFIG)); assert.equal(store.portsAdded(), null);

  // saved by this version: nothing is new, and ports that were taken out stay out
  store.saveConfig({ ...D, ports: without(D.ports, ['6379', '3389']) });
  let [c, out] = quiet(() => store.loadConfig()); assert(!nums(c.ports).includes(6379) && !nums(c.ports).includes(3389)); assert.deepEqual(out, []); assert.equal(store.portsAdded(), null);

  // a later version brings 6380, 8500 (in a range the user has) and a UDP port
  const seen = read().defaultPortsSeen; const before = '443, 8443/https,\n8490-8510, 9999/http';
  write({ ...D, ports: before, udpPorts: '161/snmp', defaultPortsSeen: { ports: parsePorts(D.ports).map((p) => p.port).filter((p) => ![6380, 8500].includes(p)).join(','), udpPorts: seen.udpPorts.split(',').filter((x) => !/^1701/.test(x)).join(',') } });
  [c, out] = quiet(() => store.loadConfig());
  assert.equal(c.ports, `${before}, 6380`); assert.equal(c.udpPorts, '161/snmp, 1701/udp/l2tp'); assert.match(out[0], /TCP 6380; UDP 1701\/udp\/l2tp/);
  assert.deepEqual([store.portsAdded().ports, store.portsAdded().udpPorts], ['6380', '1701/udp/l2tp']); assert.equal(read().ports, c.ports, 'saved');
  [c, out] = quiet(() => store.loadConfig()); assert.deepEqual(out, [], 'added once'); assert.equal(c.ports, `${before}, 6380`);
  // undo: exactly the lists from before, and they are not added again
  c = store.settlePortsAdded(c, true); assert.equal(c.ports, before); assert.equal(c.udpPorts, '161/snmp'); assert.equal(store.portsAdded(), null);
  assert.equal(quiet(() => store.loadConfig())[0].ports, before);

  // undo after another change to the list takes out the added ports only; the notice survives a save
  write({ ...D, ports: '443, 22', defaultPortsSeen: { ports: parsePorts(D.ports).map((p) => p.port).filter((p) => p !== 6380).join(','), udpPorts: seen.udpPorts } });
  [c] = quiet(() => store.loadConfig()); c = store.saveConfig({ ...c, ports: `${c.ports}, 7777` }); assert.equal(store.portsAdded().ports, '6380');
  assert.equal(store.settlePortsAdded(c, true).ports, '443, 22, 7777');
  // dismissing keeps them
  write({ ...D, ports: '443', defaultPortsSeen: { ports: '443', udpPorts: seen.udpPorts } }); [c] = quiet(() => store.loadConfig()); assert.deepEqual(store.settlePortsAdded(c, false).ports, c.ports); assert.equal(store.portsAdded(), null);

  // files from before this was recorded. The defaults of the version before this one, minus two ports the user removed:
  const camera = D.ports.slice(0, D.ports.indexOf(', 3268')); const old = without(camera, ['3389', '8006']);
  write({ ...D, ports: old, udpPorts: '500/ike, 161/snmp' }); let raw = read(); delete raw.defaultPortsSeen; write(raw);
  [c] = quiet(() => store.loadConfig()); const got = nums(c.ports);
  for (const p of [3268, 6379, 9092, 5060, 5633, 6505, 8123, 6053]) assert(got.includes(p), `${p} is new`);
  assert(!got.includes(3389) && !got.includes(8006), 'removed ports stay out'); assert(c.ports.startsWith(old), 'the list itself is kept as it was');
  const older = [500, 4500, 623, 161, 1194, 443, 3391, 4433, 22443]; const newer = nums(D.udpPorts, 'udp').filter((x) => !older.includes(x)); assert(newer.includes(1434) && newer.includes(3671));
  assert.deepEqual(nums(c.udpPorts, 'udp').sort((a, b) => a - b), [161, 500, ...newer].sort((a, b) => a - b), 'a UDP list cut down to two entries is the user\'s own: no older defaults');
  assert.deepEqual(new Set(got).size, got.length);
  // the first version's defaults: everything added since is new
  write({ ports: old.slice(0, old.indexOf(', 8007')), udpPorts: '500/ike, 4500/ike, 623/ipmi, 161/snmp' }); [c] = quiet(() => store.loadConfig());
  for (const p of [8006, 2049, 554, 6379]) assert(nums(c.ports).includes(p), String(p));
  // a list of the user's own gets what this version adds, not the history; an empty one stays empty; a broken one is left alone
  write({ ports: '443, 8443', udpPorts: '' }); [c] = quiet(() => store.loadConfig()); assert(nums(c.ports).includes(6379) && !nums(c.ports).includes(22) && !nums(c.ports).includes(2049)); assert.equal(c.udpPorts, '');
  write({ ports: '443, abc', udpPorts: '' }); [c] = quiet(() => store.loadConfig()); assert.equal(c.ports, '443, abc');

  // options: industrial protocols need an explicit yes, also in files that do not have the option
  write({ ports: D.ports }); assert.equal(store.loadConfig().checkIndustrial, false); assert.equal(store.loadConfig().checkAdminAPIs, true); assert.equal(store.loadConfig().checkHomeAutomation, true); assert.equal(store.loadConfig().modules.sip, true);
  // scans with and without them cover different ports, so they are not compared
  assert.notEqual(store.targetsKey({ ...D, checkIndustrial: true }), store.targetsKey(D)); assert.equal(store.targetsKey({ targets: 'a', ports: 'b', udpPorts: 'c' }), 'a|b|c', 'scans from before the option still match');
  console.log('ok - default ports: new ones are added once, with undo; removed ones stay out');
} finally { fs.rmSync(dir, { recursive: true, force: true }); }
