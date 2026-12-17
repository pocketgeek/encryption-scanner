'use strict';
// Garage door openers, TVs and appliances (src/devices.js, src/home) against stand-ins that answer
// as the devices do: from recorded answers where there are any (MyQ, Bond, Google Cast: real ones;
// Midea, JURA, WeMo, Philips: the tests of msmart-ng, jura-connect, pywemo and ha-philipsjs), else as
// their documentation or client says. Run: node test/devices.test.js
const assert = require('assert');
const crypto = require('crypto');
const { defaultPortList } = require('../src/scanner');
const { DEFAULT_CONFIG } = require('../src/store');
const { COMMON_TCP, COMMON_UDP } = require('../src/probe');
const { parsePorts } = require('../src/targets');
const { hubOfPage } = require('../src/hubs');
const { doorOf } = require('../src/devices');
const { apisFor } = require('../src/webchecks');
const adb = require('../src/home/adb');
const { MIIO_HELLO, MIDEA_HELLO, JURA_SCAN, GREE_KEY } = require('../src/home/appliances');
const { frame } = require('../src/home/esphome');
const { t, tTLS, u16, cat, serve, udpServe, cfg, analyse, udp, titles, has, hasNot, web, httpServe, httpsServe, run } = require('./standins');

const ok = (body, headers) => ({ status: 200, body: typeof body === 'string' ? body : JSON.stringify(body), headers });
const off = { ...cfg, checkHomeAutomation: false };
const clean = (r) => assert(!/SECRET/.test(JSON.stringify(r)), `kept what it should not: ${JSON.stringify(r).match(/.{40}SECRET.{20}/)}`);
/** The requests to this server, without what any web port gets: a TLS hello, and the questions whether it is a camera or has HomeKit. */
const requests = (srv) => srv.received.filter((d) => d[0] !== 22).map((d) => d.toString('latin1').split(' ').slice(0, 2).join(' ')).filter((x) => !['POST /onvif/device_service', 'GET /accessories'].includes(x));
/** Only GETs, and only of these paths, were sent. */
const only = (srv, ...paths) => { for (const x of requests(srv)) assert(paths.some((p) => x === `GET ${p}`), `sent ${x}`); };

t('ports and names', () => {
  const def = defaultPortList(DEFAULT_CONFIG); const common = new Set(parsePorts(COMMON_TCP).map((p) => p.port));
  for (const p of [5555, 8060, 1925, 1926, 7345, 20060, 36669, 55000, 2081, 51515, 6444, 49153, 8001, 8002, 8008, 3000, 3001, 9000]) { assert(def.some((x) => x.port === p && x.transport === 'tcp'), `default ${p}`); assert(common.has(p), `common ${p}`); }
  for (const [p, s] of [[51515, 'jura'], [54321, 'miio'], [6445, 'midea'], [7000, 'gree']]) { assert(def.some((x) => x.port === p && x.transport === 'udp' && x.service === s), s); assert(COMMON_UDP.includes(p)); assert.equal(parsePorts(`${p}/${s}`)[0].transport, 'udp'); }
  for (const [name, door] of [['Garage Door', 'garage door'], ['garage-opener', 'garage door'], ['Garagentor links', 'garage door'], ['porte de garage', 'garage door'], ['Front Gate', 'gate'], ['gate opener', 'gate'], ['Portail', 'gate'],
    ['Garage', null], ['Garage light', null], ['Garage door light', null], ['Gate sensor', null], ['Zigbee Gateway', null], ['Investigate', null], ['Kitchen', null], ['', null]]) assert.equal(doorOf([name]), door, name);
  assert.equal(doorOf(['Kitchen', null, 'Front gate']), 'gate');
});

const MYQ = '{ "Manufacturer":"Chamberlain Group" ,"Brand":"Chamberlain" ,"Model Number":"B4613T" ,"MyQ Serial Number":"SECRET1" ,"Device Name":"MyQ-SECRET" ,"Firmware Revision":"4.16" ,"MAC Address":"SECRET2" ,"Environment":"connect-ca.myqdevice.com" ,"SSID":"SECRET3" }';
t('MyQ: named by its status page, which is low and not kept', async () => {
  const s = await httpServe(web({ '/': ok(MYQ, { 'Content-Type': 'application/json' }) })); const r = await analyse(s, 'http');
  assert.equal(r.service, 'myq'); has(r, /low: MyQ opener shows/); assert.match(r.banner, /MyQ garage door opener B4613T, firmware 4\.16: status page open to anyone/); clean(r); only(s, '/');
  assert.equal((await analyse(await httpServe(web({ '/': ok(MYQ) })), 'http', off)).service, 'http', 'switched off');
});

t('OpenGarage: state, key over HTTP, weak key; nothing but reading', async () => {
  const jc = { dist: 212, door: 0, vehicle: 1, rcnt: 5, fwv: 127, name: 'SECRET', mac: 'SECRET', cid: 1, rssi: -50 };
  const og = (weak) => httpServe(web({ '/': ok('<html><title>OpenGarage</title></html>'), '/jc': ok(jc), ...(weak == null ? {} : { '/jo': ok({ ssid: 'SECRET', key_weak: weak }) }) }));
  const s = await og(1); const r = await analyse(s, 'http'); assert.equal(r.service, 'opengarage'); assert.equal(r.grade, 'F'); clean(r); only(s, '/', '/jc', '/jo');
  has(r, /medium: OpenGarage tells anyone/); has(r, /critical: OpenGarage device key over plain HTTP/); has(r, /high: OpenGarage device key is weak/); assert.match(r.banner, /OpenGarage 1\.2\.7/);
  for (const w of [0, null]) hasNot(await analyse(await og(w), 'http'), /weak/);
  const blog = await analyse(await httpServe(web({ '/': ok('<html><title>Blog</title>I built an OpenGarage</html>') })), 'http'); assert.equal(blog.service, 'http'); hasNot(blog, /OpenGarage/);
});
tTLS('OpenGarage behind HTTPS: the key is not readable', async () => {
  const r = await analyse(await httpsServe(web({ '/': ok('<html>OpenGarage</html>', { 'Content-Type': 'text/html' }), '/jc': ok({ dist: 1, door: 1, fwv: 127 }) })), 'https'); has(r, /medium: OpenGarage tells/); hasNot(r, /plain HTTP/);
});

t('iSmartGate: a login is wanted, or not', async () => {
  const error = '<?xml version="1.0"?><response><error><errorcode>22</errorcode><errormsg>Code: 22</errormsg></error></response>';
  const gate = (api, name = 'iSmartGate') => httpServe(web({ '/': ok(`<html><title>${name}</title><form method="post"><input name="u"><input type="password" name="p"></form></html>`), '/api.php': ok(api) }));
  const s = await gate(error); const r = await analyse(s, 'http'); assert.equal(r.service, 'ismartgate'); assert.match(r.banner, /iSmartGate garage door opener: login required/); hasNot(r, /open without/); has(r, /critical: Login form over plain HTTP/); only(s, '/', '/api.php');
  has(await analyse(await gate('<response><door1><name>SECRET</name></door1></response>'), 'http'), /critical: iSmartGate API open without a login/);
  assert.match((await analyse(await gate(error, 'GogoGate 2'), 'http')).banner, /GogoGate garage/);
});

t('Shelly and Tasmota: critical only when their names say that they open a door', async () => {
  const shelly = (config, more) => httpServe(web({ '/shelly': ok({ mac: 'A0', model: 'SNSW-001P16EU', gen: 2, auth_en: false, ...more }), '/rpc/Shelly.GetConfig': ok(config) }));
  const s = await shelly({ 'switch:0': { id: 0, name: 'Garage door' }, wifi: { sta: { ssid: 'SECRET' } } }); const d = await analyse(s, 'shelly');
  assert.equal(d.grade, 'F'); has(d, /critical: Shelly opens a garage door for anyone/); hasNot(d, /medium: Shelly/); clean(d); only(s, '/', '/shelly', '/rpc/Shelly.GetConfig');
  const lamp = await analyse(await shelly({ 'switch:0': { id: 0, name: 'Garage light' } }), 'shelly'); assert.equal(lamp.grade, 'B'); has(lamp, /medium: Shelly device without a password/);
  const shut = await shelly({ 'switch:0': { name: 'Garage door' } }, { auth_en: true }); hasNot(await analyse(shut, 'shelly'), /opens|without a password/); only(shut, '/', '/shelly');
  const old = await httpServe(web({ '/shelly': ok({ type: 'SHSW-1', mac: 'A0', auth: false }), '/settings': ok({ name: null, relays: [{ name: 'Driveway gate' }] }) })); has(await analyse(old, 'shelly'), /critical: Shelly opens a gate/);
  const tas = (names) => httpServe((m, url) => ({ status: 200, headers: { Server: 'Tasmota/14.2.0 (ESP8266EX)' }, body: url === '/cm' ? '{"WARNING":"Enter command cmnd="}' : url === '/cm?cmnd=Status' ? JSON.stringify({ Status: { DeviceName: 'x', FriendlyName: names } }) : '' }));
  const g = await tas(['Garage Door']); has(await analyse(g, 'tasmota'), /critical: Tasmota opens a garage door/); only(g, '/', '/cm', '/cm?cmnd=Status'); has(await analyse(await tas(['Lamp']), 'tasmota'), /medium: Tasmota device without/);
});

const str = (n, v) => cat(Buffer.from([n << 3 | 2, v.length]), v);
const esphome = (entities, { password, project } = {}) => serve((s, d) => {
  if (d[0] === 1) { s.end(cat(Buffer.from([1]), u16(3), 'bad')); return; }
  if (d[2] === 1) s.write(frame(2, cat(Buffer.from([8, 1, 16, 10]), str(3, 'door (esphome v2025.2.0)'), str(4, 'door'))));
  else if (d[2] === 9) s.write(frame(10, cat(password ? Buffer.from([8, 1]) : '', str(2, 'door'), str(4, '2025.2.0'), project ? str(8, project) : '')));
  else if (d[2] === 11 && !password) { const all = cat(...entities, frame(19)); s.write(all.subarray(0, 9)); setTimeout(() => s.write(all.subarray(9)), 30); } else return false;
});
t('ESPHome: what it opens, from its list of entities', async () => {
  const cover = (kind) => frame(13, cat(Buffer.from([0x15, 1, 2, 3, 4]), str(3, 'SECRET'), str(8, kind))); const lamp = frame(15, cat(Buffer.from([0x15, 1, 2, 3, 4]), str(3, 'Lamp'))); const lock = frame(58, cat(Buffer.from([0x15, 1, 2, 3, 4]), str(3, 'SECRET')));
  for (const [list, opt, door] of [[[lamp, cover('garage')], {}, 'garage door'], [[cover('gate')], {}, 'gate'], [[lamp, lock], {}, 'lock'], [[lamp], { project: 'ratgdo.v32disco_secplusv1' }, 'garage door'], [[cover('curtain'), lamp], {}, null], [[], {}, null], [[cover('garage')], { password: true }, null]]) {
    const r = await analyse(await esphome(list, opt), 'esphome'); assert.equal(r.service, 'esphome'); has(r, /high: ESPHome API without encryption/); clean(r);
    if (door) { has(r, new RegExp(`critical: ESPHome device opens a ${door} for anyone`)); assert.equal(r.grade, 'F'); } else { hasNot(r, /opens/); assert.equal(r.grade, 'C'); }
  }
});

t('Bond Bridge: token kept or handed out, readable either way', async () => {
  const page = '<html> <head> <meta charset="UTF-8"> </head> <div id="splash">Connecting to Bond product...</div> <script>x.open("GET", "/v2/sys/eth", true); x.setRequestHeader("BOND-Token", token);</script></html>'; // from a real one
  const bond = (token) => httpServe(web({ '/': ok(page), '/v2/sys/version': ok({ target: 'zermatt-2', fw_ver: 'v4.26.3', make: 'Olibra', model: 'BD-1000', bondid: 'SECRET' }), '/v2/token': ok(token) }));
  const s = await bond({ locked: 1, pin_attempts_left: 10 }); const r = await analyse(s, 'http'); assert.equal(r.service, 'bond'); assert.equal(r.grade, 'B'); has(r, /medium: Bond Bridge token readable/); hasNot(r, /gives its access token/); assert.match(r.banner, /Bond Bridge v4\.26\.3: login required/); clean(r); only(s, '/', '/v2/sys/version', '/v2/token');
  const o = await analyse(await bond({ locked: 0, token: 'SECRET' }), 'bond'); has(o, /high: Bond Bridge gives its access token to anyone/); clean(o);
});

t('WeMo: what heats is high', async () => {
  const wemo = (kind) => httpServe(web({ '/setup.xml': ok(`<?xml version="1.0"?><root xmlns="urn:Belkin:device-1-0"><device>\n<deviceType>urn:Belkin:device:${kind}:1</deviceType>\n<friendlyName>SECRET</friendlyName><serialNumber>SECRET</serialNumber>\n<firmwareVersion>WeMo_US_2.00.2769.PVT</firmwareVersion></device></root>`) }));
  const s = await wemo('controllee'); const plug = await analyse(s, 'wemo'); assert.equal(plug.grade, 'B'); has(plug, /medium: WeMo takes commands from anyone/); assert.match(plug.banner, /Belkin WeMo plug WeMo_US_2\.00\.2769\.PVT: no login/); clean(plug); only(s, '/', '/setup.xml');
  const pot = await analyse(await wemo('crockpot'), 'wemo'); assert.equal(pot.grade, 'C'); has(pot, /high: Anyone can switch on the WeMo Crock-Pot slow cooker/); hasNot(pot, /WeMo takes/);
});

t('climate: Venstar and Daikin', async () => {
  const ven = (info) => httpServe(web({ '/': ok({ api_ver: 7, type: 'residential', model: 'COLORTOUCH', firmware: '6.91' }), '/query/info': info }));
  const v = await analyse(await ven(ok({ name: 'SECRET', mode: 1 })), 'http'); assert.equal(v.service, 'venstar'); has(v, /medium: Venstar thermostat takes/); clean(v); hasNot(await analyse(await ven({ status: 401, body: '' }), 'http'), /takes commands/);
  const info = 'ret=OK,type=aircon,reg=eu,dst=1,ver=1_2_54,rev=203DE8C,pow=1,err=0,location=0,name=SECRET,icon=3,method=home only,port=30050,id=SECRET,pw=SECRET,lpw_flag=0';
  const s = await httpServe(web({ '/common/basic_info': ok(info), '/aircon/get_control_info': ok('ret=OK,pow=1,mode=3') })); const d = await analyse(s, 'daikin'); assert.equal(d.service, 'daikin'); has(d, /medium: Daikin air conditioner takes/); assert.match(d.banner, /1\.2\.54/); clean(d); only(s, '/', '/common/basic_info', '/aircon/get_control_info');
  assert.deepEqual(apisFor(80, null, cfg, { finalStatus: 404, server: null }), ['daikin']); assert.deepEqual(apisFor(80, null, cfg, { finalStatus: 404, server: 'nginx' }), []); assert.deepEqual(apisFor(80, null, cfg, { finalStatus: 200 }), []); assert.deepEqual(apisFor(80, null, off, { finalStatus: 404 }), []);
});

t('TVs over HTTP: open, and with pairing', async () => {
  const info = (more) => `<device-info><serial-number>SECRET</serial-number><model-name>55S20</model-name><vendor-name>TCL</vendor-name><is-tv>true</is-tv><software-version>11.5.0</software-version>${more || ''}</device-info>`;
  const system = (pairing) => ({ menulanguage: 'Dutch', name: 'SECRET', country: 'Netherlands', api_version: { Major: 6, Minor: 1, Patch: 0 }, featuring: { systemfeatures: { pairing_type: pairing } } });
  const sdd = (x) => `<scpd><actionList><action><name>X_SendKey</name></action>${x}</actionList></scpd>`;
  const vizio = { '/state/device/deviceinfo': ok({ STATUS: { RESULT: 'SUCCESS' }, ITEMS: [{ VALUE: { MODEL_NAME: 'V505-G9', SYSTEM_INFO: { VERSION: '3.7', SERIAL_NUMBER: 'SECRET' } } }] }) };
  const cases = {
    roku: [{ '/query/device-info': ok(info()), '/query/active-app': ok('<active-app><app id="1">SECRET</app></active-app>') }, /medium: Roku takes remote/, { '/query/device-info': ok(info()), '/query/active-app': { status: 403, body: 'ECP command not allowed in Limited mode.' } }, /TCL Roku TV 55S20, 11\.5\.0/],
    samsungtv: [{ '/api/v2/': ok({ device: { type: 'Samsung SmartTV', modelName: 'UE49KU', name: 'SECRET', wifiMac: 'SECRET' } }) }, /medium: Samsung TV takes a remote control without a token/, { '/api/v2/': ok({ device: { type: 'Samsung SmartTV', modelName: 'QE55Q60TAU', TokenAuthSupport: 'true' } }) }, /Samsung TV (UE49KU|QE55Q60TAU)/],
    philipstv: [{ '/6/system': ok(system('none')) }, /medium: Philips TV takes commands/, { '/6/system': ok(system('digest_auth_pairing')) }, /Philips TV API 6/],
    panasonictv: [{ '/nrc/sdd_0.xml': ok(sdd('')), '/nrc/ddd.xml': ok('<root><device><modelNumber>TX-55CXW704</modelNumber></device></root>') }, /medium: Panasonic TV takes/, { '/nrc/sdd_0.xml': ok(sdd('<action><name>X_GetEncryptSessionId</name></action>')), '/nrc/ddd.xml': ok('<modelNumber>TX-55CXW704</modelNumber>') }, /TX-55CXW704/],
    viziotv: [{ ...vizio, '/state/device/power_mode': ok({ STATUS: { RESULT: 'SUCCESS' } }) }, /medium: Vizio device takes/, { ...vizio, '/state/device/power_mode': { status: 403, body: '{"STATUS":{"RESULT":"REQUIRES_PAIRING"}}' } }, /V505-G9, 3\.7/],
    cast: [{ '/setup/eureka_info': ok({ build_version: '1015735464', cast_build_revision: '3.74.mediashell_clone', name: 'SECRET', mac_address: 'SECRET', hotspot_bssid: 'SECRET', setup_state: 60 }) }, /medium: Google Cast plays/, null, /Google Cast 3\.74/],
  };
  for (const [name, [open, finding, closed, banner]] of Object.entries(cases)) {
    const s = await httpServe(web(open)); const r = await analyse(s, name); assert.equal(r.service, name, `${name}: ${r.banner}`); assert.equal(r.grade, 'B', name); has(r, finding); assert.match(r.banner, banner); clean(r); assert(requests(s).every((x) => /^GET /.test(x)), name);
    if (closed) { const c = await analyse(await httpServe(web(closed)), name); assert.equal(c.service, name); hasNot(c, finding); assert.match(c.banner, banner); assert.match(c.banner, /login required/); }
    for (const body of ['{}', '<html><title>App</title></html>']) assert.equal((await analyse(await httpServe(() => ok(body, {})), name)).service, 'http', `${name}: ${body}`);
  }
  const v1 = await analyse(await httpServe(web({ '/1/system': ok({ menulanguage: 'English', name: 'Philips TV', serialnumber: 'SECRET', model: '55PFL6007T/12' }) })), 'philipstv'); assert.equal(v1.service, 'philipstv'); assert.match(v1.banner, /55PFL6007T\/12, API 1/); clean(v1);
});

t('LG webOS: named by its hello, nothing paired', async () => {
  const said = []; const lg = (reply) => serve((s, d) => {
    if (s.state.up) { const n = d[1] & 127; said.push(Buffer.from(d.subarray(6, 6 + n).map((x, i) => x ^ d[2 + (i & 3)])).toString()); assert(d[1] & 128, 'masked'); if (reply) s.write(cat(Buffer.from([0x81, 126]), u16(reply.length), reply)); return; }
    const h = d.toString('latin1'); if (!/^GET /.test(h)) return false;
    if (!/upgrade: websocket/i.test(h)) { s.end('HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nHello world'); return; }
    s.state.up = true; s.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${crypto.createHash('sha1').update(`${h.match(/sec-websocket-key: (\S+)/i)[1]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64')}\r\n\r\n`);
  });
  const r = await analyse(await lg(JSON.stringify({ type: 'hello', id: 'hello', payload: { protocolVersion: 1, deviceType: 'tv', deviceOS: 'webOS', deviceOSVersion: '4.1.0', deviceOSReleaseVersion: '3.0.0', deviceUUID: 'SECRET', pairingTypes: ['PIN', 'PROMPT', 'COMBINED'] } })), 'http');
  assert.equal(r.service, 'webostv'); assert.match(r.banner, /LG webOS TV 3\.0\.0: login required/); has(r, /medium: LG TV remote control without encryption/); clean(r);
  assert.deepEqual([...new Set(said)], ['{"id":"hello","type":"hello","payload":{}}']);
  const app = await analyse(await lg(null), 'http'); assert.equal(app.service, 'http', 'another app that says Hello world'); assert.equal(hubOfPage({ body: '<p>Hello world</p> and more' }), null);
});

t('ADB: open, with a key, over TLS', async () => {
  const dev = (...m) => serve((s, d) => { if (!d.equals(adb.HELLO)) return false; s.write(adb.message(...m)); });
  const o = await analyse(await dev('CNXN', 0x01000000, 4096, Buffer.from('device::ro.product.name=foster;ro.product.model=SHIELD Android TV;ro.product.device=foster;\0')), 'adb');
  assert.equal(o.service, 'adb'); assert.equal(o.grade, 'F'); has(o, /critical: Android debugging \(ADB\) open without a key/); assert.equal(o.proto.details.model, 'SHIELD Android TV');
  const s = await dev('AUTH', 1, 0, crypto.randomBytes(20)); const k = await analyse(s, 'adb'); assert.equal(k.grade, 'B'); has(k, /medium: Android debugging \(ADB\) reachable/); assert(s.received.every((d) => d.equals(adb.HELLO)), 'the challenge is not answered');
  const x = await analyse(await dev('STLS', 0x01000000, 0, Buffer.alloc(0)), 'adb'); assert.equal(x.encrypted, true); assert.deepEqual(titles(x), []);
  assert((await analyse(await serve((c, d) => void c.write(d)), 'adb')).error, 'an echo is no answer');
});

t('Smarter and Sony', async () => {
  const s = await serve((c, d) => { if (!d.equals(Buffer.from([0x64, 0x7e]))) return false; c.write(Buffer.from([0x14, 0, 0x22, 0, 0, 0, 0x7e, 0x65, 2, 22, 0x7e])); }); const r = await analyse(s, 'smarter');
  assert.equal(r.grade, 'C'); has(r, /high: Anyone can switch on the Smarter Coffee/); assert.deepEqual(r.proto.details, { model: 'Smarter Coffee', firmware: '22' }); assert((await analyse(await serve((c, d) => void c.write(d)), 'smarter')).error);
  for (const a of ['0000000000000001', 'FFFFFFFFFFFFFFFF']) { const b = await serve((c, d) => { if (d.toString() !== '*SEPOWR################\n') return false; c.write(`*SAPOWR${a}\n`); }); const v = await analyse(b, 'bravia'); assert.equal(v.service, 'bravia'); assert.equal(v.grade, 'B'); has(v, /medium: Sony TV takes commands/); }
  assert((await analyse(await serve((c, d) => void c.write(d)), 'bravia')).error, 'an echo is no answer');
});

t('appliances over UDP', async () => {
  const pad = (x, n) => x.padEnd(n); const body = cat(u16(113), u16(0x85f3), pad('TT237W V06.11', 16), pad('SECRET', 32), pad('S8-EB', 16), Buffer.alloc(41), Buffer.from([0x11]), Buffer.from('abcdef', 'hex'));
  const j = await udpServe((m) => (m.equals(JURA_SCAN) ? body : null)); const jura = await udp('jura', j); assert.equal(jura.grade, 'B'); has(jura, /medium: JURA coffee machine without real encryption/); assert.deepEqual(jura.proto.details, { model: 'S8-EB', firmware: 'TT237W V06.11' }); clean(jura);
  const miio = (token) => udpServe((m) => (m.equals(MIIO_HELLO) ? cat(Buffer.from('2131002000000000', 'hex'), 'DEVI', Buffer.from([0, 0, 1, 2]), token) : null));
  const shut = await udp('miio', await miio(Buffer.alloc(16, 0xff))); assert.equal(shut.encrypted, true); assert.deepEqual(titles(shut), []); assert.deepEqual(titles(await udp('miio', await miio(Buffer.alloc(16)))), []);
  const open = await udp('miio', await miio(Buffer.from('SECRETSECRETSECR'))); has(open, /high: Xiaomi device gives its token to anyone/); clean(open); assert(!/534543524554/i.test(JSON.stringify(open)));
  // as recorded in the tests of msmart-ng
  const v2 = Buffer.from('5a5a011178007a8000000000000000000000000060ca0000000e0000000000000000000001000000c08651cb1b88a167bdcf7d37534ef81312d39429bf9b2673f200b635fae369a560fa9655eab8344be22b1e3b024ef5dfd392dc3db64dbffb6a66fb9cd5ec87a78000cd9043833b9f76991e8af29f3496', 'hex');
  const v3 = Buffer.from('837000c8200f00005a5a0111b8007a800000000061433702060817143daa00000086000000000000000001800000000041c7129527bc03ee009284a90c2fbd2f179764ac35b55e7fb0e4ab0de9298fa1a5ca328046c603fb1ab60079d550d03546b605180127fdb5bb33a105f5206b5f008bffba2bae272aa0c96d56b45c4afa33f826a0a4215d1dd87956a267d2dbd34bdfb3e16e33d88768cc4c3d0658937d0bb19369bf0317b24d3a4de9e6a13106f7ceb5acc6651ce53d684a32ce34dc3a4fbe0d4139de99cc88a0285e14657045', 'hex');
  const midea = (a) => udpServe((m) => (m.equals(MIDEA_HELLO) ? a : null)); const m2 = await udp('midea', await midea(v2)); assert.equal(m2.grade, 'B'); has(m2, /medium: Midea appliance takes/); const m3 = await udp('midea', await midea(v3)); assert.equal(m3.encrypted, true); assert.deepEqual(titles(m3), []);
  const pack = (o, key = GREE_KEY) => { const c = crypto.createCipheriv('aes-128-ecb', key, null); return Buffer.from(JSON.stringify({ t: 'pack', i: 1, uid: 0, cid: 'SECRET', tcid: '', pack: Buffer.concat([c.update(JSON.stringify(o)), c.final()]).toString('base64') })); };
  const gree = (a) => udpServe((m) => (m.toString() === '{"t":"scan"}' ? a : null)); const g = await udp('gree', await gree(pack({ t: 'dev', cid: 'SECRET', brand: 'gree', mac: 'SECRET', name: 'SECRET', ver: 'V1.1.13' }))); assert.equal(g.grade, 'B'); has(g, /medium: Gree air conditioner/); assert.deepEqual(g.proto.details, { brand: 'gree', version: 'V1.1.13' }); clean(g);
  assert((await udp('gree', await gree(pack({ t: 'dev' }, 'another key here')))).error);
  for (const n of ['jura', 'miio', 'midea', 'gree']) assert((await udp(n, await udpServe((m) => m))).error, `${n}: an echo is no answer`);
});

run();
