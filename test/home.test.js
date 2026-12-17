'use strict';
// Home automation against stand-in servers that answer as the projects' own source or
// documentation says: hubs with and without a login, devices with protocols of their own, and
// something else entirely on the port.
const assert = require('assert');
const crypto = require('crypto');
const net = require('net');
const zlib = require('zlib');
const { EndpointAnalyzer } = require('../src/analyzer');
const { DEFAULT_CONFIG } = require('../src/store');
const plain = require('../src/plaintext');
const modules = require('../src/modules');
const { HUBS, HUB_PORTS, hubOfPage } = require('../src/hubs');
const { readFrames } = require('../src/wsgreeting');
const { defaultPortList, udpDetect } = require('../src/scanner');
const { Probe, COMMON_TCP, COMMON_UDP } = require('../src/probe');
const { parsePorts } = require('../src/targets');
const { L, t, tTLS, closers, u16, u32, le16, le32, cat, serve, udpServe, cfg, target, analyse, udp, has, hasNot, web, httpServe, httpsServe, run } = require('./standins');

const ok = (body, headers) => ({ status: 200, body: typeof body === 'string' ? body : JSON.stringify(body), headers });
const page = (title) => ok(`<!DOCTYPE html><html><head><title>${title}</title></head><body></body></html>`);
const to = (location) => ({ status: 302, body: '', headers: { Location: location } });
const off = { ...cfg, checkHomeAutomation: false };
const onPort = (port) => new Promise((resolve) => { const s = net.createServer(); s.received = []; s.on('error', () => resolve(null)); s.listen(port, L, () => { closers.push(() => s.close()); resolve(s); }); });
/** A WebSocket server: sends `messages` after the upgrade at `path`, then closes with `close` if given. Answers nothing but upgrades. */
const wsServe = (path, messages, close, html) => serve((s, d) => {
  const h = d.toString('latin1'); if (!/^GET /.test(h)) return false;
  if (!/upgrade: websocket/i.test(h)) { if (html) s.end(`HTTP/1.1 200 OK\r\nContent-Length: ${html.length}\r\nConnection: close\r\n\r\n${html}`); return; } // without a page, as zwave-js-server: the request is never answered
  if (h.split(' ')[1] !== path) { s.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n'); return; }
  s.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${crypto.createHash('sha1').update(`${h.match(/sec-websocket-key: (\S+)/i)[1]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64')}\r\n\r\n`);
  for (const m of messages) s.write(cat(Buffer.from([0x81]), m.length < 126 ? Buffer.from([m.length]) : cat(Buffer.from([126]), u16(m.length)), m));
  if (close) s.write(cat(Buffer.from([0x88, 2]), u16(close)));
});

t('tables: default and common ports, options, hints', () => {
  const def = defaultPortList(DEFAULT_CONFIG); const common = new Set(parsePorts(COMMON_TCP).map((p) => p.port));
  // 49152 and 49154: where a WeMo may move to, but on Windows something else; scanned only when asked for
  for (const p of [...Object.keys(HUB_PORTS).map(Number).filter((x) => ![49152, 49154].includes(x)), 6053, 9999, 55443, 6668, 51826, 21063, 41794, 41797, 5020, 5021]) { assert(def.some((x) => x.port === p && x.transport === 'tcp'), `default ${p}`); assert(common.has(p), `common ${p}`); }
  for (const [p, s] of [[3671, 'knx'], [20002, 'kasa'], [56700, 'lifx'], [38899, 'wiz'], [9522, 'sma'], [8899, 'goodwe']]) { assert(def.some((x) => x.port === p && x.transport === 'udp' && x.service === s), s); assert(COMMON_UDP.includes(p)); }
  for (const [name, m] of Object.entries(modules.REGISTRY).filter(([, x]) => x.home)) {
    assert.equal(typeof modules.load(name).detect, 'function'); assert.equal(typeof modules.load(name).analyze, 'function');
    assert(modules.isEnabled(name, {})); assert(!modules.isEnabled(name, off)); for (const p of m.tcp || []) assert.equal(modules.moduleFor('tcp', p, null, off), null);
  }
  for (const [name, h] of Object.entries(HUBS)) { assert(h.label && typeof h.check === 'function', name); if (name !== 'hue') assert(h.title && h.detail && h.severity, name); }
  assert.equal(parsePorts('3671/knx')[0].transport, 'udp'); assert.equal(parsePorts('9999/kasa')[0].transport, 'tcp');
  // pages: recognised by what they are, and nothing else is
  for (const [title, hub] of [['Hubitat Elevation', 'hubitat'], ['Home Assistant', 'homeassistant'], ['Node-RED : flows', 'nodered'], ['openHAB', 'openhab'], ['Domoticz', 'domoticz'], ['Zigbee2MQTT', 'zigbee2mqtt'], ['Z-Wave JS UI', 'zwavejsui'], ['go2rtc', 'go2rtc'],
    ['Frigate', 'frigate'], ['WLED', 'wled'], ['hue personal wireless lighting', 'hue'], ['Grafana', null], ['Router', null]]) assert.equal(hubOfPage(page(title)), hub, title);
  assert.equal(hubOfPage({ server: 'Tasmota/14.2.0 (ESP8266EX)', body: '' }), 'tasmota'); assert.equal(hubOfPage({}), null);
  assert.deepEqual(readFrames(cat(Buffer.from([0x01, 2]), 'ab', Buffer.from([0x89, 0]), Buffer.from([0x80, 1]), 'c', Buffer.from([0x88, 2]), u16(4401))), { text: 'abc', close: 4401 });
});

t('Hubitat: login security off and on, found by its page or named by a hint', async () => {
  const hubData = { baseModel: { zwaveStatus: 'true', cloudDisconnected: false }, accessToken: 'SECRET-TOKEN', hubId: 'SECRET-ID' };
  const open = await analyse(await httpServe(web({ '/': page('Hubitat Elevation'), '/hub2/hubData': ok(hubData) })), 'http');
  assert.equal(open.service, 'hubitat'); assert.equal(open.grade, 'F'); has(open, /critical: Hubitat hub open without a login/); assert.match(open.banner, /Hubitat Elevation: answers without a login/);
  assert(!/SECRET/.test(JSON.stringify(open)), 'tokens and IDs are not kept');
  const login = { '/': to('/login'), '/login': page('Hubitat Elevation'), '/hub2/hubData': to('/login') };
  const closed = await analyse(await httpServe(web(login)), 'http');
  assert.equal(closed.service, 'hubitat'); hasNot(closed, /without a login/); has(closed, /critical: Hubitat Elevation login over plain HTTP/);
  assert.equal((await analyse(await httpServe(web({ '/hub2/hubData': ok(hubData) })), 'hubitat')).service, 'hubitat');
  const no = await analyse(await httpServe(web({ '/': page('Hubitat Elevation') })), 'http', off); assert.equal(no.service, 'http'); hasNot(no, /Hubitat/);
  const blog = await analyse(await httpServe(web({ '/': ok('<html><title>My blog</title>Today I bought a Hubitat</html>') })), 'http'); assert.equal(blog.service, 'http'); hasNot(blog, /Hubitat/);
});

t('hubs over HTTP: open, with a login, and something else on the port', async () => {
  const cases = {
    homeassistant: [{ '/auth/providers': { status: 400, body: '{"message":"Onboarding not finished","code":"onboarding_required"}' } }, /critical: Home Assistant is not set up/, { '/auth/providers': ok({ providers: [{ name: 'Home Assistant Local', id: null, type: 'homeassistant' }], preselect_remember_me: true }) }, true],
    nodered: [{ '/settings': ok({ httpNodeRoot: '/', version: '4.0.5' }) }, /critical: Node-RED editor open/, { '/settings': { status: 401, body: 'Unauthorized' }, '/auth/login': ok({ type: 'credentials', prompts: [] }) }, true],
    openhab: [{ '/rest/': ok({ version: '8', runtimeInfo: { version: '4.3.1' } }) }, /critical: openHAB items open/, { '/rest/': ok({ version: '8', runtimeInfo: { version: '4.3.1' } }), '/rest/items/encryption_scanner_probe': { status: 401, body: '' } }, false],
    domoticz: [{ '/json.htm': ok({ status: 'OK', title: 'GetAuth', user: '', rights: 2, version: '2024.7' }) }, /critical: Domoticz open/, { '/json.htm': ok({ status: 'OK', title: 'GetAuth', canlogout: true }) }, true],
    homebridge: [{ '/api/auth/settings': ok({ env: { packageVersion: '4.62.0' }, formAuth: false }) }, /critical: Homebridge UI open/, { '/api/auth/settings': ok({ env: {}, formAuth: true }) }, true],
    zwavejsui: [{ '/api/auth-enabled': ok({ success: true, data: false }) }, /critical: Z-Wave JS UI open/, { '/api/auth-enabled': ok({ success: true, data: true }) }, true],
    esphomedashboard: [{ '/devices': ok({ configured: [], importable: [] }) }, /critical: ESPHome dashboard open/, { '/devices': to('./login'), '/login': page('Login - ESPHome') }, true],
    go2rtc: [{ '/api': ok({ version: '1.9.9', revision: 'abc', host: 'x', config_path: '/config/go2rtc.yaml' }) }, /critical: go2rtc API open/, { '/api': { status: 401, body: 'Unauthorized', headers: { 'WWW-Authenticate': 'Basic realm="go2rtc"' } } }, false],
    frigate: [{ '/api/version': ok('0.16.2-4d58206') }, /critical: Frigate open/, { '/api/version': { status: 401, body: '' }, '/login': page('Frigate') }, true],
    homematic: [{ '/': (h, b) => (/system\.listMethods/.test(b) ? ok('<?xml version="1.0"?><methodResponse><params><value>listDevices</value><value>setValue</value></params></methodResponse>') : { status: 400, body: '' }) }, /critical: Homematic XML-RPC open/, null],
    shelly: [{ '/shelly': ok({ id: 'shellyplus1pm-x', mac: 'A0', model: 'SNSW-001P16EU', gen: 2, auth_en: false }) }, /medium: Shelly device without a password/, { '/shelly': ok({ type: 'SHSW-25', mac: 'A0', auth: true }) }, false],
    tasmota: [{ '/cm': ok({ WARNING: 'Enter command cmnd=' }, { Server: 'Tasmota/14.2.0 (ESP8266EX)' }) }, /medium: Tasmota device without a password/, { '/cm': { status: 401, body: '{"WARNING":"Need user=<username>&password=<password>"}' } }, false],
    wled: [{ '/json/info': ok({ ver: '0.15.0', brand: 'WLED', product: 'FOSS' }) }, /medium: WLED takes commands/, null],
  };
  await Promise.all(Object.entries(cases).map(async ([name, [open, finding, closed, login]]) => {
    const r = await analyse(await httpServe(web({ '/': page('x'), ...open }, undefined)), name);
    assert.equal(r.service, name, `${name}: ${r.service} ${r.banner}`); has(r, finding); assert.match(r.banner, /answers without a login|not set up yet/, name); assert.equal(r.grade, { critical: 'F', medium: 'B' }[HUBS[name].severity], name);
    if (closed) {
      const c = await analyse(await httpServe(web({ '/': page('x'), ...closed })), name);
      assert.equal(c.service, name, `${name} with a login`); hasNot(c, finding); assert.match(c.banner, /login required/); (login ? has : hasNot)(c, /critical: .* login over plain HTTP/);
      assert('FCBA'.indexOf(c.grade[0]) >= 'FCBA'.indexOf(r.grade[0]), `${name}: a login does not make the grade worse (${r.grade} open, ${c.grade} with a login)`);
    }
    const other = await analyse(await httpServe(web({ '/': page('x') })), name); assert.equal(other.service, 'http', name); hasNot(other, finding);
    // a server that answers every path alike is none of them
    for (const body of ['{}', '<html><title>App</title></html>']) { const any = await analyse(await httpServe(() => ({ status: 200, body, headers: {} })), name); assert.equal(any.service, 'http', `${name}: ${body}`); }
    const denies = await analyse(await httpServe(() => ({ status: 401, body: '', headers: {} })), name); assert.equal(denies.service, 'http', `${name}: 401 everywhere`);
  }));
  const trusted = await analyse(await httpServe(web({ '/': page('Home Assistant'), '/auth/providers': ok({ providers: [{ type: 'trusted_networks' }, { type: 'homeassistant' }] }) })), 'http'); assert.equal(trusted.service, 'homeassistant'); has(trusted, /high: Home Assistant lets this network in/);
  const hue = await analyse(await httpServe(web({ '/': page('hue personal wireless lighting'), '/api/config': ok({ name: 'Hue', apiversion: '1.65.0', bridgeid: 'SECRET', modelid: 'BSB002', mac: 'SECRET' }) })), 'http'); assert.equal(hue.service, 'hue'); assert.match(hue.banner, /Philips Hue bridge 1\.65\.0$/); assert(!/SECRET/.test(JSON.stringify(hue)));
  assert.match((await analyse(await httpServe(web({ '/api/config': ok({ apiversion: '1.16.0', bridgeid: 'x', modelid: 'deCONZ' }) })), 'hue')).banner, /deCONZ/);
});

t('pages that small devices send compressed are read', async () => {
  const gz = zlib.gzipSync('<!DOCTYPE html><html><title>WLED</title></html>');
  const s = await serve((sock, d) => {
    const path = d.toString('latin1').split(' ')[1]; if (!/^GET/.test(d.toString('latin1'))) return false;
    if (path === '/') sock.end(cat(`HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ${gz.length}\r\n\r\n`, gz)); else { const b = '{"ver":"0.15.0","brand":"WLED"}'; sock.end(`HTTP/1.1 200 OK\r\nContent-Length: ${b.length}\r\n\r\n${b}`); }
  });
  const r = await analyse(s, 'http'); assert.equal(r.service, 'wled'); assert.match(r.banner, /WLED 0\.15\.0/);
});

t('hubs over WebSocket: Z-Wave JS server, Matter server, Zigbee2MQTT', async () => {
  const zw = await analyse(await wsServe('/', ['{"type":"version","driverVersion":"15.0.0","serverVersion":"3.0.0","homeId":3735928559,"minSchemaVersion":0,"maxSchemaVersion":44}']), 'zwavejs');
  assert.equal(zw.service, 'zwavejs'); assert.equal(zw.grade, 'F'); has(zw, /critical: Z-Wave JS server open/); assert.match(zw.banner, /Z-Wave JS server 3\.0\.0/); assert(!/3735928559/.test(JSON.stringify(zw)));
  const m = await analyse(await wsServe('/ws', ['{"fabric_id":1,"compressed_fabric_id":2,"schema_version":11,"sdk_version":"2025.7.0","wifi_credentials_set":true}']), 'matterserver'); assert.equal(m.service, 'matterserver'); has(m, /critical: Matter server open/);
  const z2m = (messages, close) => wsServe('/api', messages, close, page('Zigbee2MQTT').body);
  const open = await analyse(await z2m([`{"payload":{"state":"online"},"topic":"bridge/state"}`]), 'http'); assert.equal(open.service, 'zigbee2mqtt'); assert.equal(open.grade, 'F'); has(open, /critical: Zigbee2MQTT open/);
  const token = await analyse(await z2m([], 4401), 'http'); assert.equal(token.service, 'zigbee2mqtt'); assert.match(token.banner, /login required/); hasNot(token, /Zigbee2MQTT open/);
  const { check } = HUBS.zigbee2mqtt; const { greeting } = require('../src/wsgreeting'); const ask = async (srv) => check(null, (p, enough) => greeting(target(srv.address().port), p, false, enough));
  assert.deepEqual(await ask(await z2m([`{"payload":{"x":"${'y'.repeat(300)}"},"topic":"bridge/state"}`])), { open: true }); assert.deepEqual(await ask(await z2m([], 4401)), { open: false });
  assert.equal(await ask(await z2m(['{"topic":"else"}'], 1000)), null); assert.equal(await ask(await httpServe(web({}))), null);
  const other = await analyse(await wsServe('/', ['{"hello":"world"}']), 'zwavejs'); assert.equal(other.service, 'unknown'); assert.equal(other.grade, null);
});

const varint = (n) => (n < 128 ? Buffer.from([n]) : Buffer.from([(n & 127) | 128, n >> 7]));
const str = (field, s) => cat(Buffer.from([(field << 3) | 2, s.length]), s);
const esphome = ({ noise, password }) => serve((s, d) => {
  if (noise) { if (d[0] !== 1) { s.end(cat(Buffer.from([1]), u16(19), Buffer.from([1]), 'Bad indicator byte')); return; } const body = cat(Buffer.from([1]), 'garage\0', 'AABBCCDDEEFF\0'); s.write(cat(Buffer.from([1]), u16(body.length), body)); return; }
  if (d[0] !== 0) { s.end('\0Bad indicator byte'); return; }
  const send = (type, body) => s.write(cat(Buffer.from([0]), varint(body.length), varint(type), body));
  if (d[2] === 1) send(2, cat(Buffer.from([8, 1, 16, 10]), str(3, 'garage (esphome v2025.2.0)'), str(4, 'garage')));
  else if (d[2] === 9) send(10, cat(password ? Buffer.from([8, 1]) : '', str(2, 'garage'), str(3, 'AA:BB:CC:DD:EE:FF'), str(4, '2025.2.0'), str(6, 'esp32dev')));
});
t('ESPHome: plaintext without and with a password, and encrypted', async () => {
  const open = await analyse(await esphome({}), 'esphome'); assert.equal(open.grade, 'C'); assert.equal(open.encrypted, false); has(open, /high: ESPHome API without encryption/); assert.deepEqual(open.protocolList, ['ESPHome (plaintext)']);
  assert.deepEqual([open.proto.details.name, open.proto.details.version, open.proto.details.model, open.proto.details.password], ['garage', '2025.2.0', 'esp32dev', 'none']); assert.match(open.findings[0].detail, /asks for no login/);
  const pw = await analyse(await esphome({ password: true }), 'esphome'); assert.match(pw.findings[0].detail, /asks for a password/);
  const enc = await analyse(await esphome({ noise: true }), 'esphome'); assert.equal(enc.grade, 'A'); assert.equal(enc.encrypted, true); assert.equal(enc.proto.details.name, 'garage'); assert.deepEqual(enc.findings, []);
  assert(!/CC:?DD/.test(JSON.stringify([open, enc])), 'no hardware address');
  assert.equal((await analyse(await serve((s) => void s.end('HTTP/1.1 400 Bad Request\r\n\r\n')), 'esphome')).service, 'unknown');
});

t('HomeKit: named and not reported as plain HTTP, also without a hint', async () => {
  const hap = { 'Content-Type': 'application/hap+json' }; const acc = { '/': { status: 404, body: '{"status":-70409}', headers: hap }, '/accessories': { status: 470, body: '{"status":-70401}', headers: hap } };
  for (const hint of ['homekit', null]) {
    const r = await analyse(await httpServe(web(acc)), hint); assert.equal(r.service, 'homekit'); assert.equal(r.encrypted, true); assert.equal(r.grade, 'A'); assert.deepEqual(r.findings, []); assert.equal(r.http, undefined);
  }
  const http = await analyse(await httpServe(web({})), null); assert.equal(http.service, 'http'); has(http, /Plain HTTP/); assert(!('bare' in http.http));
});

t('TP-Link: the old protocol with its location, the new discovery', async () => {
  const { scramble, unscramble } = require('../src/home/kasa');
  const kasa = (info) => serve((s, d) => { if (unscramble(d.subarray(4)) !== '{"system":{"get_sysinfo":{}}}') return false; const a = JSON.stringify({ system: { get_sysinfo: info } }); s.write(cat(u32(a.length), scramble(a))); });
  const r = await analyse(await kasa({ model: 'HS110(EU)', sw_ver: '1.2.6', latitude_i: 521234, longitude_i: 49876, deviceId: 'SECRET', alias: 'Lamp' }), 'kasa');
  assert.equal(r.grade, 'B'); has(r, /medium: Kasa device takes commands/); has(r, /tells its location/); assert.equal(r.proto.details.model, 'HS110(EU)'); assert(!/521234|49876|SECRET/.test(JSON.stringify(r)), 'the location is not kept');
  hasNot(await analyse(await kasa({ model: 'HS100', latitude: 0, longitude: 0 }), 'kasa'), /location/);
  const found = await udp('kasa', await udpServe((m) => (m.toString('hex') === '020000010000000000000000463cb5d3' ? cat(Buffer.alloc(16, 2), JSON.stringify({ result: { device_model: 'P110', device_type: 'SMART.TAPOPLUG', device_id: 'SECRET', mgt_encrypt_schm: { encrypt_type: 'KLAP', is_support_https: false, http_port: 80, lv: 2 } }, error_code: 0 })) : null)));
  assert.equal(found.encrypted, true); assert.equal(found.grade, 'A-'); assert.deepEqual(found.protocolList, ['TP-Link KLAP']); assert.equal(found.proto.details.model, 'P110'); assert(!/SECRET/.test(JSON.stringify(found)));
  assert((await udp('kasa', await udpServe(() => Buffer.from('hello there, not a plug'))).then((x) => x.error)));
});

t('Tuya: 3.1 answers readable, 3.3 encrypted; a bad checksum is not Tuya', async () => {
  const { crc32, REQUEST } = require('../src/home/tuya');
  const tuya = (payload, bad) => serve((s, d) => { if (!d.equals(REQUEST)) return false; const b = cat(u32(0x55aa), u32(1), u32(10), u32(12 + payload.length), u32(1), payload); s.write(cat(b, u32(crc32(b) ^ (bad ? 1 : 0)), u32(0xaa55))); });
  const v31 = await analyse(await tuya('json obj data unvalid'), 'tuya'); assert.equal(v31.grade, 'B'); has(v31, /medium: Tuya protocol 3\.1/);
  const v33 = await analyse(await tuya(Buffer.from('3f9a00c1d27be8810a4f6c5d9e112233', 'hex')), 'tuya'); assert.equal(v33.encrypted, true); assert.equal(v33.grade, 'A-');
  assert.equal((await analyse(await tuya('json obj data unvalid', true), 'tuya')).service, 'unknown'); assert.equal((await analyse(await serve(() => false), 'tuya')).service, 'unknown');
});

t('smart lights: LIFX, WiZ, Yeelight', async () => {
  const lifx = await udp('lifx', await udpServe((m) => { if (m.length !== 36 || m.readUInt16LE(32) !== 2) return null; const b = cat(m, Buffer.from([1]), le32(56700)); le16(b.length).copy(b, 0); le16(0x1400).copy(b, 2); le16(3).copy(b, 32); return b; }));
  const wiz = await udp('wiz', await udpServe((m) => (JSON.parse(m).method === 'getSystemConfig' ? Buffer.from('{"method":"getSystemConfig","env":"pro","result":{"mac":"SECRET","homeId":1,"moduleName":"ESP01_SHRGB1C_31","fwVersion":"1.17.1"}}') : null)));
  const yee = await analyse(await serve((s, d) => { const q = JSON.parse(d.toString()); if (q.method !== 'get_prop') return false; s.write('{"id":1,"result":["on"]}\r\n'); }), 'yeelight');
  for (const [r, name] of [[lifx, 'LIFX'], [wiz, 'WiZ'], [yee, 'Yeelight']]) { assert.deepEqual(r.protocolList, [name]); assert.equal(r.grade, 'B', name); has(r, new RegExp(`medium: ${name} light takes commands`)); }
  assert.equal(wiz.proto.details.model, 'ESP01_SHRGB1C_31'); assert(!/SECRET/.test(JSON.stringify(wiz)));
  for (const name of ['lifx', 'wiz', 'knx', 'sma', 'goodwe']) assert((await udp(name, await udpServe((m) => m))).error, `${name}: an echo is no answer`);
});

t('SMA Speedwire: without encryption, and a device that only answers the discovery', async () => {
  const { DISCOVER, WHO } = require('../src/home/sma');
  assert.equal(DISCOVER.toString('hex'), '534d4100000402a0ffffffff0000002000000000', 'as in SMA\'s document'); assert.equal(WHO.length, 58); assert.equal(WHO.readUInt16BE(12), WHO.length - 20);
  // the answer pictured in SMA's "Speedwire Device Discovery", with another address
  const found = Buffer.from('534d4100000402a000000001000200000001' + '0004001000010001' + '0004002000000001' + '00040030c0000201' + '0004004000000000' + '00000000', 'hex');
  const serial = 1234567890; // an answer to WHO: from the device to us, the same packet, the command of an answer
  const plainAnswer = (m) => { const b = Buffer.from(m); m.copy(b, 20, 28, 34); le16(0x0174).copy(b, 28); le32(serial).copy(b, 30); b[42] = 1; return b; };
  const device = ({ discovery, unencrypted }) => udpServe((m) => (m.equals(DISCOVER) ? (discovery ? found : null) : m.equals(WHO) && unencrypted ? plainAnswer(m) : null));
  for (const discovery of [true, false]) {
    const r = await udp('sma', await device({ discovery, unencrypted: true })); assert.equal(r.grade, 'C'); assert.equal(r.encrypted, false); assert.deepEqual(r.protocolList, ['Speedwire']); has(r, /high: SMA device answers Speedwire without encryption/);
    assert(!JSON.stringify(r).includes(String(serial)), 'no serial number');
  }
  const only = await udp('sma', await device({ discovery: true })); assert.equal(only.grade, null); assert.equal(only.proto.encrypted, null); assert.deepEqual(only.findings, []); assert.match(only.note, /encryption is on, or it is a meter/); assert(!/192\.0\.2|c0000201/.test(JSON.stringify(only)));
  for (const a of [{ discovery: true }, { unencrypted: true }]) { const s = await device(a); const p = { ip: L, host: L, port: s.address().port, service: 'sma' }; assert.equal(await udpDetect(p, cfg), 'sma'); assert.equal(await udpDetect(p, off), null); }
  for (const bad of [found.subarray(0, 17), WHO.subarray(0, 44), plainAnswer(WHO).subarray(0, 50)]) assert((await udp('sma', await udpServe(() => bad))).error, 'cut short');
});

t('HEOS: named by its heart beat, with the model of this player only', async () => {
  const line = (command, more) => `${JSON.stringify({ heos: { command, result: 'success', message: '' }, ...more })}\r\n`;
  const heos = (players) => serve((s, d) => {
    if (d.equals(Buffer.from('heos://system/heart_beat\r\n'))) s.write(line('system/heart_beat'));
    else if (d.equals(Buffer.from('heos://player/get_players\r\n'))) s.write(`${JSON.stringify({ heos: { command: 'player/get_players', result: 'success', message: 'command under process' } })}\r\n${line('player/get_players', { payload: players })}`);
    else return false;
  });
  const player = (ip, model) => ({ name: 'Living room SECRET', pid: 123456, model, version: '3.139.175', ip, serial: 'SECRET1' });
  const s = await heos([player('192.0.2.7', 'HEOS 1'), player(L, 'Denon AVR-X3600H')]); const r = await analyse(s, 'heos');
  assert.equal(r.service, 'heos'); assert.equal(r.grade, 'B'); has(r, /medium: HEOS device takes commands from anyone/); assert.deepEqual(r.proto.details, { model: 'Denon AVR-X3600H', firmware: '3.139.175' });
  assert(!/SECRET|123456|192\.0\.2/.test(JSON.stringify(r)), 'no names, ids or other players'); assert(s.received.every((d) => /^heos:\/\/(system\/heart_beat|player\/get_players)\r\n$/.test(d)), 'only the two requests that read');
  assert.equal((await analyse(await heos([]), 'heos')).proto.details.model, null);
  assert((await analyse(await serve((c, d) => void c.write(d)), 'heos')).error, 'an echo is no answer');
});

t('GoodWe: each kind of identification, without the serial number', async () => {
  const { parse, REQUESTS } = require('../src/home/goodwe');
  assert.deepEqual(REQUESTS.map((x) => x.toString('hex')).slice(0, 2), ['aa55c07f0102000241', 'f70388b800213ac1'], 'as in the goodwe library and its tests');
  // answers of real inverters, from the samples of the goodwe library (github.com/marcelblijleven/goodwe)
  const es = Buffer.from('aa557fc001824d3233323347475735303438442d45532331300000000000000000000000000039353034384553553232375730303030333630303431302d30343032352d3233213431302d30323033342d313603104f', 'hex');
  const et = Buffer.from('aa55f703420000177000fe303030303045485530303030303030304757363030302d454820000300030145001000bc30343033342d30332d53313030323034312d31362d533030d99b', 'hex');
  const dt = Buffer.from('aa557f0350000200aa0001353031374b4454543030425730303030475731374b542d445420ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000c000c000d03a300820001000011f6', 'hex');
  const nameless = Buffer.from('aa557fc001824c00020002050000000000000000000000000000000000000000000000000000353630303045534e3030415730303030000000000000000000000000000000000e30323032302d30302d53000508c3', 'hex');
  const inverter = (...answers) => udpServe((m) => answers[REQUESTS.findIndex((x) => x.equals(m))] || null);
  for (const [answers, model, protocols, secret] of [[[es], 'GW5048D-ES', ['GoodWe (AA55)'], /95048ESU/], [[null, et], 'GW6000-EH', ['GoodWe (Modbus RTU)'], /00000EHU/], [[null, null, dt], 'GW17KT-DT', ['GoodWe (Modbus RTU)'], /5017KDTT/], [[nameless, et], 'GW6000-EH', ['GoodWe (AA55)', 'GoodWe (Modbus RTU)'], /5600ESN|00000EHU/]]) {
    const s = await inverter(...answers); const r = await udp('goodwe', s); assert.equal(r.grade, 'C'); assert.equal(r.encrypted, false); assert.deepEqual(r.protocolList, protocols); assert.equal(r.proto.details.model, model); has(r, /high: GoodWe inverter takes commands from anyone/);
    assert(!secret.test(JSON.stringify(r)), 'no serial number'); assert(s.received.every((m) => REQUESTS.some((x) => x.equals(m))), 'nothing but the three requests');
    const p = { ip: L, host: L, port: s.address().port, service: 'goodwe' }; assert.equal(await udpDetect(p, cfg), 'goodwe'); assert.equal(await udpDetect(p, off), null);
  }
  for (const m of [es, et, dt]) { const bad = Buffer.from(m); bad[20] ^= 1; assert.equal(parse(bad), null, 'wrong checksum'); for (let i = 0; i < m.length; i++) assert.equal(parse(m.subarray(0, i)), null, 'cut short'); }
});

t('KNX: without, with and with partly required IP Secure', async () => {
  // the description from xknx's own test: "KNX/IP-Router" with core, device management, tunnelling, routing, remote configuration
  const about = Buffer.from(('06 10 02 04 00 48 36 01 02 00 10 00 00 00 00 08 2d 40 83 4d e0 00 17 0c 00 0a b3 27 4a 32 4b 4e 58 2f 49 50 2d 52 6f 75 74 65 72 00 00 00 00 00 '
    + '00 00 00 00 00 00 00 00 00 00 00 00 0c 02 02 02 03 02 04 02 05 02 07 01').replace(/ /g, ''), 'hex');
  const secure = cat(Buffer.from([0x06, 0x10, 0x02, 0x04, 0, about.length + 2]), about.subarray(6, 60), Buffer.from([14, 2]), about.subarray(62), Buffer.from([9, 1]));
  const gateway = (description, secured) => udpServe((m) => {
    if (m.readUInt16BE(2) === 0x0203) return description;
    if (m.readUInt16BE(2) !== 0x020b || !secured) return null;
    const b = cat(Buffer.from([8, 1, 127, 0, 0, 1, 14, 87]), description.subarray(6), secured.length ? Buffer.from([2 + secured.length * 2, 6, ...secured.flatMap((x) => [x, 1])]) : ''); return cat(Buffer.from([6, 0x10, 2, 0x0c]), u16(6 + b.length), b);
  });
  const plainGw = await udp('knx', await gateway(about)); assert.equal(plainGw.grade, 'C'); has(plainGw, /high: KNX gateway without KNX IP Secure/); assert.equal(plainGw.proto.details.name, 'KNX/IP-Router'); assert.match(plainGw.findings[0].detail, /tunnelling and routing/);
  const all = await udp('knx', await gateway(secure, [4, 5])); assert.equal(all.encrypted, true); assert.equal(all.grade, 'A'); assert.deepEqual(all.protocolList, ['KNX IP Secure']);
  const some = await udp('knx', await gateway(secure, [4])); assert.equal(some.grade, 'C'); assert.match(some.findings[0].detail, /KNX routing without/); assert.equal(some.proto.details.secure, 'tunnelling');
  const none = await udp('knx', await gateway(secure, [])); assert.equal(none.grade, 'C'); assert.equal(none.proto.details.secure, 'supported, not required');
  const silent = await udp('knx', await gateway(secure)); assert.equal(silent.grade, null); assert.match(silent.note, /did not say whether/);
  const s = await gateway(about); assert.equal(await udpDetect({ ip: L, host: L, port: s.address().port, service: 'knx' }, cfg), 'knx'); assert.equal(await udpDetect({ ip: L, host: L, port: s.address().port, service: 'knx' }, off), null);
});

t('on their own ports: devices are found without a hint, and other services there are still recognised', async () => {
  const answerWith = async (port, handler) => { const s = await onPort(port); if (!s) { console.log(`  (port ${port} is in use here: skipped)`); return null; } s.on('connection', (c) => { c.on('error', () => {}); setTimeout(() => c.destroy(), 1500).unref(); c.on('data', (d) => handler(c, d)); }); return s; };
  if (await answerWith(55443, (c, d) => { if (/get_prop/.test(d)) c.write('{"id":1,"result":["off"]}\r\n'); else c.destroy(); })) {
    assert.equal((await new EndpointAnalyzer(target(55443), cfg).run()).service, 'yeelight');
    const p = new Probe('p', { host: L, tcp: '55443', udp: 'none', timeoutMs: 300 }, cfg); await p.run(); assert.equal(p.state.tcp.open[0].service, 'yeelight');
  }
  const http = (c, d) => { if (/^GET/.test(d)) c.end('HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 2\r\n\r\nhi'); else c.destroy(); };
  if (await answerWith(9999, http)) {
    const r = await new EndpointAnalyzer(target(9999), cfg).run(); assert.equal(r.service, 'http'); assert.equal(r.error, undefined);
    const p = new Probe('p', { host: L, tcp: '9999', udp: 'none', timeoutMs: 300 }, cfg); await p.run(); assert.equal(p.state.tcp.open[0].service, 'http');
  }
  if (await answerWith(6668, (c) => c.destroy())) { const r = await new EndpointAnalyzer(target(6668), cfg).run(); assert.equal(r.service, 'unknown'); assert.match(r.note, /possibly a Tuya/); }
});

t('a login that a page builds by script counts once it is confirmed; a confirmed form stays as it is', () => {
  const f = (login, auth) => plain.httpFindings({ status: 200, path: '/', login, auth }).map((x) => `${x.severity}: ${x.title}`);
  assert.deepEqual(f({ kind: 'service', title: 'Home Assistant' }), ['critical: Home Assistant login over plain HTTP', 'medium: Plain HTTP served without redirect to HTTPS']);
});

tTLS('over HTTPS: found by page, port or hint, and counted in the grade', async () => {
  const routes = { '/': page('Hubitat Elevation'), '/hub2/hubData': ok({ baseModel: {} }) };
  for (const [hint, conf, found] of [['https', cfg, true], ['hubitat', cfg, true], ['https', off, false]]) {
    const r = await analyse(await httpsServe(web(routes)), hint, conf); assert.equal(r.tls, true); if (found) { has(r, /critical: Hubitat hub open/); assert.equal(r.grade, 'F'); } else hasNot(r, /Hubitat/);
  }
  const login = await analyse(await httpsServe(web({ '/auth/providers': ok({ providers: [{ type: 'homeassistant' }] }) })), 'homeassistant'); assert.match(login.banner, /Home Assistant: login required/); hasNot(login, /plain HTTP|without a (login|password)/);
});

run();
