'use strict';
// Devices around the house that answer over HTTP, HTTPS or WebSocket, in the form of the hubs in
// hubs.js: garage door openers, TVs and streaming boxes, kitchen and climate appliances. Each is
// asked what it is and whether it wants a login. Nothing is switched, opened or paired, and no
// login is tried. Their answers hold serial numbers, names, Wi-Fi names and sometimes the access
// token itself: only what is returned here is kept.
//
// What anyone can control is medium; high when it heats, as it can be switched on with nobody
// there; critical when it opens a garage door, gate or lock.

const json = (r) => { try { const j = JSON.parse(r.body); return j && typeof j === 'object' ? j : {}; } catch { return {}; } };
const text = (v) => (typeof v === 'string' || typeof v === 'number' ? String(v).replace(/[^\x20-\x7e]/g, '').trim().slice(0, 60) : '');
const join = (...parts) => parts.filter(Boolean).join(', ');
const served = (r) => r.status === 200;
const refused = (r) => r.status === 401 || r.status === 403;
const tag = (r, name) => text(((r.body || '').match(new RegExp(`<${name}>\\s*([^<]*)`, 'i')) || [])[1]);

/**
 * Does a device that only says "relay" open a door? By the names its owner gave it, as Shelly and
 * Tasmota know no kinds of devices: 'garage door', 'gate' or null. The names are not kept.
 */
function doorOf(names) {
  for (const n of names.filter((x) => typeof x === 'string')) {
    if (/light|lamp|licht|led\b|lumi|sensor|camera|bell|contact/i.test(n)) continue;
    if (/garage[ _-]?(door|gate|opener)|garagentor|garagedeur|garageport|porte[ _-]de[ _-]garage|puerta[ _-](de[l]?[ _-])?garaje/i.test(n)) return 'garage door';
    if (/(^|[ _-])(gate|hoftor|einfahrtstor|portail|cancello)([ _-]?(opener|control|motor|relay|\d))?$/i.test(n.trim())) return 'gate';
  }
  return null;
}
/** The finding for an open device that opens a door, in place of its usual one. */
const doorFinding = (label, door, fix) => ({ severity: 'critical', title: `${label} opens a ${door} for anyone`,
  detail: `The device has no login, and by the name its owner gave it, it controls a ${door}: anyone who can reach it can open it. ${fix}` });
const namesIn = (r) => [...(r.body || '').matchAll(/"(?:\w*name|\w*FriendlyName)"\s*:\s*(\[[^\]]*\]|"[^"]*")/gi)].flatMap((m) => [...m[1].matchAll(/"([^"]*)"/g)].map((x) => x[1]));

// WeMo kinds that are more than a switch; the first four heat
const WEMO = { crockpot: 'Crock-Pot slow cooker', coffeemaker: 'Mr. Coffee coffee maker', heatera: 'heater', heaterb: 'heater', humidifier: 'humidifier', airpurifier: 'air purifier',
  lightswitch: 'light switch', dimmer: 'dimmer', insight: 'Insight plug', bridge: 'Link bridge', controllee: 'plug', maker: 'Maker relay', outdoor: 'outdoor plug' };

const DEVICES = {
  // Garage door openers
  myq: { label: 'Chamberlain MyQ garage door opener', title: 'MyQ opener shows its Wi-Fi name and serial number to anyone', severity: 'low', openBanner: 'status page open to anyone',
    detail: 'The status page gives the serial number, the MAC address, the name of the Wi-Fi network and the firmware version to anyone who can reach it. It has no control of the door, which runs through the maker\'s cloud. Keep the opener on a network of its own.',
    async check(get) {
      const j = json(await get('/'));
      if (!('MyQ Serial Number' in j) || !/chamberlain|liftmaster|myqdevice/i.test(`${j.Manufacturer} ${j.Brand} ${j.Environment}`)) return null;
      return { version: join(text(j['Model Number']), j['Firmware Revision'] && `firmware ${text(j['Firmware Revision'])}`), open: !!(text(j['MyQ Serial Number']) || text(j.SSID)) };
    } },
  opengarage: { label: 'OpenGarage', title: 'OpenGarage tells anyone whether the door is open', severity: 'medium', openBanner: 'door state open to anyone',
    detail: 'The state of the door, and whether a car is there, are given without a login: they tell a burglar when to come. OpenGarage has no setting for this, so let only trusted devices reach it.',
    async check(get, greet, tls) {
      const j = json(await get('/jc')); // controller state; opening needs /cc with the device key
      if (typeof j.door !== 'number' || typeof j.dist !== 'number' || typeof j.fwv !== 'number') return null;
      const weak = json(await get('/jo')).key_weak === 1;
      return { version: String(j.fwv).split('').join('.'), open: true, findings: [
        ...(tls ? [] : [{ severity: 'critical', category: 'plaintext', title: 'OpenGarage device key over plain HTTP',
          detail: 'The device key is all it takes to open the door, and every command sends it readable over HTTP. Anyone who can read the network can open the garage. Use the ESPHome or HomeKit firmware of OpenGarage, which encrypt, or keep it on a trusted network.' }]),
        ...(weak ? [{ severity: 'high', category: 'authentication', title: 'OpenGarage device key is weak',
          detail: 'The device itself reports that its key would not be accepted as a new one, as it has fewer than 10 characters. The factory key is one of those. It was not tried. Set a long key of your own.' }] : [])] };
    } },
  ismartgate: { label: 'iSmartGate / GogoGate garage door opener', title: 'iSmartGate API open without a login', severity: 'critical',
    detail: 'The API described its doors to a request without a login, so it probably opens them too. Update the firmware, which had flaws that let anyone in before, and keep the opener on a network of its own.',
    async check(get) {
      const page = await get('/'); const name = (`${(page.body || '').slice(0, 65536)}`.match(/ismartgate|gogogate\s*2?/i) || [])[0];
      if (!name) return null;
      const r = await get('/api.php'); // without the encrypted login it wants
      return { label: /ismart/i.test(name) ? 'iSmartGate garage door opener' : 'GogoGate garage door opener', open: /<door1>/i.test(r.body || '') ? true : /<errorcode>/i.test(r.body || '') || refused(r) ? false : null };
    } },

  // Bridges, plugs and appliances
  bond: { label: 'Bond Bridge', title: 'Bond Bridge gives its access token to anyone', severity: 'high', openBanner: 'access token open to anyone',
    detail: 'The bridge handed out the token that controls everything on it: fans, shades and fireplaces. It does so for ten minutes after it is switched on. Scan again later; if it still does, lock it in the app.',
    async check(get, greet, tls) {
      const v = json(await get('/v2/sys/version'));
      if (!v.bondid || !v.fw_ver) return null;
      const k = json(await get('/v2/token'));
      return { label: v.model && !/^BD-/.test(v.model) ? 'Smart by Bond device' : 'Bond Bridge', version: text(v.fw_ver), open: typeof k.token === 'string' && k.token ? true : k.locked === 1 ? false : null, findings: tls ? [] : [{ severity: 'medium', category: 'plaintext', title: 'Bond Bridge token readable on the network',
        detail: 'Programs on the network, such as Home Assistant, send the token of the bridge readable over HTTP with every command. Whoever reads it can control the fans, shades and fireplaces on it. The bridge has no HTTPS, so keep it on a trusted network.' }] };
    } },
  wemo: { label: 'Belkin WeMo', title: 'WeMo takes commands from anyone', severity: 'medium', openBanner: 'no login',
    detail: 'WeMo has neither a login nor encryption on the network: anyone who can reach it can switch it. Belkin ended its support in January 2026. Keep it on a network of its own.',
    async check(get) {
      const r = await get('/setup.xml'); const kind = ((r.body || '').match(/urn:Belkin:device:(\w+)/i) || [])[1]?.toLowerCase();
      if (!served(r) || !kind) return null;
      const what = WEMO[kind]; const heats = /^(crockpot|coffeemaker|heater[ab])$/.test(kind);
      return { label: `Belkin WeMo${what ? ` ${what}` : ''}`, version: tag(r, 'firmwareVersion'), open: true, finding: heats ? { severity: 'high', title: `Anyone can switch on the WeMo ${what}`,
        detail: 'WeMo has neither a login nor encryption on the network: anyone who can reach this appliance can make it heat, also with nobody there. Belkin ended its support in January 2026. Unplug it when it is not used, and keep it on a network of its own.' } : null };
    } },
  venstar: { label: 'Venstar thermostat', title: 'Venstar thermostat takes commands from anyone', severity: 'medium',
    detail: 'The local API answers without a login, so anyone who can reach it can change the heating and cooling. Set a user name and password for it in the thermostat\'s menu, or switch the local API off.',
    async check(get) {
      const j = json(await get('/')); if (typeof j.api_ver !== 'number' || !/^(residential|commercial)$/.test(j.type)) return null;
      const r = await get('/query/info');
      return { version: join(text(j.model), text(j.firmware)), open: served(r) && 'mode' in json(r) ? true : refused(r) ? false : null };
    } },
  daikin: { label: 'Daikin air conditioner', title: 'Daikin air conditioner takes commands from anyone', severity: 'medium',
    detail: 'The Wi-Fi adapter has neither a login nor encryption: anyone who can reach it can switch the unit and change its settings. Keep it on a network of its own.',
    async check(get) { // the answer also holds the name, and the login for the cloud if one was set: not kept
      const r = await get('/common/basic_info'); if (!/^ret=OK,type=aircon\b/.test(r.body || '')) return null;
      const c = await get('/aircon/get_control_info');
      return { version: text(((r.body.match(/,ver=([\d_]+)/) || [])[1] || '').replace(/_/g, '.')), open: /^ret=OK\b/.test(c.body || '') ? true : null };
    } },

  // TVs and streaming
  roku: { label: 'Roku', title: 'Roku takes remote control commands from anyone', severity: 'medium',
    detail: 'Anyone who can reach the port can press any key of the remote control and start apps. Set "Control by mobile apps" to "Limited" or "Disabled" (Settings, System, Advanced system settings).',
    async check(get) {
      const r = await get('/query/device-info'); if (!served(r) || !/<device-info>/i.test(r.body) || !/<software-version>/i.test(r.body)) return null;
      const app = await get('/query/active-app'); // refused when limited
      const maker = tag(r, 'vendor-name');
      return { label: tag(r, 'is-tv') === 'true' ? `${maker && maker !== 'Roku' ? `${maker} ` : ''}Roku TV` : 'Roku', version: join(tag(r, 'model-name'), tag(r, 'software-version')), open: served(app) && /<active-app/i.test(app.body) ? true : refused(app) ? false : null };
    } },
  samsungtv: { label: 'Samsung TV', title: 'Samsung TV takes a remote control without a token', severity: 'medium', openBanner: 'no token needed',
    detail: 'The TV says that it gives no token to remote controls, so it cannot tell for sure which ones were accepted. At most it asks on the screen. Set "Access Notification" in the Device Connection Manager to ask every time, or keep the TV on a network of its own.',
    async check(get) {
      const j = json(await get('/api/v2/')); const d = j.device && typeof j.device === 'object' ? j.device : {};
      if (!/samsung/i.test(`${d.type} ${j.type}`) || !d.modelName) return null;
      return { version: text(d.modelName), open: String(d.TokenAuthSupport) !== 'true' };
    } },
  webostv: { label: 'LG webOS TV', title: 'LG TV open without pairing', severity: 'medium',
    detail: 'The TV takes commands without pairing.',
    async check(get, greet, tls) { // its answer to a hello comes before the pairing, which would show on the screen
      const r = await greet('/', (t) => t.includes('}'), '{"id":"hello","type":"hello","payload":{}}'); const j = json({ body: r?.text }); const p = j.payload && typeof j.payload === 'object' ? j.payload : {};
      if (j.type !== 'hello' || !/webos/i.test(p.deviceOS)) return null;
      return { version: text(p.deviceOSReleaseVersion || p.deviceOSVersion), open: false, findings: tls ? [] : [{ severity: 'medium', category: 'plaintext', title: 'LG TV remote control without encryption',
        detail: 'Remote controls have to be accepted on the screen, but on this port they send their key readable: whoever reads it can control the TV. Use apps that connect to the encrypted port (3001), and keep the TV on a network of its own.' }] };
    } },
  philipstv: { label: 'Philips TV', title: 'Philips TV takes commands from anyone', severity: 'medium',
    detail: 'The JointSpace interface of this TV has no pairing: anyone who can reach it can use it as a remote control and see what is watched. Keep the TV on a network of its own.',
    async check(get) {
      for (const v of [6, 5, 1]) {
        const j = json(await get(`/${v}/system`)); if (typeof j.menulanguage !== 'string' && !(j.api_version?.Major && j.featuring)) continue;
        const pairing = j.featuring?.systemfeatures?.pairing_type;
        return { version: join(text(j.model), `API ${text(j.api_version?.Major) || v}`), open: !pairing || pairing === 'none' };
      }
      return null;
    } },
  viziotv: { label: 'Vizio SmartCast', title: 'Vizio device takes commands without pairing', severity: 'medium',
    detail: 'It answers without the token that pairing gives, as Vizio sound bars do: anyone who can reach it can control it. Keep it on a network of its own.',
    async check(get) {
      const result = (j) => String(j.STATUS?.RESULT || '').toLowerCase();
      const i = json(await get('/state/device/deviceinfo')); const d = i.ITEMS?.[0]?.VALUE;
      if (result(i) !== 'success' || !d || typeof d !== 'object') return null;
      const p = json(await get('/state/device/power_mode'));
      return { version: join(text(d.MODEL_NAME), text(d.SYSTEM_INFO?.VERSION)), open: result(p) === 'success' ? true : result(p) ? false : null };
    } },
  panasonictv: { label: 'Panasonic Viera TV', title: 'Panasonic TV takes commands from anyone', severity: 'medium',
    detail: 'This model has no pairing: anyone who can reach the port can use it as a remote control. Switch "TV Remote App Settings" off if nothing uses it, or keep the TV on a network of its own.',
    async check(get) {
      const r = await get('/nrc/sdd_0.xml'); if (!served(r) || !/X_SendKey/.test(r.body)) return null;
      return { version: tag(await get('/nrc/ddd.xml'), 'modelNumber'), open: !/X_GetEncryptSessionId/.test(r.body) };
    } },
  cast: { label: 'Google Cast', title: 'Google Cast plays what anyone sends it', severity: 'medium', openBanner: 'no login',
    detail: 'TVs, speakers and streaming boxes with Google Cast have no login on the network, by design: anyone who can reach this one can play things on it, and read its name and MAC address. Keep it on a network that guests and strangers do not use.',
    async check(get) {
      const j = json(await get('/setup/eureka_info')); if (!j.cast_build_revision && !(j.build_version && 'setup_state' in j)) return null;
      return { version: text(String(j.cast_build_revision || j.build_version).split('.').slice(0, 2).join('.')), open: true };
    } },
};

// Ports that are mostly these devices' own
const DEVICE_PORTS = { 8060: 'roku', 8001: 'samsungtv', 8002: 'samsungtv', 3001: 'webostv', 1925: 'philipstv', 1926: 'philipstv', 7345: 'viziotv', 9000: 'viziotv', 55000: 'panasonictv', 8008: 'cast',
  49152: 'wemo', 49153: 'wemo', 49154: 'wemo' };

// Elsewhere (80, 3000 ...): what their start page looks like
const DEVICE_PAGES = [['myq', /"MyQ Serial Number"/], ['opengarage', /OpenGarage/], ['ismartgate', /ismartgate|gogogate/i], ['bond', /\bBOND-Token\b/], ['venstar', /^\s*\{\s*"api_ver"\s*:/],
  ['webostv', /^\s*Hello world\s*$/i], ['daikin', /^ret=/]];

module.exports = { DEVICES, DEVICE_PORTS, DEVICE_PAGES, doorOf, doorFinding, namesIn };
