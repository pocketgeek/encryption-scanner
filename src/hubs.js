'use strict';
// Home automation hubs and devices with a web interface, in the form of the admin APIs in
// webchecks.js: does it answer without a login? Each is asked one or two things that only show
// what it is and whether a login is needed. Nothing is switched and no credentials are sent.
// Answers can hold tokens, locations and device names: only what is returned here is kept.
//
// An open hub is critical: it hands the home, and often its host, to anyone. (It may not rate
// better than one whose password crosses the network readable, which is critical as well.)
// A single open device is medium, but critical when it opens a garage door or gate. Garage door
// openers, TVs and appliances are in devices.js, in the same form.
// `login: true`: it has a login page of its own, which over plain HTTP sends the password readable.

const { DEVICES, DEVICE_PORTS, DEVICE_PAGES, doorOf, doorFinding, namesIn } = require('./devices');

const json = (r) => { try { const j = JSON.parse(r.body); return j && typeof j === 'object' ? j : {}; } catch { return {}; } };
const text = (v) => (typeof v === 'string' || typeof v === 'number' ? String(v).replace(/[^\x20-\x7e]/g, '').slice(0, 60) : '');
const refused = (r) => r.status === 401 || r.status === 403;
const header = (r, name) => (r.headers?.[name] || [])[0] || '';
/** A refusal alone does not say whose it is: the title of the login page does. */
const titled = async (get, re) => re.test(((await get('/login')).body?.match(/<title[^>]*>([^<]*)/i) || [])[1] || '');

const HUBS = {
  homeassistant: { label: 'Home Assistant', title: 'Home Assistant is not set up yet', severity: 'critical', openBanner: 'not set up yet',
    detail: 'It still waits for its first user: whoever opens the page first becomes the owner, with control of the home and of the machine it runs on. Finish the setup now.',
    async check(get) {
      const r = await get('/auth/providers'); const j = json(r);
      if (r.status === 400 && j.code === 'onboarding_required') return { open: true };
      if (r.status !== 200 || !Array.isArray(j.providers)) return null;
      const types = j.providers.map((p) => text(p?.type)).filter(Boolean);
      return { open: false, login: true, findings: types.includes('trusted_networks') ? [{ severity: 'high', category: 'authentication', title: 'Home Assistant lets this network in without a password',
        detail: 'The "trusted_networks" login is offered to the address the scan came from: anyone there can pick a user and is logged in. Limit it to single addresses, or remove it.' }] : [] };
    } },
  hubitat: { label: 'Hubitat Elevation', title: 'Hubitat hub open without a login', severity: 'critical',
    detail: 'Hub Login Security is switched off, as it is until someone turns it on: anyone who can reach the hub can control every device, locks included, and change its apps, drivers and settings. Switch it on under Settings > Hub Login Security.',
    async check(get) {
      const r = await get('/hub2/hubData');
      if (r.status === 200 && json(r).baseModel) return { open: true };
      return [301, 302, 303, 307].includes(r.status) && /\/login\b/.test(header(r, 'location')) ? { open: false, login: true } : null;
    } },
  nodered: { label: 'Node-RED', title: 'Node-RED editor open without a login', severity: 'critical',
    detail: 'Anyone who can reach the port can change the flows, and a flow can run commands on the host. Set adminAuth in settings.js.',
    async check(get) {
      const s = await get('/settings'); const j = json(s);
      if (s.status === 200 && j.httpNodeRoot !== undefined && j.version) return { version: text(j.version), open: true };
      if (!refused(s)) return null;
      const type = json(await get('/auth/login')).type;
      return type === 'credentials' || type === 'strategy' ? { open: false, login: type === 'credentials' } : null;
    } },
  openhab: { label: 'openHAB', title: 'openHAB items open without a login', severity: 'critical',
    detail: 'The "Implicit User Role" is on, which it is by default: anyone who can reach the port can read the state of every item and send it commands. Switch it off under Settings > API Security.',
    async check(get) {
      const r = await get('/rest/'); const j = json(r);
      if (r.status !== 200 || !j.runtimeInfo) return null;
      const item = await get('/rest/items/encryption_scanner_probe'); // an item that does not exist: "not found" only for those who may ask
      return { version: text(j.runtimeInfo.version), open: item.status === 404 || item.status === 200 ? true : refused(item) ? false : null };
    } },
  domoticz: { label: 'Domoticz', title: 'Domoticz open without a login', severity: 'critical',
    async check(get) {
      const j = json(await get('/json.htm?type=command&param=getauth'));
      if (j.title !== 'GetAuth') return null;
      return { version: text(j.version), open: Number(j.rights) >= 0, login: !(Number(j.rights) >= 0) };
    },
    detail: 'Visitors from this network get in without a login, so anyone there can see the devices, and as administrator control them and change scripts. Set a username and password, and take the network out of the trusted networks.' },
  homebridge: { label: 'Homebridge UI', title: 'Homebridge UI open without a login', severity: 'critical',
    detail: 'Authentication is set to "none": anyone who can reach the port can change the configuration and install plugins, which run as code on the host. Switch authentication on in the UI settings.',
    async check(get) {
      const r = await get('/api/auth/settings'); const j = json(r);
      return r.status === 200 && j.env && typeof j.formAuth === 'boolean' ? { version: text(j.env.packageVersion), open: !j.formAuth, login: j.formAuth } : null;
    } },
  zigbee2mqtt: { label: 'Zigbee2MQTT', title: 'Zigbee2MQTT open without a login', severity: 'critical',
    detail: 'Anyone who can reach the port can control every Zigbee device, let new ones join and change settings. Set frontend.auth_token, or limit the port to Home Assistant.',
    async check(get, greet) {
      const g = await greet('/api', (t) => /"topic":\s*"bridge\/\w+"/.test(t));
      return g?.close === 4401 ? { open: false } : /"topic":\s*"bridge\/\w+"/.test(g?.text || '') ? { open: true } : null;
    } },
  zwavejsui: { label: 'Z-Wave JS UI', title: 'Z-Wave JS UI open without a login', severity: 'critical',
    detail: 'Anyone who can reach the port can control every Z-Wave device, locks included, read the security keys of the network, and run code of their own through the driver functions. Switch authentication on under Settings > General.',
    async check(get) {
      const r = await get('/api/auth-enabled'); const j = json(r);
      return r.status === 200 && j.success === true && typeof j.data === 'boolean' ? { open: !j.data, login: j.data } : null;
    } },
  zwavejs: { label: 'Z-Wave JS server', title: 'Z-Wave JS server open', severity: 'critical', silent: true,
    detail: 'This WebSocket has no login at all: anyone who can reach the port can control every Z-Wave device, locks included, and add or remove devices. Limit the port to Home Assistant.',
    async check(get, greet) {
      const t = (await greet('/', (x) => x.includes('}')))?.text || '';
      return /"type":\s*"version"/.test(t) && /"maxSchemaVersion":/.test(t) ? { version: text((t.match(/"serverVersion":\s*"([^"]+)"/) || [])[1]), open: true } : null;
    } },
  matterserver: { label: 'Matter server', title: 'Matter server open', severity: 'critical', silent: true,
    detail: 'This WebSocket has no login at all: anyone who can reach the port can control every Matter device it manages, and add or remove devices. Limit the port to Home Assistant.',
    async check(get, greet) {
      const t = (await greet('/ws', (x) => x.includes('}')))?.text || '';
      return /"fabric_id":/.test(t) && /"sdk_version":/.test(t) ? { version: text((t.match(/"sdk_version":\s*"([^"]+)"/) || [])[1]), open: true } : null;
    } },
  esphomedashboard: { label: 'ESPHome dashboard', title: 'ESPHome dashboard open without a login', severity: 'critical',
    detail: 'Anyone who can reach the port can read the device configurations with their Wi-Fi passwords and keys, flash devices, and run code on the host through the build. Set a username and password, or reach it only through Home Assistant.',
    async check(get) {
      const r = await get('/devices'); const j = json(r);
      if (r.status === 200 && Array.isArray(j.configured) && Array.isArray(j.importable)) return { open: true };
      return (refused(r) || [302, 303].includes(r.status)) && await titled(get, /ESPHome/i) ? { open: false, login: true } : null;
    } },
  go2rtc: { label: 'go2rtc', title: 'go2rtc API open without a login', severity: 'critical',
    detail: 'Anyone who can reach the port can watch the cameras, read the stream addresses with their passwords, and through "exec" sources run commands on the host. Set api.username and api.password, or listen on 127.0.0.1 only.',
    async check(get) {
      const r = await get('/api'); const j = json(r);
      if (r.status === 200 && j.version && j.host && ('config_path' in j || 'revision' in j)) return { version: text(j.version), open: true };
      return r.status === 401 && /realm="go2rtc"/i.test(header(r, 'www-authenticate')) ? { open: false } : null;
    } },
  frigate: { label: 'Frigate', title: 'Frigate open without a login', severity: 'critical',
    detail: 'This is the port without authentication (5000), meant only for other containers: anyone who can reach it can watch the cameras and recordings and change the configuration. Publish port 8971 instead, which asks for a login.',
    async check(get) {
      const r = await get('/api/version');
      return r.status === 200 && /^"?\d+\.\d+\.\d+[-\w.]*"?\s*$/.test(r.body) ? { version: text(r.body.replace(/"/g, '').trim()), open: true } : refused(r) && await titled(get, /Frigate/i) ? { open: false, login: true } : null;
    } },
  homematic: { label: 'Homematic CCU (XML-RPC)', title: 'Homematic XML-RPC open without a login', severity: 'critical',
    detail: 'Anyone who can reach the port can read and control every Homematic device, locks included. Switch on authentication and limit the firewall of the CCU to the hosts that need the interface.',
    async check(get) {
      const r = await get('/', { type: 'text/xml', body: '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>' });
      if (r.status === 200 && /<methodResponse>/.test(r.body) && /\blistDevices\b/.test(r.body) && /\bsetValue\b/.test(r.body)) return { open: true };
      return null;
    } },
  hue: { label: 'Philips Hue bridge',
    async check(get) { // the short configuration, which the bridge shows to anyone; everything else needs a key
      const j = json(await get('/api/config'));
      return j.bridgeid && j.modelid ? { version: text(j.apiversion), open: null, label: /deconz/i.test(j.modelid) ? 'deCONZ Zigbee gateway' : undefined } : null;
    } },
  shelly: { label: 'Shelly', title: 'Shelly device without a password', severity: 'medium',
    detail: 'Anyone who can reach the device can switch it, change its settings and replace its firmware. Set a password in its web interface.',
    async check(get) {
      const j = json(await get('/shelly')); const auth = j.auth_en ?? j.auth;
      if (!j.mac || typeof auth !== 'boolean') return null;
      // what it switches, by the names in its settings, which an open one shows to anyone
      const door = auth ? null : doorOf([j.name, ...namesIn(await get(j.gen >= 2 ? '/rpc/Shelly.GetConfig' : '/settings'))]);
      return { version: text(j.model || j.type), open: !auth, finding: door && doorFinding('Shelly', door, 'Set a password in its web interface now.') };
    } },
  tasmota: { label: 'Tasmota', title: 'Tasmota device without a password', severity: 'medium',
    detail: 'Anyone who can reach the device can switch it, change its settings, read its MQTT login from a backup and replace its firmware. Set a password (WebPassword).',
    async check(get) { // no command: answered by a hint to give one, or by a request for the login
      const r = await get('/cm'); const ok = 'WARNING' in json(r);
      if (!ok) return null;
      const door = r.status === 200 ? doorOf(namesIn(await get('/cm?cmnd=Status'))) : null; // "Status" only shows the state, with the names
      return { version: text((header(r, 'server').match(/^Tasmota\/(\S+)/) || [])[1]), open: r.status === 200 ? true : r.status === 401 ? false : null, finding: door && doorFinding('Tasmota', door, 'Set a password (WebPassword) now.') };
    } },
  wled: { label: 'WLED', title: 'WLED takes commands from anyone', severity: 'medium',
    detail: 'WLED has no login for its controls: anyone who can reach it can switch the lights. Set a settings PIN, which protects the configuration and updates, and keep it on a network of its own.',
    async check(get) {
      const j = json(await get('/json/info'));
      return /wled/i.test(`${j.brand} ${j.product}`) && j.ver ? { version: text(j.ver), open: true } : null;
    } },
};

// Ports that are mostly a hub's own: it is asked there whatever the page looks like
const HUB_PORTS = { 8123: 'homeassistant', 1880: 'nodered', 8581: 'homebridge', 8091: 'zwavejsui', 3000: 'zwavejs', 5580: 'matterserver', 6052: 'esphomedashboard',
  1984: 'go2rtc', 8971: 'frigate', 2001: 'homematic', 2010: 'homematic', 42001: 'homematic', 42010: 'homematic' };

// Elsewhere (80, 443, 8080 ...) only what the page that was fetched anyway looks like is asked
const PAGES = [['homeassistant', /<title>\s*Home Assistant/i], ['hubitat', /hubitat/i], ['nodered', /<title>\s*Node-RED/i], ['openhab', /<title>\s*openHAB/i], ['domoticz', /<title>\s*Domoticz/i],
  ['homebridge', /<title>\s*Homebridge/i], ['zigbee2mqtt', /<title>\s*Zigbee2MQTT/i], ['zwavejsui', /<title>\s*Z-?Wave ?JS UI/i], ['esphomedashboard', /<title>[^<]*ESPHome/i], ['go2rtc', /<title>\s*go2rtc/i],
  ['frigate', /<title>\s*Frigate/i], ['wled', /<title>\s*WLED/i], ['hue', /<title>[^<]*(hue personal wireless|philips hue|phoscon)/i], ['shelly', /\bshelly/i]];
const SERVERS = [['tasmota', /^Tasmota\//i], ['shelly', /^Shelly/i]];

Object.assign(HUBS, DEVICES); Object.assign(HUB_PORTS, DEVICE_PORTS); PAGES.push(...DEVICE_PAGES);

/** Which of them a page could be, by its content and Server header; null for other pages. */
function hubOfPage({ server, body }) {
  const start = (body || '').slice(0, 65536);
  return (SERVERS.find(([, re]) => re.test(server || '')) || PAGES.find(([, re]) => re.test(start)) || [])[0] || null;
}

module.exports = { HUBS, HUB_PORTS, hubOfPage };
