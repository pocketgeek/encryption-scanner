'use strict';
// Ports the scanner connects to but sends nothing to, because the bytes of a wrong guess do harm
// there: printers print whatever arrives on their raw ports, and controllers of machines and
// buildings can fault on protocols they do not know. Such a port is reported as open, with the
// reason. A service hint (9100/http, 20000/https) says what is really there and lifts it.
const INDUSTRIAL_SERVICES = new Set(['modbus', 'modbus-tls', 's7', 'opcua', 'bacnet']);
const PRINTER = (port) => port >= 9100 && port <= 9107;

// Industrial and building control. Those without a check of their own are left alone even with the option on.
const INDUSTRIAL_TCP = { 102: 'Siemens S7', 502: 'Modbus', 789: 'Red Lion Crimson', 802: 'Modbus Security', 1502: 'Modbus of solar inverters', 6607: 'Modbus of solar inverters', 1911: 'Niagara Fox', 2404: 'IEC 60870-5-104', 4840: 'OPC UA', 9600: 'OMRON FINS', 20000: 'DNP3', 44818: 'EtherNet/IP', 47808: 'BACnet' };
const INDUSTRIAL_UDP = { 1502: 'TriStation (Triconex safety controllers)', 9600: 'OMRON FINS', 20000: 'DNP3', 44818: 'EtherNet/IP', 47808: 'BACnet' };
const CHECKED = { tcp: new Set([102, 502, 802, 1502, 4840, 6607]), udp: new Set([47808]) };

// Added to the ports of every scan while the option is on
const INDUSTRIAL_PORTS = [
  ...[...CHECKED.tcp].map((port) => ({ port, transport: 'tcp', service: null })),
  { port: 47808, transport: 'udp', service: 'bacnet' },
];

/** Why nothing may be sent to this port, or null when it may be probed. */
function holdBack(transport, port, hint, cfg = {}) {
  const on = cfg.checkIndustrial === true;
  if (hint) return INDUSTRIAL_SERVICES.has(hint) && !on ? 'Nothing was sent: industrial and building protocols are switched off in the configuration' : null;
  if (transport === 'tcp' && PRINTER(port)) return `Nothing was sent: printers print whatever arrives on this port. If it is not a printer, name the service, e.g. ${port}/http`;
  const name = (transport === 'udp' ? INDUSTRIAL_UDP : INDUSTRIAL_TCP)[port];
  if (!name || (on && CHECKED[transport]?.has(port))) return null;
  return `Nothing was sent: ${name}, an industrial protocol, usually has this port, and ${on ? 'there is no check for it' : 'checks of those are switched off in the configuration'}. If it is something else, name the service, e.g. ${port}${transport === 'udp' ? '/udp/dtls' : '/https'}`;
}

module.exports = { holdBack, INDUSTRIAL_SERVICES, INDUSTRIAL_PORTS };
