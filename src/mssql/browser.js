'use strict';
// SQL Server Browser (MC-SQLR, UDP 1434): lists a host's SQL Server instances and the TCP port
// of each. Named instances get a dynamic port, so a scan of 1433 alone misses them; the
// scanner goes on to analyse the ports listed here.
const { udpExchange } = require('../udp');

const REQUEST = Buffer.from([0x03]); // CLNT_UCAST_EX: list all instances
const isReply = (m) => m.length >= 3 && m[0] === 0x05 && m.readUInt16LE(1) <= m.length - 3;

/** "ServerName;SQL01;InstanceName;PROD;IsClustered;No;Version;15.0.2000.5;tcp;50123;np;...;;" per instance */
function parseInstances(reply) {
  const text = reply.subarray(3, 3 + reply.readUInt16LE(1)).toString('latin1').replace(/[^\x20-\x7e]/g, '');
  return text.split(';;').filter(Boolean).map((part) => {
    const f = part.split(';'); const v = {};
    for (let i = 0; i + 1 < f.length; i += 2) v[f[i].toLowerCase()] = f[i + 1];
    const port = Number(v.tcp);
    return { server: v.servername || null, instance: v.instancename || null, version: v.version || null, clustered: /^yes$/i.test(v.isclustered || ''),
      tcpPort: Number.isInteger(port) && port > 0 && port < 65536 ? port : null, namedPipe: v.np || null };
  }).filter((x) => x.instance);
}

const ask = (target) => udpExchange(target, target.port, REQUEST, isReply, { tries: 2 });

async function detect(target) { const r = await ask(target); return !!r.data && parseInstances(r.data).length > 0; }

async function analyze(target) {
  const res = { service: 'sqlbrowser', encrypted: false, protocolList: [], details: {}, findings: [], probes: 1 };
  const r = await ask(target);
  const instances = r.data ? parseInstances(r.data) : [];
  if (!instances.length) { res.error = r.closed ? 'port closed' : r.error || 'no answer'; return res; }
  res.protocolList = ['SQL Browser'];
  res.details = { instances };
  res.findings.push({ severity: 'low', category: 'exposure', title: 'SQL Server Browser lists instances to anyone',
    detail: `${instances.map((x) => `${x.instance}${x.tcpPort ? ` on TCP ${x.tcpPort}` : ' (no TCP port)'}${x.version ? `, version ${x.version}` : ''}`).join('; ')}. The service needs no login, and reachable from the internet it is also abused for amplification attacks. Give the instances fixed ports, then stop the service or limit it to the hosts that need it.` });
  return res;
}

module.exports = { detect, analyze, parseInstances };
