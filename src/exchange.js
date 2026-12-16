'use strict';
// Small TCP request/response helpers shared by the protocol probes.
const { connect, IO } = require('./tls/conn');

/** Run `fn(io)` on a new connection, which is always closed afterwards; null when anything fails. */
async function dialog(target, fn) {
  let io;
  try {
    const sock = await connect(target.ip || target.host, target.port, target.connectTimeout || 5000, target.connectRetries ?? 0, target.stats);
    io = new IO(sock, target.readTimeout || 6000);
    return await fn(io);
  } catch { return null; } finally { if (io) io.close(); }
}

/** One request on a new connection; resolves to what came back (empty when nothing did). */
async function exchange(target, request, complete, timeout = 4000) {
  const data = await dialog(target, async (io) => {
    io.write(request);
    return (await io.read(complete, Math.min(timeout, target.readTimeout || 6000))).data;
  });
  return data || Buffer.alloc(0);
}

const u32s = (values) => { const b = Buffer.alloc(values.length * 4); values.forEach((v, i) => b.writeUInt32BE(v >>> 0, i * 4)); return b; };

module.exports = { dialog, exchange, u32s };
