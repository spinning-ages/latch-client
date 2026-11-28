'use strict';
const net = require('net');

async function waitForPort(port, alive, timeout = 10000) {
  const deadline = Date.now() + timeout;
  while (alive() && Date.now() < deadline) {
    const ready = await new Promise(resolve => {
      const socket = net.connect({ host: '127.0.0.1', port });
      const done = value => { socket.destroy(); resolve(value); };
      socket.setTimeout(250, () => done(false));
      socket.once('connect', () => done(true));
      socket.once('error', () => done(false));
    });
    if (ready) return;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error('The connection engine did not open its local proxy port.');
}

async function portAvailable(port) {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.unref();
    server.once('error', () => resolve(false));
    server.listen({ host: '127.0.0.1', port }, () => {
      server.close(() => resolve(true));
    });
  });
}

async function stopProcess(proc) {
  if (!proc || !proc.pid || proc.exitCode !== null || proc.signalCode !== null) return;
  await new Promise((resolve, reject) => {
    const deadline = setTimeout(() => reject(new Error('The connection engine did not stop in time.')), 6000);
    const timer = setTimeout(() => { proc.kill('SIGKILL'); }, 3000);
    proc.once('exit', () => { clearTimeout(timer); clearTimeout(deadline); resolve(); });
    proc.kill();
  });
}
module.exports = { waitForPort, stopProcess, portAvailable };
