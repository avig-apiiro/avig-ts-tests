const tls = require('tls');

function createServer() {
  return tls.createServer({ ecdhCurve: 'X25519MLKEM768' });
}

function connect(host) {
  return tls.connect({ host, port: 443, ecdhCurve: 'secp384r1' });
}

module.exports = { createServer, connect };
