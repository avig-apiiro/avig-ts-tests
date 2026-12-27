const net = require('net');
const tls = require('tls');

function wrapSocket() {
  return new tls.TLSSocket(new net.Socket(), { ecdhCurve: 'secp521r1' });
}

module.exports = wrapSocket;
