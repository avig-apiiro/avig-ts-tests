const tls = require('tls');

const defaultContext = tls.createSecureContext({ ecdhCurve: 'secp384r1' });

function createContext() {
  return tls.createSecureContext({ ecdhCurve: 'X25519' });
}

module.exports = { defaultContext, createContext };
