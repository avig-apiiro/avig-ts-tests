const tls = require('tls');

function createContext() {
  return tls.createSecureContext({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ciphers: 'ECDHE-RSA-CHACHA20-POLY1305' });
}

module.exports = createContext;
