const tls = require('tls');

function createContext() {
  return tls.createSecureContext({ ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:HIGH:!aNULL' });
}

module.exports = createContext;
