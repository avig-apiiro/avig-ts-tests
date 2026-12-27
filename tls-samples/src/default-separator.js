const tls = require('tls');

function createContext() {
  return tls.createSecureContext({ ciphers: ['ECDHE-RSA-AES128-GCM-SHA256', 'ECDHE-RSA-AES256-GCM-SHA384'].join() });
}

module.exports = createContext;
