const tls = require('tls');

const CIPHERS = 'TLS_AES_128_GCM_SHA256';

function createContexts() {
  return [
    tls.createSecureContext({ ciphers: CIPHERS, ecdhCurve: 'auto' }),
    tls.createSecureContext({ ciphers: tls.DEFAULT_CIPHERS }),
  ];
}

module.exports = createContexts;
