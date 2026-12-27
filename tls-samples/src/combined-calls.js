const tls = require('tls');

function connect(host) {
  const secureContext = tls.createSecureContext({ ciphers: 'TLS_AES_128_GCM_SHA256' });
  return tls.connect({ host, port: 443, secureContext, ciphers: 'TLS_AES_256_GCM_SHA384' });
}

module.exports = connect;
