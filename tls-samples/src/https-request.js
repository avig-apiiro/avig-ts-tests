const https = require('https');

function send(host) {
  return https.request({ host, ciphers: 'TLS_CHACHA20_POLY1305_SHA256', ecdhCurve: 'X25519' });
}

module.exports = send;
