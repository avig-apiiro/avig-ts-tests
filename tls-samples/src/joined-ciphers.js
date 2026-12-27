const https = require('https');

function createServer(handler) {
  return https.createServer({ ciphers: ['TLS_AES_128_GCM_SHA256', 'ECDHE-RSA-AES256-GCM-SHA384'].join(':') }, handler);
}

module.exports = createServer;
