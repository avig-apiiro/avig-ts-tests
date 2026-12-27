const https = require('https');

function fetchPage(url) {
  return https.get(url, { ciphers: 'TLS_AES_256_GCM_SHA384' });
}

module.exports = fetchPage;
