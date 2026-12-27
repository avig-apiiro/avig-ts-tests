const tls = require('tls');

function createServer() {
  return new tls.Server({ sigalgs: 'ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384' });
}

module.exports = createServer;
