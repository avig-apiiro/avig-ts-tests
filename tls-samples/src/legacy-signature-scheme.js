const tls = require('tls');

function connect(host) {
  const options = { host, port: 443, sigalgs: 'RSA+SHA256' };
  return tls.connect(options);
}

module.exports = connect;
