'use strict';

const { generateKeyPair, sign, verify } = require('node:crypto');
const crypto = require('crypto');
const browserCrypto = require('crypto-browserify');
const { KJUR } = require('jsrsasign');

const message = 'synthetic sample payload';

function dsaWithNodeCryptoRequire(callback) {
  generateKeyPair('dsa', { modulusLength: 2048, divisorLength: 256 }, (error, publicKey, privateKey) => {
    if (error) {
      callback(error);
      return;
    }
    const data = Buffer.from(message, 'utf8');
    const signature = sign('sha256', data, privateKey);
    callback(null, verify('sha256', data, publicKey, signature));
  });
}

// OpenSSL 1.1 builds of Node.js (16 and older) accept the DSA digest aliases; legacy code still passes them
function dsaWithLegacyDigestAlias() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('dsa', { modulusLength: 1024, divisorLength: 160 });
  const signer = crypto.createSign('DSA-SHA1');
  signer.update(message);
  const signature = signer.sign(privateKey, 'hex');
  const verifier = crypto.createVerify('DSA-SHA1');
  verifier.update(message);
  return verifier.verify(publicKey, signature, 'hex');
}

function dsaWithCryptoBrowserify(privateKeyPem, publicKeyPem) {
  const signer = browserCrypto.createSign('DSA-SHA256');
  signer.update(message);
  const signature = signer.sign(privateKeyPem);
  const verifier = browserCrypto.createVerify('DSA-SHA256');
  verifier.update(message);
  return verifier.verify(publicKeyPem, signature);
}

function dsaWithJsrsasignRequire(privateKeyPem, publicKeyPem) {
  const signer = new KJUR.crypto.Signature({ alg: 'SHA1withDSA' });
  signer.init(privateKeyPem);
  signer.updateString(message);
  const signatureHex = signer.sign();
  const verifier = new KJUR.crypto.Signature({ alg: 'SHA1withDSA' });
  verifier.init(publicKeyPem);
  verifier.updateString(message);
  return verifier.verify(signatureHex);
}

module.exports = {
  dsaWithNodeCryptoRequire,
  dsaWithLegacyDigestAlias,
  dsaWithCryptoBrowserify,
  dsaWithJsrsasignRequire
};
