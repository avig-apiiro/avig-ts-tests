'use strict';

const { createCipheriv, createDecipheriv, randomBytes } = require('node:crypto');
const crypto = require('crypto');
const RC5 = require('rc5').default;

// OpenSSL ships RC5 disabled by default: these node:crypto calls need an OpenSSL built with enable-rc5
const plaintext = 'synthetic sample payload';

function rc5WithNodeCryptoRequire() {
  const key = randomBytes(16);
  const iv = randomBytes(8);
  const cipher = createCipheriv('rc5', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = createDecipheriv('rc5', key, iv);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

function rc5CfbWithNodeCryptoModule() {
  const key = crypto.randomBytes(16);
  const iv = crypto.randomBytes(8);
  const cipher = crypto.createCipheriv('RC5-CFB', key, iv);
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]).toString('hex');
}

// crypto.createCipher was removed in Node.js 22; legacy code still calls it
function rc5WithLegacyCreateCipher() {
  const cipher = crypto.createCipher('rc5-cbc', 'dummy-password');
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]).toString('hex');
}

function rc5WithRc5PackageRequire() {
  const rc5 = new RC5('dummy-key-material', 64, 16);
  const encrypted = rc5.encrypt(plaintext);
  return rc5.decrypt(encrypted).toString('utf8');
}

module.exports = {
  rc5WithNodeCryptoRequire,
  rc5CfbWithNodeCryptoModule,
  rc5WithLegacyCreateCipher,
  rc5WithRc5PackageRequire
};
