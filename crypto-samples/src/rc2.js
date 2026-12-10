'use strict';

const { createCipheriv, createDecipheriv, randomBytes } = require('node:crypto');
const crypto = require('crypto');
const forge = require('node-forge');
const rc2 = require('node-forge/lib/rc2');

// RC2 lives in the OpenSSL legacy provider: run with `node --openssl-legacy-provider`
const plaintext = 'synthetic sample payload';

function rc2WithNodeCryptoRequire() {
  const key = randomBytes(8);
  const iv = randomBytes(8);
  const cipher = createCipheriv('rc2-64-cbc', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = createDecipheriv('rc2-64-cbc', key, iv);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

function rc2CfbWithNodeCryptoModule() {
  const key = crypto.randomBytes(16);
  const iv = crypto.randomBytes(8);
  const cipher = crypto.createCipheriv('RC2-CFB', key, iv);
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]).toString('hex');
}

// crypto.createCipher was removed in Node.js 22; legacy code still calls it
function rc2WithLegacyCreateCipher() {
  const cipher = crypto.createCipher('rc2', 'dummy-password');
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]).toString('hex');
}

function rc2KeyScheduleWithForgeRequire() {
  const key = forge.random.getBytesSync(5);
  return forge.rc2.expandKey(key, 40).toHex();
}

function rc2WithForgeRc2Module() {
  const key = forge.random.getBytesSync(16);
  const iv = forge.random.getBytesSync(8);
  const cipher = rc2.startEncrypting(key, iv, null);
  cipher.update(forge.util.createBuffer(plaintext, 'utf8'));
  cipher.finish();
  const decipher = rc2.createDecryptionCipher(key, 128);
  decipher.start(iv);
  decipher.update(cipher.output);
  decipher.finish();
  return decipher.output.toString();
}

module.exports = {
  rc2WithNodeCryptoRequire,
  rc2CfbWithNodeCryptoModule,
  rc2WithLegacyCreateCipher,
  rc2KeyScheduleWithForgeRequire,
  rc2WithForgeRc2Module
};
