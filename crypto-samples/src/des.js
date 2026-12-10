'use strict';

const { createCipheriv, createDecipheriv, randomBytes } = require('node:crypto');
const crypto = require('crypto');
const browserCrypto = require('crypto-browserify');
const forge = require('node-forge');
const { DES, mode, pad, enc, lib } = require('crypto-js');
const desjs = require('des.js');
const { CBC } = require('des.js');
const { DES: DesBlockCipher } = require('des.js');

const plaintext = 'synthetic sample payload';

function desWithNodeCryptoRequire() {
  const key = randomBytes(8);
  const iv = randomBytes(8);
  const cipher = createCipheriv('des-cfb8', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = createDecipheriv('des-cfb8', key, iv);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

// crypto.createCipher was removed in Node.js 22; legacy code still calls it
function desWithLegacyCreateCipher() {
  const cipher = crypto.createCipher('des', 'dummy-password');
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]).toString('hex');
}

function desWithCryptoBrowserify() {
  const key = randomBytes(8);
  const cipher = browserCrypto.createCipheriv('des-ecb', key, Buffer.alloc(0));
  cipher.setAutoPadding(true);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = browserCrypto.createDecipheriv('des-ecb', key, Buffer.alloc(0));
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

function desWithForgeRequire() {
  const key = forge.random.getBytesSync(8);
  const cipher = forge.cipher.createCipher('DES-ECB', key);
  cipher.start();
  cipher.update(forge.util.createBuffer(plaintext, 'utf8'));
  cipher.finish();
  return cipher.output.toHex();
}

function desWithCryptoJsRequire() {
  const key = lib.WordArray.random(8);
  const encrypted = DES.encrypt(plaintext, key, { mode: mode.ECB, padding: pad.Pkcs7 });
  return DES.decrypt(encrypted, key, { mode: mode.ECB, padding: pad.Pkcs7 }).toString(enc.Utf8);
}

function desWithDesJs() {
  const key = Array.from(randomBytes(8));
  const iv = Array.from(randomBytes(8));
  const encryptor = CBC.instantiate(DesBlockCipher).create({ type: 'encrypt', key, iv });
  const ciphertext = encryptor.update(Array.from(Buffer.from(plaintext, 'utf8'))).concat(encryptor.final());
  const ecb = desjs.DES.create({ type: 'decrypt', key, padding: true });
  return { ciphertext, ecb };
}

module.exports = {
  desWithNodeCryptoRequire,
  desWithLegacyCreateCipher,
  desWithCryptoBrowserify,
  desWithForgeRequire,
  desWithCryptoJsRequire,
  desWithDesJs
};
