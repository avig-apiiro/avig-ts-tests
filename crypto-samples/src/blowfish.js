'use strict';

const crypto = require('node:crypto');
const { createCipheriv, createDecipheriv, randomBytes } = require('crypto');
const blf = require('blowfish-js');
const Blowfish = require('blowfish');

function blowfishWithNodeCrypto(plaintext) {
  const key = crypto.randomBytes(16);
  const iv = crypto.randomBytes(8);
  const cipher = crypto.createCipheriv('blowfish', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = crypto.createDecipheriv('blowfish', key, iv);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

function blowfishWithNodeCryptoDestructured(plaintext) {
  const key = randomBytes(16);
  const iv = randomBytes(8);
  const cipher = createCipheriv('bf-ofb', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = createDecipheriv('bf-ofb', key, iv);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

function blowfishWithNodeCryptoLegacyCreateCipher(plaintext, password) {
  const cipher = crypto.createCipher('bf', password);
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
}

function blowfishWithBlowfishJs(plaintext) {
  const context = blf.key(crypto.randomBytes(16));
  const iv = crypto.randomBytes(8);
  const padded = Buffer.alloc(Math.ceil(Buffer.byteLength(plaintext) / 8) * 8);
  padded.write(plaintext, 'utf8');
  const ciphertext = blf.cbc(context, iv, padded);
  return blf.cbc(context, iv, ciphertext, true);
}

function blowfishWithBlowfish(plaintext) {
  const bf = new Blowfish(crypto.randomBytes(16).toString('hex'));
  const encrypted = bf.encrypt(plaintext);
  return bf.decrypt(encrypted);
}

module.exports = {
  blowfishWithNodeCrypto,
  blowfishWithNodeCryptoDestructured,
  blowfishWithNodeCryptoLegacyCreateCipher,
  blowfishWithBlowfishJs,
  blowfishWithBlowfish
};
