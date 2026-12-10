'use strict';

const { createCipheriv, createDecipheriv, randomBytes } = require('node:crypto');
const crypto = require('crypto');
const { RC4: CryptoJsRc4, RC4Drop, enc, lib } = require('crypto-js');
const Rc4Cipher = require('crypto-js/rc4');
const arc4 = require('arc4');
const RC4 = require('rc4');

const RC4_KEY_BYTES = 16;
const plaintext = 'synthetic sample payload';

function rc4WithNodeCryptoRequire() {
  const key = randomBytes(RC4_KEY_BYTES);
  const cipher = createCipheriv('rc4', key, null);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = createDecipheriv('rc4', key, null);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

// crypto.createCipher was removed in Node.js 22; legacy code still calls it
function rc4WithLegacyCreateCipher() {
  const cipher = crypto.createCipher('RC4', 'dummy-password');
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = crypto.createDecipher('RC4', 'dummy-password');
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

function rc4WithCryptoJsRequire() {
  const key = lib.WordArray.random(RC4_KEY_BYTES);
  const encrypted = CryptoJsRc4.encrypt(plaintext, key);
  return CryptoJsRc4.decrypt(encrypted, key).toString(enc.Utf8);
}

function rc4DropWithCryptoJsRequire() {
  const key = lib.WordArray.random(RC4_KEY_BYTES);
  const encrypted = RC4Drop.encrypt(plaintext, key, { drop: 3072 / 4 });
  return RC4Drop.decrypt(encrypted, key, { drop: 3072 / 4 }).toString(enc.Utf8);
}

function rc4WithCryptoJsSubmoduleRequire() {
  const encrypted = Rc4Cipher.encrypt(plaintext, 'dummy-passphrase');
  return Rc4Cipher.decrypt(encrypted, 'dummy-passphrase').toString(enc.Utf8);
}

function rc4WithArc4Require() {
  const cipher = arc4('arc4', randomBytes(RC4_KEY_BYTES));
  const encoded = cipher.encodeString(plaintext, 'utf8', 'base64');
  return cipher.decodeString(encoded, 'base64', 'utf8');
}

function rc4WithArc4Lodash() {
  const cipher = arc4.lodash('arc4', Array.from(randomBytes(RC4_KEY_BYTES)));
  return cipher.encodeArray([0x41, 0x42, 0x43]);
}

function rc4KeystreamWithRc4Generator() {
  const generator = new RC4('dummy-seed');
  return [generator.randomByte(), generator.randomUInt32(), generator.randomFloat()];
}

module.exports = {
  rc4WithNodeCryptoRequire,
  rc4WithLegacyCreateCipher,
  rc4WithCryptoJsRequire,
  rc4DropWithCryptoJsRequire,
  rc4WithCryptoJsSubmoduleRequire,
  rc4WithArc4Require,
  rc4WithArc4Lodash,
  rc4KeystreamWithRc4Generator
};
