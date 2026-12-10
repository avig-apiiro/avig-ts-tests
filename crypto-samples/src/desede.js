'use strict';

const { createCipheriv, createDecipheriv, randomBytes } = require('node:crypto');
const crypto = require('crypto');
const browserCrypto = require('crypto-browserify');
const forge = require('node-forge');
const { TripleDES, mode, pad, enc, lib } = require('crypto-js');
const { CBC, EDE } = require('des.js');
const tdes = require('tdes');
const { KEYUTIL, pemtohex } = require('jsrsasign');

const plaintext = 'synthetic sample payload';

function desedeWithNodeCryptoRequire() {
  const key = randomBytes(24);
  const iv = randomBytes(8);
  const cipher = createCipheriv('des-ede3-cfb8', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = createDecipheriv('des-ede3-cfb8', key, iv);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

// crypto.createCipher was removed in Node.js 22; legacy code still calls it
function desedeWithLegacyCreateCipher() {
  const password = randomBytes(16).toString('hex');
  const cipher = crypto.createCipher('des3', password);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = crypto.createDecipher('des-ede3', password);
  return { encrypted: encrypted.toString('hex'), decipher };
}

function desedeWithCryptoBrowserify() {
  const key = randomBytes(24);
  const iv = randomBytes(8);
  const cipher = browserCrypto.createCipheriv('des-ede3-cbc', key, iv);
  cipher.setAutoPadding(true);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = browserCrypto.createDecipheriv('des-ede3-cbc', key, iv);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

function desedeWithForgeRequire() {
  const key = forge.random.getBytesSync(24);
  const cipher = forge.cipher.createCipher('3DES-ECB', key);
  cipher.start();
  cipher.update(forge.util.createBuffer(plaintext, 'utf8'));
  cipher.finish();
  return cipher.output.toHex();
}

function desedeWithCryptoJsRequire() {
  const key = lib.WordArray.random(24);
  const encrypted = TripleDES.encrypt(plaintext, key, { mode: mode.ECB, padding: pad.Pkcs7 });
  return TripleDES.decrypt(encrypted, key, { mode: mode.ECB, padding: pad.Pkcs7 }).toString(enc.Utf8);
}

function desedeWithDesJs() {
  const key = Array.from(randomBytes(24));
  const iv = Array.from(randomBytes(8));
  const encryptor = CBC.instantiate(EDE).create({ type: 'encrypt', key, iv });
  const ciphertext = encryptor.update(Array.from(Buffer.from(plaintext, 'utf8'))).concat(encryptor.final());
  const ecb = EDE.create({ type: 'decrypt', key, padding: true });
  return { ciphertext, ecb };
}

function desedeWithTdes() {
  const key = randomBytes(12).toString('hex');
  const iv = randomBytes(4).toString('hex');
  const ciphertext = tdes.tdesEncrypt(plaintext, key, { mode: 'CBC', iv });
  return tdes.tdesDecrypt(ciphertext, key, { mode: 'CBC', iv });
}

function desedeWithJsrsasignRequire() {
  const passcode = randomBytes(16).toString('hex');
  const { prvKeyObj } = KEYUTIL.generateKeypair('RSA', 2048);
  const plainKeyHex = pemtohex(KEYUTIL.getPEM(prvKeyObj, 'PKCS1PRV'), 'RSA PRIVATE KEY');
  return KEYUTIL.getEncryptedPKCS5PEMFromPrvKeyHex('RSA', plainKeyHex, passcode, 'DES-EDE3-CBC');
}

module.exports = {
  desedeWithNodeCryptoRequire,
  desedeWithLegacyCreateCipher,
  desedeWithCryptoBrowserify,
  desedeWithForgeRequire,
  desedeWithCryptoJsRequire,
  desedeWithDesJs,
  desedeWithTdes,
  desedeWithJsrsasignRequire
};
