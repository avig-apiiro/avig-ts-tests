// Synthetic AES samples (CommonJS): keys are generated at runtime or are obvious dummy bytes.
const crypto = require('node:crypto');
const { createCipher, createDecipher, subtle } = require('crypto');
const forge = require('node-forge');
const { AES, enc } = require('crypto-js');
const aes256 = require('aes256');
const Aes256Gcm = require('aes-256-gcm');
const AESCrypt = require('aescrypt');
const aesjs = require('aes-js');
const sjcl = require('sjcl');
const { RawAesKeyringNode, RawAesWrappingSuiteIdentifier } = require('@aws-crypto/raw-aes-keyring-node');

const plaintext = 'synthetic plaintext';

function aesWithNodeCryptoRequire(callback) {
  crypto.generateKey('aes', { length: 128 }, (error, key) => {
    if (error) {
      callback(error);
      return;
    }
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv('aes-128-ctr', key, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const decipher = crypto.createDecipheriv('aes-128-ctr', key, iv);
    callback(null, Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8'));
  });
}

// crypto.createCipher was removed in Node 22; legacy code bases still call it.
function aesWithLegacyCreateCipher() {
  const cipher = createCipher('aes192', 'dummy-password');
  const encrypted = cipher.update(plaintext, 'utf8', 'hex') + cipher.final('hex');
  const decipher = createDecipher('aes192', 'dummy-password');
  return decipher.update(encrypted, 'hex', 'utf8') + decipher.final('utf8');
}

async function aesWithWebCryptoRequire() {
  const raw = crypto.randomBytes(16);
  const key = await subtle.importKey('raw', raw, 'AES-CTR', false, ['encrypt']);
  const counter = crypto.randomBytes(16);
  return subtle.encrypt({ name: 'AES-CTR', counter, length: 64 }, key, Buffer.from(plaintext));
}

function aesWithForgeRequire(encryptedHex, key, iv) {
  const decipher = forge.cipher.createDecipher('AES-CBC', key);
  decipher.start({ iv });
  decipher.update(forge.util.createBuffer(forge.util.hexToBytes(encryptedHex)));
  decipher.finish();
  return decipher.output.toString();
}

function aesWithCryptoJsRequire() {
  const encrypted = AES.encrypt(plaintext, 'dummy-passphrase').toString();
  return AES.decrypt(encrypted, 'dummy-passphrase').toString(enc.Utf8);
}

function aesWithAes256() {
  const encrypted = aes256.encrypt('dummy-passphrase', plaintext);
  const cipher = aes256.createCipher('dummy-passphrase');
  cipher.decrypt(cipher.encrypt(plaintext));
  return aes256.decrypt('dummy-passphrase', encrypted);
}

function aesWithAes256Gcm() {
  const secret = '0'.repeat(32);
  const { ciphertext, iv, tag } = Aes256Gcm.encrypt(plaintext, secret);
  return Aes256Gcm.decrypt(ciphertext, iv, tag, secret);
}

function aesWithAesCrypt() {
  const { encrypted, salt } = AESCrypt.encryptWithSalt('dummy-keytext', plaintext);
  return AESCrypt.decryptWithSalt('dummy-keytext', salt, encrypted);
}

function aesWithAesJsRequire() {
  const key = new Uint8Array(16).fill(5);
  const iv = new Uint8Array(16).fill(6);
  const padded = aesjs.padding.pkcs7.pad(aesjs.utils.utf8.toBytes(plaintext));
  const encrypted = new aesjs.ModeOfOperation.cbc(key, iv).encrypt(padded);
  const ecb = new aesjs.ModeOfOperation.ecb(key);
  ecb.encrypt(new Uint8Array(16));
  return aesjs.utils.hex.fromBytes(encrypted);
}

function aesWithSjclRequire() {
  const encrypted = sjcl.encrypt('dummy-password', plaintext, { mode: 'ccm', ks: 128 });
  return sjcl.decrypt('dummy-password', encrypted);
}

function aesWithAwsRawAesKeyring() {
  return new RawAesKeyringNode({
    keyName: 'sample-key',
    keyNamespace: 'sample-namespace',
    unencryptedMasterKey: new Uint8Array(crypto.randomBytes(16)),
    wrappingSuite: RawAesWrappingSuiteIdentifier.AES128_GCM_IV12_TAG16_NO_PADDING,
  });
}

module.exports = {
  aesWithNodeCryptoRequire,
  aesWithLegacyCreateCipher,
  aesWithWebCryptoRequire,
  aesWithForgeRequire,
  aesWithCryptoJsRequire,
  aesWithAes256,
  aesWithAes256Gcm,
  aesWithAesCrypt,
  aesWithAesJsRequire,
  aesWithSjclRequire,
  aesWithAwsRawAesKeyring,
};
