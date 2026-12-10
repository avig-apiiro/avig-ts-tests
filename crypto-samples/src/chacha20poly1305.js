const { createCipheriv, createDecipheriv, randomBytes } = require('node:crypto');
const crypto = require('crypto');
const _sodium = require('libsodium-wrappers');
const sodiumNative = require('sodium-native');
const chacha = require('chacha');
const { CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } = require('@hpke/core');
const { Chacha20Poly1305 } = require('@hpke/chacha20poly1305');

const plaintext = Buffer.from('synthetic sample payload');
const associatedData = Buffer.from('sample-header');

function chacha20poly1305WithNodeCrypto() {
  const key = randomBytes(32);
  const nonce = randomBytes(12);
  const cipher = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  cipher.setAAD(associatedData, { plaintextLength: plaintext.length });
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  const decipher = createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  decipher.setAAD(associatedData, { plaintextLength: ciphertext.length });
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

async function chacha20poly1305WithWebCrypto() {
  const { subtle } = crypto.webcrypto;
  const key = await subtle.generateKey({ name: 'ChaCha20-Poly1305' }, true, ['encrypt', 'decrypt']);
  const iv = crypto.webcrypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await subtle.encrypt({ name: 'ChaCha20-Poly1305', iv, additionalData: associatedData }, key, plaintext);
  return subtle.decrypt({ name: 'ChaCha20-Poly1305', iv, additionalData: associatedData }, key, ciphertext);
}

async function chacha20poly1305WithLibsodium() {
  await _sodium.ready;
  const sodium = _sodium;
  const key = sodium.crypto_aead_chacha20poly1305_ietf_keygen();
  const nonce = sodium.randombytes_buf(sodium.crypto_aead_chacha20poly1305_ietf_NPUBBYTES);
  const ciphertext = sodium.crypto_aead_chacha20poly1305_ietf_encrypt(plaintext, associatedData, null, nonce, key);
  return sodium.crypto_aead_chacha20poly1305_ietf_decrypt(null, ciphertext, associatedData, nonce, key);
}

function chacha20poly1305WithSodiumNative() {
  const key = Buffer.alloc(sodiumNative.crypto_aead_chacha20poly1305_ietf_KEYBYTES);
  sodiumNative.crypto_aead_chacha20poly1305_ietf_keygen(key);
  const nonce = Buffer.alloc(sodiumNative.crypto_aead_chacha20poly1305_ietf_NPUBBYTES);
  sodiumNative.randombytes_buf(nonce);
  const ciphertext = Buffer.alloc(plaintext.length + sodiumNative.crypto_aead_chacha20poly1305_ietf_ABYTES);
  sodiumNative.crypto_aead_chacha20poly1305_ietf_encrypt(ciphertext, plaintext, associatedData, null, nonce, key);
  const decrypted = Buffer.alloc(plaintext.length);
  sodiumNative.crypto_aead_chacha20poly1305_ietf_decrypt(decrypted, null, ciphertext, associatedData, nonce, key);
  return decrypted;
}

function xchacha20poly1305WithSodiumNative() {
  const key = Buffer.alloc(sodiumNative.crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
  sodiumNative.crypto_aead_xchacha20poly1305_ietf_keygen(key);
  const nonce = Buffer.alloc(sodiumNative.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  sodiumNative.randombytes_buf(nonce);
  const ciphertext = Buffer.alloc(plaintext.length + sodiumNative.crypto_aead_xchacha20poly1305_ietf_ABYTES);
  sodiumNative.crypto_aead_xchacha20poly1305_ietf_encrypt(ciphertext, plaintext, associatedData, null, nonce, key);
  return ciphertext;
}

function chacha20poly1305WithChacha() {
  const key = randomBytes(32);
  const nonce = randomBytes(12);
  const cipher = chacha.createCipher(key, nonce);
  cipher.setAAD(associatedData);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  const decipher = chacha.createDecipher(key, nonce);
  decipher.setAAD(associatedData);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

async function chacha20poly1305WithHpke() {
  const suite = new CipherSuite({
    kem: new DhkemP256HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Chacha20Poly1305(),
  });
  const recipientKeyPair = await suite.kem.generateKeyPair();
  const sender = await suite.createSenderContext({ recipientPublicKey: recipientKeyPair.publicKey });
  const ciphertext = await sender.seal(new TextEncoder().encode('synthetic sample payload'));
  const recipient = await suite.createRecipientContext({ recipientKey: recipientKeyPair.privateKey, enc: sender.enc });
  return recipient.open(ciphertext);
}

module.exports = {
  chacha20poly1305WithNodeCrypto,
  chacha20poly1305WithWebCrypto,
  chacha20poly1305WithLibsodium,
  chacha20poly1305WithSodiumNative,
  xchacha20poly1305WithSodiumNative,
  chacha20poly1305WithChacha,
  chacha20poly1305WithHpke,
};
