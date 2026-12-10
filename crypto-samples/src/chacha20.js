'use strict';

const { createCipheriv, createDecipheriv, randomBytes } = require('node:crypto');
const crypto = require('crypto');
const { chacha20, xchacha20 } = require('@noble/ciphers/chacha.js');
const _sodium = require('libsodium-wrappers');
const sodiumNative = require('sodium-native');
const { crypto_stream_chacha20_xor, crypto_stream_xchacha20_xor } = require('sodium-universal');
const sodiumJavascript = require('sodium-javascript');
const { streamXOR } = require('@stablelib/chacha');
const ChaCha20Universal = require('chacha20-universal');
const JSChaCha20 = require('js-chacha20');
const chacha20Legacy = require('chacha20');
const chacha = require('chacha');

const plaintext = Buffer.from('synthetic sample payload');

function chacha20WithNodeCrypto() {
  const key = randomBytes(32);
  const iv = randomBytes(16);
  const cipher = createCipheriv('chacha20', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const decipher = createDecipheriv('chacha20', key, iv);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function chacha20WithCryptoRequire() {
  const key = crypto.randomBytes(32);
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('chacha20', key, iv);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

function chacha20WithNobleCiphers() {
  const key = randomBytes(32);
  const ciphertext = chacha20(key, randomBytes(12), plaintext);
  xchacha20(key, randomBytes(24), plaintext);
  return ciphertext;
}

async function chacha20WithLibsodium() {
  await _sodium.ready;
  const sodium = _sodium;
  const key = sodium.crypto_stream_chacha20_keygen();
  const nonce = sodium.randombytes_buf(sodium.crypto_stream_chacha20_ietf_NONCEBYTES);
  return sodium.crypto_stream_chacha20_ietf_xor(plaintext, nonce, key);
}

function chacha20WithSodiumNative() {
  const key = sodiumNative.sodium_malloc(sodiumNative.crypto_stream_chacha20_ietf_KEYBYTES);
  sodiumNative.randombytes_buf(key);
  const nonce = Buffer.alloc(sodiumNative.crypto_stream_chacha20_ietf_NONCEBYTES);
  sodiumNative.randombytes_buf(nonce);
  const ciphertext = Buffer.alloc(plaintext.length);
  sodiumNative.crypto_stream_chacha20_ietf_xor(ciphertext, plaintext, nonce, key);
  const state = Buffer.alloc(sodiumNative.crypto_stream_chacha20_xor_STATEBYTES);
  const legacyNonce = Buffer.alloc(sodiumNative.crypto_stream_chacha20_NONCEBYTES);
  sodiumNative.randombytes_buf(legacyNonce);
  sodiumNative.crypto_stream_chacha20_xor_wrap_init(state, legacyNonce, key);
  return ciphertext;
}

function chacha20WithSodiumUniversal() {
  const key = randomBytes(32);
  const ciphertext = Buffer.alloc(plaintext.length);
  crypto_stream_chacha20_xor(ciphertext, plaintext, randomBytes(8), key);
  crypto_stream_xchacha20_xor(ciphertext, plaintext, randomBytes(24), key);
  return ciphertext;
}

function chacha20WithSodiumJavascript() {
  const key = randomBytes(32);
  const nonce = randomBytes(12);
  const stream = sodiumJavascript.crypto_stream_chacha20_ietf_xor_instance(nonce, key);
  const ciphertext = Buffer.alloc(plaintext.length);
  stream.update(ciphertext, plaintext);
  stream.final();
  return ciphertext;
}

function chacha20WithStablelib() {
  const ciphertext = new Uint8Array(plaintext.length);
  return streamXOR(randomBytes(32), randomBytes(12), plaintext, ciphertext);
}

function chacha20WithChaCha20Universal() {
  const xor = new ChaCha20Universal(randomBytes(12), randomBytes(32));
  const ciphertext = Buffer.alloc(plaintext.length);
  xor.update(ciphertext, plaintext);
  xor.final();
  return ciphertext;
}

function chacha20WithJsChaCha20() {
  const key = new Uint8Array(randomBytes(32));
  const nonce = new Uint8Array(randomBytes(12));
  const ciphertext = new JSChaCha20(key, nonce).encrypt(plaintext);
  return new JSChaCha20(key, nonce).decrypt(ciphertext);
}

function chacha20WithChacha20Package() {
  const key = randomBytes(32);
  const nonce = randomBytes(8);
  const ciphertext = chacha20Legacy.encrypt(key, nonce, plaintext);
  return chacha20Legacy.decrypt(key, nonce, ciphertext);
}

function chacha20WithChachaPackage() {
  const cipher = chacha.chacha20(randomBytes(32), randomBytes(12));
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

module.exports = {
  chacha20WithNodeCrypto,
  chacha20WithCryptoRequire,
  chacha20WithNobleCiphers,
  chacha20WithLibsodium,
  chacha20WithSodiumNative,
  chacha20WithSodiumUniversal,
  chacha20WithSodiumJavascript,
  chacha20WithStablelib,
  chacha20WithChaCha20Universal,
  chacha20WithJsChaCha20,
  chacha20WithChacha20Package,
  chacha20WithChachaPackage,
};
