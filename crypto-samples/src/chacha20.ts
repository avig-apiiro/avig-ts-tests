import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import * as crypto from 'crypto';
import { chacha20, chacha20orig, xchacha20, chacha12, chacha8 } from '@noble/ciphers/chacha.js';
import * as nobleUtils from '@noble/ciphers/utils.js';
import sodium from 'libsodium-wrappers';
import * as sodiumSumo from 'libsodium-wrappers-sumo';
import { streamXOR } from '@stablelib/chacha';
import * as xchacha from '@stablelib/xchacha20';

const CHACHA20_KEY_BYTES = 32;
const CHACHA20_IV_BYTES = 16;
const plaintext = Buffer.from('synthetic sample payload');

export function chacha20WithNodeCrypto(): Buffer {
  const key = randomBytes(CHACHA20_KEY_BYTES);
  const iv = randomBytes(CHACHA20_IV_BYTES);
  const cipher = createCipheriv('chacha20', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const decipher = createDecipheriv('chacha20', key, iv);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export function chacha20WithNodeCryptoNamespace(): Buffer {
  const key = crypto.randomBytes(CHACHA20_KEY_BYTES);
  const iv = crypto.randomBytes(CHACHA20_IV_BYTES);
  const cipher = crypto.createCipheriv('ChaCha20', key, iv);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

export function chacha20WithNobleCiphers(): Uint8Array {
  const key = nobleUtils.randomBytes(32);
  const nonce = nobleUtils.randomBytes(12);
  const ciphertext = chacha20(key, nonce, plaintext);
  const djbNonce = nobleUtils.randomBytes(8);
  chacha20orig(key, djbNonce, plaintext);
  return chacha20(key, nonce, ciphertext);
}

export function xchacha20WithNobleCiphers(): Uint8Array {
  const key = nobleUtils.randomBytes(32);
  const nonce = nobleUtils.randomBytes(24);
  return xchacha20(key, nonce, plaintext);
}

export function chacha12WithNobleCiphers(): Uint8Array {
  const key = nobleUtils.randomBytes(32);
  const nonce = nobleUtils.randomBytes(12);
  return chacha12(key, nonce, plaintext);
}

export function chacha8WithNobleCiphers(): Uint8Array {
  const key = nobleUtils.randomBytes(32);
  const nonce = nobleUtils.randomBytes(12);
  return chacha8(key, nonce, plaintext);
}

export async function chacha20WithLibsodium(): Promise<Uint8Array> {
  await sodium.ready;
  const key = sodium.crypto_stream_chacha20_keygen();
  const nonce = sodium.randombytes_buf(sodium.crypto_stream_chacha20_ietf_NONCEBYTES);
  const ciphertext = sodium.crypto_stream_chacha20_ietf_xor(plaintext, nonce, key);
  const legacyNonce = sodium.randombytes_buf(sodium.crypto_stream_chacha20_NONCEBYTES);
  sodium.crypto_stream_chacha20_xor(plaintext, legacyNonce, key);
  return sodium.crypto_stream_chacha20_ietf_xor_ic(ciphertext, nonce, 0, key);
}

export async function xchacha20WithLibsodiumSumo(): Promise<Uint8Array> {
  await sodiumSumo.ready;
  const key = sodiumSumo.crypto_stream_xchacha20_keygen();
  const nonce = sodiumSumo.randombytes_buf(sodiumSumo.crypto_stream_xchacha20_NONCEBYTES);
  return sodiumSumo.crypto_stream_xchacha20_xor(plaintext, nonce, key);
}

export function chacha20WithStablelib(): Uint8Array {
  const key = randomBytes(32);
  const nonce = randomBytes(12);
  const ciphertext = new Uint8Array(plaintext.length);
  return streamXOR(key, nonce, plaintext, ciphertext);
}

export function xchacha20WithStablelib(): Uint8Array {
  const key = randomBytes(32);
  const nonce = randomBytes(24);
  const ciphertext = new Uint8Array(plaintext.length);
  return xchacha.streamXOR(key, nonce, plaintext, ciphertext);
}
