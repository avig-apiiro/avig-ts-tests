import { createCipheriv, createDecipheriv, randomBytes, webcrypto } from 'node:crypto';
import * as nodeCrypto from 'crypto';
import { chacha20poly1305, xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { managedNonce, randomBytes as nobleRandomBytes } from '@noble/ciphers/utils.js';
import sodium from 'libsodium-wrappers';
import { ChaCha20Poly1305 } from '@stablelib/chacha20poly1305';
import { XChaCha20Poly1305 } from '@stablelib/xchacha20poly1305';
import { CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from '@hpke/core';
import { Chacha20Poly1305 } from '@hpke/chacha20poly1305';

const plaintext = new TextEncoder().encode('synthetic sample payload');
const associatedData = new TextEncoder().encode('sample-header');

export function chacha20poly1305WithNodeCrypto(): Buffer {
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

export function chacha20poly1305WithNodeCryptoNamespace(): Buffer {
  const key = nodeCrypto.randomBytes(32);
  const nonce = nodeCrypto.randomBytes(12);
  const cipher = nodeCrypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([ciphertext, cipher.getAuthTag()]);
}

export async function chacha20poly1305WithWebCrypto(): Promise<ArrayBuffer> {
  const subtle = webcrypto.subtle;
  const key = (await subtle.generateKey({ name: 'ChaCha20-Poly1305' }, true, ['encrypt', 'decrypt'])) as webcrypto.CryptoKey;
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await subtle.encrypt({ name: 'ChaCha20-Poly1305', iv, additionalData: associatedData, tagLength: 128 }, key, plaintext);
  return subtle.decrypt({ name: 'ChaCha20-Poly1305', iv, additionalData: associatedData, tagLength: 128 }, key, ciphertext);
}

export function chacha20poly1305WithNobleCiphers(): Uint8Array {
  const key = nobleRandomBytes(32);
  const nonce = nobleRandomBytes(12);
  const aead = chacha20poly1305(key, nonce, associatedData);
  const ciphertext = aead.encrypt(plaintext);
  return chacha20poly1305(key, nonce, associatedData).decrypt(ciphertext);
}

export function xchacha20poly1305WithNobleCiphersManagedNonce(): Uint8Array {
  const key = nobleRandomBytes(32);
  const aead = managedNonce(xchacha20poly1305)(key);
  const ciphertext = aead.encrypt(plaintext);
  return aead.decrypt(ciphertext);
}

export async function chacha20poly1305WithLibsodium(): Promise<Uint8Array> {
  await sodium.ready;
  const key = sodium.crypto_aead_chacha20poly1305_ietf_keygen();
  const nonce = sodium.randombytes_buf(sodium.crypto_aead_chacha20poly1305_ietf_NPUBBYTES);
  const ciphertext = sodium.crypto_aead_chacha20poly1305_ietf_encrypt(plaintext, associatedData, null, nonce, key);
  return sodium.crypto_aead_chacha20poly1305_ietf_decrypt(null, ciphertext, associatedData, nonce, key);
}

export async function xchacha20poly1305WithLibsodium(): Promise<Uint8Array> {
  await sodium.ready;
  const key = sodium.crypto_aead_xchacha20poly1305_ietf_keygen();
  const nonce = sodium.randombytes_buf(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, associatedData, null, nonce, key);
  return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ciphertext, associatedData, nonce, key);
}

export async function xchacha20poly1305SecretStreamWithLibsodium(): Promise<Uint8Array> {
  await sodium.ready;
  const key = sodium.crypto_secretstream_xchacha20poly1305_keygen();
  const { state, header } = sodium.crypto_secretstream_xchacha20poly1305_init_push(key);
  const chunk = sodium.crypto_secretstream_xchacha20poly1305_push(
    state,
    plaintext,
    null,
    sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL
  );
  const pullState = sodium.crypto_secretstream_xchacha20poly1305_init_pull(header, key);
  const result = sodium.crypto_secretstream_xchacha20poly1305_pull(pullState, chunk, null);
  return result ? result.message : new Uint8Array();
}

export function chacha20poly1305WithStablelib(): Uint8Array | null {
  const key = nobleRandomBytes(32);
  const nonce = nobleRandomBytes(12);
  const aead = new ChaCha20Poly1305(key);
  const sealed = aead.seal(nonce, plaintext, associatedData);
  return aead.open(nonce, sealed, associatedData);
}

export function xchacha20poly1305WithStablelib(): Uint8Array | null {
  const key = nobleRandomBytes(32);
  const nonce = nobleRandomBytes(24);
  const aead = new XChaCha20Poly1305(key);
  const sealed = aead.seal(nonce, plaintext, associatedData);
  return aead.open(nonce, sealed, associatedData);
}

export async function chacha20poly1305WithHpke(): Promise<ArrayBuffer> {
  const suite = new CipherSuite({
    kem: new DhkemP256HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Chacha20Poly1305(),
  });
  const recipientKeyPair = await suite.kem.generateKeyPair();
  const sender = await suite.createSenderContext({ recipientPublicKey: recipientKeyPair.publicKey });
  const ciphertext = await sender.seal(plaintext.buffer);
  const recipient = await suite.createRecipientContext({ recipientKey: recipientKeyPair.privateKey, enc: sender.enc });
  return recipient.open(ciphertext);
}
