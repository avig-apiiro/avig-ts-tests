// Synthetic AES samples: keys are generated at runtime or are obvious dummy bytes.
import { createCipheriv, createDecipheriv, generateKeySync, randomBytes, webcrypto } from 'node:crypto';
import * as crypto from 'crypto';
import { Crypto as PeculiarCrypto } from '@peculiar/webcrypto';
import forge from 'node-forge';
import AES from 'crypto-js/aes';
import CryptoJS from 'crypto-js';
import { gcm, cbc } from '@noble/ciphers/aes.js';
import { gcm as webGcm } from '@noble/ciphers/webcrypto.js';
import { randomBytes as nobleRandomBytes, utf8ToBytes } from '@noble/ciphers/utils.js';
import { AES as StablelibAES } from '@stablelib/aes';
import { GCM } from '@stablelib/gcm';
import sjcl from 'sjcl';
import aesjs from 'aes-js';
import Cryptr from 'cryptr';
import { CompactEncrypt, generateSecret } from 'jose';
import { RawAesKeyringNode, RawAesWrappingSuiteIdentifier, buildClient, CommitmentPolicy } from '@aws-crypto/client-node';
import * as RNAes from 'react-native-aes-crypto';

const plaintext = 'synthetic plaintext';

export function aesWithNodeCrypto(): string {
  const key = generateKeySync('aes', { length: 256 });
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();

  const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

export function aesCbcWithNodeCryptoNamespace(): string {
  const key = crypto.randomBytes(16);
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('AES-128-CBC', key, iv);
  cipher.setAutoPadding(true);
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]).toString('base64');
}

export async function aesWithWebCrypto(): Promise<ArrayBuffer> {
  const { subtle } = webcrypto;
  const generated = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const raw = await subtle.exportKey('raw', generated);
  const key = await subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, new TextEncoder().encode(plaintext));

  const kek = await subtle.generateKey({ name: 'AES-KW', length: 256 }, false, ['wrapKey', 'unwrapKey']);
  await subtle.wrapKey('raw', generated, kek, 'AES-KW');
  return ciphertext;
}

export async function aesWithPeculiarWebCrypto(): Promise<ArrayBuffer> {
  const peculiar = new PeculiarCrypto();
  const raw = peculiar.getRandomValues(new Uint8Array(32));
  const key = await peculiar.subtle.importKey('raw', raw, 'AES-CBC', false, ['encrypt']);
  const iv = peculiar.getRandomValues(new Uint8Array(16));
  return peculiar.subtle.encrypt({ name: 'AES-CBC', iv }, key, new TextEncoder().encode(plaintext));
}

export function aesWithForge(): string {
  const key = forge.random.getBytesSync(32);
  const iv = forge.random.getBytesSync(12);
  const cipher = forge.cipher.createCipher('AES-GCM', key);
  cipher.start({ iv, tagLength: 128 });
  cipher.update(forge.util.createBuffer(plaintext, 'utf8'));
  cipher.finish();
  return cipher.output.toHex() + cipher.mode.tag.toHex();
}

export function aesWithCryptoJs(): string {
  const key = CryptoJS.lib.WordArray.random(32);
  const iv = CryptoJS.lib.WordArray.random(16);
  const encrypted = AES.encrypt(plaintext, key, { iv, mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 });
  return AES.decrypt(encrypted, key, { iv, mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 }).toString(CryptoJS.enc.Utf8);
}

export function aesWithNobleCiphers(): Uint8Array {
  const key = nobleRandomBytes(32);
  const nonce = nobleRandomBytes(12);
  const sealed = gcm(key, nonce).encrypt(utf8ToBytes(plaintext));

  const cbcKey = nobleRandomBytes(16);
  const iv = nobleRandomBytes(16);
  cbc(cbcKey, iv).encrypt(utf8ToBytes(plaintext));
  return sealed;
}

export async function aesWithNobleWebCrypto(): Promise<Uint8Array> {
  const key = nobleRandomBytes(32);
  const nonce = nobleRandomBytes(12);
  return webGcm(key, nonce).encrypt(utf8ToBytes(plaintext));
}

export function aesWithStablelib(): Uint8Array {
  const key = new Uint8Array(32).fill(7);
  const nonce = new Uint8Array(12).fill(1);
  const aead = new GCM(new StablelibAES(key));
  return aead.seal(nonce, new TextEncoder().encode(plaintext));
}

export function aesWithSjcl(): string {
  const salt = sjcl.codec.hex.toBits('22'.repeat(8));
  const nonce = sjcl.codec.hex.toBits('33'.repeat(12));
  const encrypted = sjcl.encrypt('dummy-password', plaintext, { mode: 'gcm', ks: 256, iter: 10000, salt, iv: nonce });

  const keyBits = sjcl.codec.hex.toBits('00'.repeat(32));
  const prp = new sjcl.cipher.aes(keyBits);
  const iv = sjcl.codec.hex.toBits('11'.repeat(12));
  sjcl.mode.gcm.encrypt(prp, sjcl.codec.utf8String.toBits(plaintext), iv, [], 128);
  return encrypted.toString();
}

export function aesWithAesJs(): string {
  const key = new Uint8Array(32).fill(3);
  const ctr = new aesjs.ModeOfOperation.ctr(key, new aesjs.Counter(5));
  const encrypted = ctr.encrypt(aesjs.utils.utf8.toBytes(plaintext));

  const iv = new Uint8Array(16).fill(9);
  const block = aesjs.padding.pkcs7.pad(aesjs.utils.utf8.toBytes(plaintext));
  new aesjs.ModeOfOperation.cbc(key, iv).encrypt(block);
  return aesjs.utils.hex.fromBytes(encrypted);
}

export function aesWithCryptr(): string {
  const cryptr = new Cryptr('dummy-secret-for-samples', { pbkdf2Iterations: 100000, saltLength: 16 });
  return cryptr.decrypt(cryptr.encrypt(plaintext));
}

export async function aesWithJose(): Promise<string> {
  const key = await generateSecret('A256GCM');
  return new CompactEncrypt(new TextEncoder().encode(plaintext))
    .setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
    .encrypt(key);
}

export async function aesWithAwsEncryptionSdk(): Promise<Buffer> {
  const keyring = new RawAesKeyringNode({
    keyName: 'sample-key',
    keyNamespace: 'sample-namespace',
    unencryptedMasterKey: new Uint8Array(randomBytes(32)),
    wrappingSuite: RawAesWrappingSuiteIdentifier.AES256_GCM_IV12_TAG16_NO_PADDING,
  });
  const { encrypt } = buildClient(CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT);
  const { result } = await encrypt(keyring, plaintext, { encryptionContext: { purpose: 'sample' } });
  return result;
}

export async function aesWithReactNativeAesCrypto(): Promise<string> {
  const key = await RNAes.pbkdf2('dummy-password', 'dummy-salt', 5000, 256, 'sha512');
  const iv = await RNAes.randomKey(16);
  const ciphertext = await RNAes.encrypt(plaintext, key, iv, 'aes-256-cbc');
  return RNAes.decrypt(ciphertext, key, iv, 'aes-256-cbc');
}
