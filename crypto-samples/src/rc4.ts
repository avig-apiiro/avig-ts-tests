import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import * as crypto from 'crypto';
import CryptoJS from 'crypto-js';
import { RC4Drop, enc, lib } from 'crypto-js';
import RC4 from 'crypto-js/rc4';
import arc4 from 'arc4';

const RC4_KEY_BYTES = 16;
const RC4_40_KEY_BYTES = 5;
const plaintext = 'synthetic sample payload';

// RC4 lives in the OpenSSL 3 legacy provider: run with --openssl-legacy-provider on Node.js 17+
export function rc4WithNodeCrypto(): string {
  const key = randomBytes(RC4_KEY_BYTES);
  const cipher = createCipheriv('rc4', key, null);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = createDecipheriv('rc4', key, null);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

export function rc4With40BitKeyNodeCryptoNamespace(): Buffer {
  const key = crypto.randomBytes(RC4_40_KEY_BYTES);
  const cipher = crypto.createCipheriv('RC4-40', key, null);
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
}

export function rc4WithCryptoJs(): string {
  const key = CryptoJS.lib.WordArray.random(RC4_KEY_BYTES);
  const encrypted = CryptoJS.RC4.encrypt(plaintext, key);
  return CryptoJS.RC4.decrypt(encrypted, key).toString(CryptoJS.enc.Utf8);
}

export function rc4WithCryptoJsSubmodule(): string {
  const key = lib.WordArray.random(RC4_KEY_BYTES);
  const encrypted = RC4.encrypt(plaintext, key);
  return RC4.decrypt(encrypted, key).toString(enc.Utf8);
}

export function rc4DropWithCryptoJs(): string {
  const key = lib.WordArray.random(RC4_KEY_BYTES);
  const encrypted = RC4Drop.encrypt(plaintext, key, { drop: 3072 / 4 });
  return RC4Drop.decrypt(encrypted, key, { drop: 3072 / 4 }).toString(enc.Utf8);
}

export function rc4WithArc4(): string {
  const cipher = arc4('arc4', randomBytes(RC4_KEY_BYTES));
  const encoded = cipher.encodeString(plaintext, 'utf8', 'hex');
  return cipher.decodeString(encoded, 'hex', 'utf8');
}

export function rc4WithArc4Normal(): Buffer {
  const cipher = arc4.normal('arc4', randomBytes(RC4_KEY_BYTES));
  return cipher.encodeBuffer(Buffer.from(plaintext, 'utf8'));
}
