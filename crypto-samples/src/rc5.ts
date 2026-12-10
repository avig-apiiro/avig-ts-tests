import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import * as crypto from 'crypto';
import nodeCrypto from 'node:crypto';
import RC5 from 'rc5';

// OpenSSL ships RC5 disabled by default: these node:crypto calls need an OpenSSL built with enable-rc5
const plaintext = 'synthetic sample payload';

export function rc5WithNodeCrypto(): string {
  const key = randomBytes(16);
  const iv = randomBytes(8);
  const cipher = createCipheriv('rc5-cbc', key, iv);
  cipher.setAutoPadding(true);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = createDecipheriv('rc5-cbc', key, iv);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

export function rc5EcbWithNodeCryptoNamespace(): Buffer {
  const key = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('RC5-ECB', key, null);
  cipher.setAutoPadding(false);
  const block = Buffer.alloc(8, 0x41);
  return Buffer.concat([cipher.update(block), cipher.final()]);
}

export function rc5OfbWithNodeCryptoDefault(): string {
  const key = nodeCrypto.randomBytes(16);
  const iv = nodeCrypto.randomBytes(8);
  const cipher = nodeCrypto.createCipheriv('rc5-ofb', key, iv);
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]).toString('base64');
}

export function rc5WithRc5Package(): string {
  const key = randomBytes(16).toString('hex');
  const wordSize = 32;
  const rounds = 12;
  const rc5 = new RC5(key, wordSize, rounds);
  const encrypted = rc5.encrypt(Buffer.from(plaintext, 'utf8'));
  return rc5.decrypt(encrypted, { trim: true }).toString('utf8');
}
