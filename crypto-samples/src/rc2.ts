import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import * as crypto from 'crypto';
import nodeCrypto from 'node:crypto';
import forge from 'node-forge';

// RC2 lives in the OpenSSL legacy provider: run with `node --openssl-legacy-provider`
const plaintext = 'synthetic sample payload';

export function rc2WithNodeCrypto(): string {
  const key = randomBytes(16);
  const iv = randomBytes(8);
  const cipher = createCipheriv('rc2-cbc', key, iv);
  cipher.setAutoPadding(true);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = createDecipheriv('rc2-cbc', key, iv);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

export function rc2EcbWithNodeCryptoNamespace(): Buffer {
  const key = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('RC2-ECB', key, null);
  cipher.setAutoPadding(false);
  const block = Buffer.alloc(8, 0x41);
  return Buffer.concat([cipher.update(block), cipher.final()]);
}

export function rc2With40BitKeyWithNodeCryptoDefault(): string {
  const key = nodeCrypto.randomBytes(5);
  const iv = nodeCrypto.randomBytes(8);
  const cipher = nodeCrypto.createCipheriv('rc2-40-cbc', key, iv);
  return Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]).toString('base64');
}

export function rc2KeyScheduleWithForge(): string {
  const key = forge.random.getBytesSync(16);
  const expandedKey = forge.rc2.expandKey(key, 64);
  return expandedKey.toHex();
}

export function rc2WithForge(): string {
  const key = forge.random.getBytesSync(16);
  const iv = forge.random.getBytesSync(8);
  const cipher = forge.rc2.createEncryptionCipher(key, 128);
  cipher.start(iv);
  cipher.update(forge.util.createBuffer(plaintext, 'utf8'));
  cipher.finish();
  const decipher = forge.rc2.createDecryptionCipher(key, 128);
  decipher.start(iv);
  decipher.update(cipher.output);
  decipher.finish();
  return decipher.output.toString();
}
