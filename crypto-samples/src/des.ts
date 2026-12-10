import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import * as crypto from 'crypto';
import forge from 'node-forge';
import CryptoJS from 'crypto-js';

const plaintext = 'synthetic sample payload';

export function desWithNodeCrypto(): string {
  const key = randomBytes(8);
  const iv = randomBytes(8);
  const cipher = createCipheriv('des-cbc', key, iv);
  cipher.setAutoPadding(true);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = createDecipheriv('des-cbc', key, iv);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

export function desEcbWithNodeCryptoNamespace(): Buffer {
  const key = crypto.randomBytes(8);
  const cipher = crypto.createCipheriv('DES-ECB', key, null);
  cipher.setAutoPadding(false);
  const block = Buffer.alloc(8, 0x41);
  return Buffer.concat([cipher.update(block), cipher.final()]);
}

export function desWithForge(): string {
  const key = forge.random.getBytesSync(8);
  const iv = forge.random.getBytesSync(8);
  const cipher = forge.cipher.createCipher('DES-CBC', key);
  cipher.start({ iv });
  cipher.update(forge.util.createBuffer(plaintext, 'utf8'));
  cipher.finish();
  const decipher = forge.cipher.createDecipher('DES-CBC', key);
  decipher.start({ iv });
  decipher.update(cipher.output);
  decipher.finish();
  return decipher.output.toString();
}

export function desWithCryptoJs(): string {
  const key = CryptoJS.lib.WordArray.random(8);
  const iv = CryptoJS.lib.WordArray.random(8);
  const encrypted = CryptoJS.DES.encrypt(plaintext, key, {
    iv,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7
  });
  return CryptoJS.DES.decrypt(encrypted, key, { iv, mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 }).toString(CryptoJS.enc.Utf8);
}
