import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import * as crypto from 'crypto';
import CryptoJS from 'crypto-js';
import { Blowfish as CryptoJsBlowfish } from 'crypto-js';
import BlowfishCipher from 'crypto-js/blowfish';
import ECB from 'crypto-js/mode-ecb';
import Pkcs7 from 'crypto-js/pad-pkcs7';
import * as egoroof from 'egoroof-blowfish';
import BlowfishNode from 'blowfish-node';
import { Blowfish } from 'javascript-blowfish';

export function blowfishWithNodeCrypto(plaintext: string): string {
  const key = randomBytes(16);
  const iv = randomBytes(8);
  const cipher = createCipheriv('bf-cbc', key, iv);
  cipher.setAutoPadding(true);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = createDecipheriv('bf-cbc', key, iv);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

export function blowfishWithNodeCryptoNamespace(block: Buffer): Buffer {
  const key = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('bf-ecb', key, null);
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(block), cipher.final()]);
}

export function blowfishWithCryptoJs(plaintext: string): string {
  const key = CryptoJS.lib.WordArray.random(16);
  const iv = CryptoJS.lib.WordArray.random(8);
  const encrypted = CryptoJS.Blowfish.encrypt(plaintext, key, {
    iv,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7
  });
  const decrypted = CryptoJS.Blowfish.decrypt(encrypted, key, { iv, mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 });
  return decrypted.toString(CryptoJS.enc.Utf8);
}

export function blowfishWithCryptoJsNamedImport(plaintext: string): string {
  const key = CryptoJS.lib.WordArray.random(16);
  const iv = CryptoJS.lib.WordArray.random(8);
  const encrypted = CryptoJsBlowfish.encrypt(plaintext, key, { iv, mode: CryptoJS.mode.CFB, padding: CryptoJS.pad.NoPadding });
  return encrypted.toString();
}

export function blowfishWithCryptoJsSubmodule(plaintext: string): string {
  const key = CryptoJS.lib.WordArray.random(16);
  const encrypted = BlowfishCipher.encrypt(plaintext, key, { mode: ECB, padding: Pkcs7 });
  return encrypted.toString();
}

export function blowfishWithEgoroofBlowfish(plaintext: string): string {
  const bf = new egoroof.Blowfish(randomBytes(16), egoroof.Blowfish.MODE.CBC, egoroof.Blowfish.PADDING.PKCS5);
  bf.setIv(randomBytes(8));
  const encoded = bf.encode(plaintext);
  return bf.decode(encoded, egoroof.Blowfish.TYPE.STRING);
}

export function blowfishWithBlowfishNode(plaintext: string): string {
  const bf = new BlowfishNode(randomBytes(16), BlowfishNode.MODE.ECB, BlowfishNode.PADDING.NULL);
  return bf.encodeToBase64(plaintext);
}

export function blowfishWithJavascriptBlowfish(plaintext: string): string {
  const key = randomBytes(16).toString('hex');
  const iv = randomBytes(4).toString('hex');
  const bf = new Blowfish(key, 'cbc');
  const encrypted = bf.encrypt(plaintext, iv);
  return bf.base64Encode(encrypted);
}
