import { createCipheriv, createDecipheriv, generateKeyPairSync, randomBytes } from 'node:crypto';
import * as crypto from 'crypto';
import forge from 'node-forge';
import CryptoJS from 'crypto-js';
import { TripleDES } from 'crypto-js';
import TripleDesCipher from 'crypto-js/tripledes';
import { KEYUTIL } from 'jsrsasign';

const plaintext = 'synthetic sample payload';

export function desedeWithNodeCrypto(): string {
  const key = randomBytes(24);
  const iv = randomBytes(8);
  const cipher = createCipheriv('des-ede3-cbc', key, iv);
  cipher.setAutoPadding(true);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const decipher = createDecipheriv('des-ede3-cbc', key, iv);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

export function desedeTwoKeyEcbWithNodeCryptoNamespace(): Buffer {
  const key = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('DES-EDE-ECB', key, null);
  cipher.setAutoPadding(false);
  const block = Buffer.alloc(8, 0x41);
  return Buffer.concat([cipher.update(block), cipher.final()]);
}

export function desedePrivateKeyEncryptionWithNodeCrypto(): { generated: string; exported: string } {
  const passphrase = randomBytes(16).toString('hex');
  const generated = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem', cipher: 'des-ede3-cbc', passphrase }
  }).privateKey;
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const exported = privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'des-ede3-cbc', passphrase }).toString();
  return { generated, exported };
}

export function desedeWithForge(): string {
  const key = forge.random.getBytesSync(24);
  const iv = forge.random.getBytesSync(8);
  const cipher = forge.cipher.createCipher('3DES-CBC', key);
  cipher.start({ iv });
  cipher.update(forge.util.createBuffer(plaintext, 'utf8'));
  cipher.finish();
  const decipher = forge.cipher.createDecipher('3DES-CBC', key);
  decipher.start({ iv });
  decipher.update(cipher.output);
  decipher.finish();
  return decipher.output.toString();
}

export function desedeKeyStoreWithForge(): { pem: string; p12: string } {
  const password = forge.util.bytesToHex(forge.random.getBytesSync(16));
  const keys = forge.pki.rsa.generateKeyPair({ bits: 2048 });
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = '01';
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date(Date.now() + 24 * 60 * 60 * 1000);
  const attrs = [{ name: 'commonName', value: 'sample.invalid' }];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  const pem = forge.pki.encryptRsaPrivateKey(keys.privateKey, password, { algorithm: '3des' });
  const p12Asn1 = forge.pkcs12.toPkcs12Asn1(keys.privateKey, cert, password, { algorithm: '3des' });
  return { pem, p12: forge.util.encode64(forge.asn1.toDer(p12Asn1).getBytes()) };
}

export function desedeWithCryptoJs(): string {
  const key = CryptoJS.lib.WordArray.random(24);
  const iv = CryptoJS.lib.WordArray.random(8);
  const encrypted = CryptoJS.TripleDES.encrypt(plaintext, key, {
    iv,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7
  });
  return CryptoJS.TripleDES.decrypt(encrypted, key, { iv, mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 }).toString(CryptoJS.enc.Utf8);
}

export function desedeWithCryptoJsNamedImport(): string {
  const key = CryptoJS.lib.WordArray.random(24);
  const encrypted = TripleDES.encrypt(plaintext, key, { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.Pkcs7 });
  return TripleDES.decrypt(encrypted, key, { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.Pkcs7 }).toString(CryptoJS.enc.Utf8);
}

export function desedeWithCryptoJsSubImport(): string {
  const key = CryptoJS.lib.WordArray.random(24);
  const iv = CryptoJS.lib.WordArray.random(8);
  const encrypted = TripleDesCipher.encrypt(plaintext, key, { iv, mode: CryptoJS.mode.CFB, padding: CryptoJS.pad.NoPadding });
  return TripleDesCipher.decrypt(encrypted, key, { iv, mode: CryptoJS.mode.CFB, padding: CryptoJS.pad.NoPadding }).toString(CryptoJS.enc.Utf8);
}

export function desedeWithJsrsasign(): string {
  const passcode = randomBytes(16).toString('hex');
  const { prvKeyObj } = KEYUTIL.generateKeypair('RSA', 2048);
  return KEYUTIL.getPEM(prvKeyObj, 'PKCS5PRV', passcode, 'DES-EDE3-CBC');
}
