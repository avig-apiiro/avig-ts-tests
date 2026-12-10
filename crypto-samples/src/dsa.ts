import { createSign, createVerify, generateKeyPairSync } from 'node:crypto';
import * as crypto from 'crypto';
import { KJUR, KEYUTIL } from 'jsrsasign';

const message = 'synthetic sample payload';

export function dsaWithNodeCrypto(): boolean {
  const { privateKey, publicKey } = generateKeyPairSync('dsa', {
    modulusLength: 2048,
    divisorLength: 256
  });
  const signer = createSign('SHA256');
  signer.update(message);
  const signature = signer.sign(privateKey);
  const verifier = createVerify('SHA256');
  verifier.update(message);
  return verifier.verify(publicKey, signature);
}

export async function dsaWithNodeCryptoNamespace(): Promise<boolean> {
  const { privateKey, publicKey } = await new Promise<crypto.KeyPairKeyObjectResult>((resolve, reject) => {
    crypto.generateKeyPair('dsa', { modulusLength: 3072, divisorLength: 256 }, (error, publicKeyObject, privateKeyObject) => {
      if (error) {
        reject(error);
      } else {
        resolve({ publicKey: publicKeyObject, privateKey: privateKeyObject });
      }
    });
  });
  const data = Buffer.from(message, 'utf8');
  const signature = crypto.sign('sha256', data, { key: privateKey, dsaEncoding: 'ieee-p1363' });
  return crypto.verify('sha256', data, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature);
}

export function dsaWithJsrsasign(): boolean {
  const { privateKey, publicKey } = generateKeyPairSync('dsa', {
    modulusLength: 2048,
    divisorLength: 224,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  const signer = new KJUR.crypto.Signature({ alg: 'SHA256withDSA' });
  signer.init(privateKey);
  signer.updateString(message);
  const signatureHex = signer.sign();
  const verifier = new KJUR.crypto.Signature({ alg: 'SHA256withDSA' });
  verifier.init(publicKey);
  verifier.updateString(message);
  return verifier.verify(signatureHex);
}

export function dsaWithJsrsasignDsaClass(privateKeyPem: string, hP: string, hQ: string, hG: string, hY: string): boolean {
  const signingKey = KEYUTIL.getKey(privateKeyPem) as KJUR.crypto.DSA;
  const messageHashHex = KJUR.crypto.Util.sha256(message);
  const signatureHex = signingKey.signWithMessageHash(messageHashHex);
  const verifier = new KJUR.crypto.DSA();
  verifier.setPublicHex(hP, hQ, hG, hY);
  return verifier.verifyWithMessageHash(messageHashHex, signatureHex);
}
