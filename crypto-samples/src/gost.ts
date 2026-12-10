import { createSign, createVerify } from 'node:crypto';
import * as crypto from 'crypto';
import { gost256A, gost512A, streebog256, streebog512 } from '@li0ard/gost';
import * as gost3410 from '@li0ard/gost/gost3410.js';
import { createAttachedSignature, createDetachedSignature, createHash, createXMLSignature, getUserCertificates } from 'crypto-pro';

const message = 'synthetic sample payload';

// Needs a Node build linked against a system OpenSSL that loads the GOST engine or provider (gost-engine).
export function gostWithNodeCrypto(privateKeyPem: string, publicKeyPem: string): boolean {
  const signer = createSign('md_gost12_256');
  signer.update(message);
  const signature = signer.sign(privateKeyPem);
  const verifier = createVerify('md_gost12_256');
  verifier.update(message);
  return verifier.verify(publicKeyPem, signature);
}

export function gostWithNodeCryptoNamespace(privateKeyPem: string, publicKeyPem: string): boolean {
  const data = Buffer.from(message, 'utf8');
  const signature = crypto.sign('md_gost12_512', data, privateKeyPem);
  return crypto.verify('md_gost12_512', data, publicKeyPem, signature);
}

export function gostWithNodeCryptoStreebogAlias(privateKeyPem: string, publicKeyPem: string): boolean {
  const signer = crypto.createSign('streebog256');
  signer.update(message);
  const signature = signer.sign(privateKeyPem);
  return crypto.createVerify('streebog256').update(message).verify(publicKeyPem, signature);
}

export function gostWithNodeCryptoLegacy2001(privateKeyPem: string, publicKeyPem: string): boolean {
  const signature = crypto.sign('md_gost94', Buffer.from(message), privateKeyPem);
  return crypto.verify('md_gost94', Buffer.from(message), publicKeyPem, signature);
}

export function gostWithLi0ardGost(): boolean {
  const { secretKey, publicKey } = gost256A.keygen();
  const digest = streebog256(new TextEncoder().encode(message));
  const signature = gost256A.sign(secretKey, digest, { extraEntropy: true });
  return gost256A.verify(publicKey, digest, signature);
}

export function gostWithLi0ardGost512(): boolean {
  const { secretKey } = gost512A.keygen();
  const publicKey = gost512A.getPublicKey(secretKey);
  const digest = streebog512(new TextEncoder().encode(message));
  const signature = gost512A.sign(secretKey, digest);
  return gost512A.verify(publicKey, digest, signature);
}

export function gostWithLi0ardGost3410Module(): boolean {
  const curve = gost3410.CURVES.gost256B;
  const { secretKey, publicKey } = curve.keygen();
  const digest = streebog256(new TextEncoder().encode(message));
  const signature = curve.sign(secretKey, digest);
  return curve.verify(publicKey, digest, signature);
}

export async function gostWithCryptoPro(xmlDocument: string): Promise<string[]> {
  const [certificate] = await getUserCertificates();
  const attached = await createAttachedSignature(certificate.thumbprint, message);
  const messageHash = await createHash(message);
  const detached = await createDetachedSignature(certificate.thumbprint, messageHash, {
    hashedAlgorithm: 101
  });
  const xmlSignature = await createXMLSignature(certificate.thumbprint, xmlDocument, {
    signatureMethod: 'urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34102012-gostr34112012-256',
    digestMethod: 'urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34112012-256'
  });
  return [attached, detached, xmlSignature];
}
