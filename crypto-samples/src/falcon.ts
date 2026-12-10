import { falcon512, falcon1024, falcon512padded } from '@noble/post-quantum/falcon.js';
import * as nobleFalcon from '@noble/post-quantum/falcon.js';
import { createFalcon512, createFalcon1024, createFalconPadded512 } from '@oqs/liboqs-js';
import * as oqsSig from '@oqs/liboqs-js/sig';
import { falcon } from 'falcon-crypto';
import * as PQClean from 'pqclean';
import { sign as pqcleanSign } from 'pqclean';
import { randomBytes } from 'node:crypto';

const message = new TextEncoder().encode('synthetic sample payload');

export function falconWithNoblePostQuantum(): boolean {
  const seed = randomBytes(48);
  const { secretKey, publicKey } = falcon512.keygen(seed);
  const signature = falcon512.sign(message, secretKey);
  return falcon512.verify(signature, message, publicKey);
}

export function falcon1024WithNoblePostQuantum(): boolean {
  const keys = falcon1024.keygen();
  const signature = falcon1024.sign(message, keys.secretKey);
  const padded = falcon512padded.keygen();
  falcon512padded.sign(message, padded.secretKey);
  return falcon1024.verify(signature, message, keys.publicKey);
}

export function falconAttachedWithNoblePostQuantumNamespace(): Uint8Array {
  const keys = nobleFalcon.falcon1024padded.keygen();
  const sealed = nobleFalcon.falcon1024padded.attached.seal(message, keys.secretKey);
  return nobleFalcon.falcon1024padded.attached.open(sealed, keys.publicKey);
}

export async function falconWithLiboqs(): Promise<boolean> {
  const signer = await createFalcon512();
  const { publicKey, secretKey } = signer.generateKeyPair();
  const signature = signer.sign(message, secretKey);
  const isValid = signer.verify(message, signature, publicKey);
  signer.destroy();
  return isValid;
}

export async function falcon1024WithLiboqs(): Promise<boolean> {
  const signer = await createFalcon1024();
  const padded = await createFalconPadded512();
  const keys = signer.generateKeyPair();
  const signature = signer.sign(message, keys.secretKey);
  padded.destroy();
  return signer.verify(message, signature, keys.publicKey);
}

export async function falconWithLiboqsSigSubpath(): Promise<boolean> {
  const signer = await oqsSig.createFalconPadded1024();
  const keys = signer.generateKeyPair();
  const signature = signer.sign(message, keys.secretKey);
  return signer.verify(message, signature, keys.publicKey);
}

export async function falconWithFalconCrypto(): Promise<boolean> {
  const keyPair = await falcon.keyPair();
  const signed = await falcon.sign(message, keyPair.privateKey);
  await falcon.open(signed, keyPair.publicKey);
  const signature = await falcon.signDetached(message, keyPair.privateKey);
  return falcon.verifyDetached(signature, message, keyPair.publicKey);
}

export async function falconWithPQClean(): Promise<boolean> {
  const { publicKey, privateKey } = await PQClean.sign.generateKeyPair('falcon-512');
  const signature = await privateKey.sign(message);
  return publicKey.verify(message, signature);
}

export async function falconWithPQCleanImportedKeys(): Promise<boolean> {
  const generated = await pqcleanSign.generateKeyPair('falcon-padded-1024');
  const publicKey = new pqcleanSign.PublicKey('falcon-padded-1024', generated.publicKey.export());
  const privateKey = new pqcleanSign.PrivateKey('falcon-padded-1024', generated.privateKey.export());
  const signature = await privateKey.sign(message);
  return publicKey.verify(message, signature);
}
