import { generateKeyPair, generateKeyPairSync, sign, verify, createPrivateKey, KeyObject } from 'node:crypto';
import * as nodeCrypto from 'crypto';
import crypto from 'node:crypto';
import { slh_dsa_sha2_128f, slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';
import * as slhDsa from '@noble/post-quantum/slh-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { createSlhDsaSha2128f, createSlhDsaShake256s } from '@oqs/liboqs-js';
import * as oqsSig from '@oqs/liboqs-js/sig';
import { sphincs } from 'sphincs';
import { superSphincs } from 'supersphincs';
import { KeyManagementServiceClient } from '@google-cloud/kms';

const message = new TextEncoder().encode('synthetic sample payload');

export function sphincsplusWithNodeCrypto(): boolean {
  const { publicKey, privateKey } = generateKeyPairSync('slh-dsa-sha2-128f');
  const signature = sign(null, message, privateKey);
  return verify(null, message, publicKey, signature);
}

export function sphincsplusWithNodeCryptoPem(): boolean {
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync('slh-dsa-shake-256s', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const reloaded: KeyObject = createPrivateKey(privateKey);
  const signature = nodeCrypto.sign(null, message, reloaded);
  return nodeCrypto.verify(null, message, publicKey, signature);
}

export function sphincsplusWithNodeCryptoCallback(): Promise<boolean> {
  return new Promise((resolve, reject) => {
    generateKeyPair('slh-dsa-shake-128s', {}, (err, publicKey, privateKey) => {
      if (err) {
        reject(err);
        return;
      }
      const signature = crypto.sign(null, message, privateKey);
      resolve(crypto.verify(null, message, publicKey, signature));
    });
  });
}

export function sphincsplusWithNoblePostQuantum(): boolean {
  const keys = slh_dsa_sha2_128f.keygen();
  const signature = slh_dsa_sha2_128f.sign(message, keys.secretKey, { context: new Uint8Array([1, 2, 3]) });
  return slh_dsa_sha2_128f.verify(signature, message, keys.publicKey, { context: new Uint8Array([1, 2, 3]) });
}

export function sphincsplusWithNoblePostQuantumPrehash(): boolean {
  const keys = slh_dsa_shake_256s.keygen(new Uint8Array(96).fill(7));
  const hashSigner = slh_dsa_shake_256s.prehash(sha256);
  const signature = hashSigner.sign(message, keys.secretKey);
  return hashSigner.verify(signature, message, keys.publicKey);
}

export function sphincsplusWithNoblePostQuantumNamespace(): boolean {
  const keys = slhDsa.slh_dsa_sha2_192s.keygen();
  const publicKey = slhDsa.slh_dsa_sha2_192s.getPublicKey(keys.secretKey);
  const signature = slhDsa.slh_dsa_sha2_192s.sign(message, keys.secretKey, { extraEntropy: false });
  return slhDsa.slh_dsa_sha2_192s.verify(signature, message, publicKey);
}

export async function sphincsplusWithLiboqs(): Promise<boolean> {
  const signer = await createSlhDsaSha2128f();
  const { publicKey, secretKey } = signer.generateKeyPair();
  const signature = signer.sign(message, secretKey);
  const isValid = signer.verify(message, signature, publicKey);
  signer.destroy();
  return isValid;
}

export async function sphincsplusWithLiboqsShake(): Promise<boolean> {
  const signer = await createSlhDsaShake256s();
  const keys = signer.generateKeyPair();
  const signature = signer.sign(message, keys.secretKey);
  return signer.verify(message, signature, keys.publicKey);
}

export async function sphincsplusWithLiboqsSigSubpath(): Promise<boolean> {
  const signer = await oqsSig.createSlhDsaSha2256f();
  const keys = signer.generateKeyPair();
  const signature = signer.sign(message, keys.secretKey);
  return signer.verify(message, signature, keys.publicKey);
}

export async function sphincsplusWithSphincs(): Promise<boolean> {
  const keyPair = await sphincs.keyPair();
  const signed = await sphincs.sign(message, keyPair.privateKey);
  await sphincs.open(signed, keyPair.publicKey);
  const signature = await sphincs.signDetached(message, keyPair.privateKey);
  return sphincs.verifyDetached(signature, message, keyPair.publicKey);
}

export async function sphincsplusWithSuperSphincs(): Promise<boolean> {
  const keyPair = await superSphincs.keyPair();
  const signature = await superSphincs.signDetached(message, keyPair.privateKey);
  const exported = await superSphincs.exportKeys(keyPair);
  return superSphincs.verifyDetached(signature, message, { public: { combined: exported.public.combined } });
}

export async function sphincsplusWithGoogleCloudKms(): Promise<Uint8Array | string | null | undefined> {
  const client = new KeyManagementServiceClient();
  const parent = client.keyRingPath('sample-project', 'global', 'sample-key-ring');
  const [cryptoKey] = await client.createCryptoKey({
    parent,
    cryptoKeyId: 'sample-slh-dsa-key',
    cryptoKey: {
      purpose: 'ASYMMETRIC_SIGN',
      versionTemplate: { algorithm: 'PQ_SIGN_SLH_DSA_SHA2_128S' },
    },
  });
  await client.createCryptoKey({
    parent,
    cryptoKeyId: 'sample-hash-slh-dsa-key',
    cryptoKey: {
      purpose: 'ASYMMETRIC_SIGN',
      versionTemplate: { algorithm: 'PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256' },
    },
  });
  const [response] = await client.asymmetricSign({
    name: `${cryptoKey.name}/cryptoKeyVersions/1`,
    data: message,
  });
  return response.signature;
}
