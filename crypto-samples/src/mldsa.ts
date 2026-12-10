import { generateKeyPair, generateKeyPairSync, createPrivateKey, sign, verify, webcrypto } from 'node:crypto';
import type { KeyObject, KeyPairKeyObjectResult } from 'node:crypto';
import * as nodeCrypto from 'crypto';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import * as nobleMlDsa from '@noble/post-quantum/ml-dsa.js';
import { createMLDSA65, createMLDSA87 } from '@oqs/liboqs-js';
import * as oqsSig from '@oqs/liboqs-js/sig';
import * as PQClean from 'pqclean';
import { sign as pqcleanSign } from 'pqclean';
import { generateKeyPair as joseGenerateKeyPair, importJWK, exportJWK, SignJWT, jwtVerify, CompactSign } from 'jose';
import { KMSClient, CreateKeyCommand, SignCommand, VerifyCommand } from '@aws-sdk/client-kms';
import { KeyManagementServiceClient } from '@google-cloud/kms';
import mldsa from 'mldsa-wasm';
import { cryptoSignKeypair, cryptoSignSignature, cryptoSignVerify, CryptoPublicKeyBytes, CryptoSecretKeyBytes, CryptoBytes } from '@theqrl/mldsa87';
import signBuilder from '@dashlane/pqc-sign-dilithium3-node';
import { dilithium } from 'dilithium-crystals';

type MlDsaKeyType = 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87';

declare module 'crypto' {
  function generateKeyPairSync(type: MlDsaKeyType): KeyPairKeyObjectResult;
  function generateKeyPair(
    type: MlDsaKeyType,
    callback: (err: Error | null, publicKey: KeyObject, privateKey: KeyObject) => void
  ): void;
  function createPrivateKey(key: { key: Buffer; format: 'raw-seed'; asymmetricKeyType: MlDsaKeyType }): KeyObject;
  interface KeyObject {
    export(options: { format: 'raw-seed' }): Buffer;
  }
}

const message = new TextEncoder().encode('synthetic sample payload');
const context = new TextEncoder().encode('sample-context');

export function mldsaWithNodeCrypto(): boolean {
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
  const seed = privateKey.export({ format: 'raw-seed' });
  const restored = createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-65' });
  const signature = sign(null, message, restored);
  return verify(null, message, publicKey, signature);
}

export function mldsaWithNodeCryptoCallback(): Promise<boolean> {
  return new Promise((resolve, reject) => {
    generateKeyPair('ml-dsa-87', (err, publicKey, privateKey) => {
      if (err) {
        reject(err);
        return;
      }
      const signature = sign(null, message, privateKey);
      resolve(verify(null, message, publicKey, signature));
    });
  });
}

export function mldsaWithNodeCryptoNamespace(): boolean {
  const keys = nodeCrypto.generateKeyPairSync('ml-dsa-44');
  const signature = nodeCrypto.sign(null, message, keys.privateKey);
  return nodeCrypto.verify(null, message, keys.publicKey, signature);
}

export async function mldsaWithWebCrypto(): Promise<boolean> {
  const { subtle } = webcrypto;
  const keyPair = (await subtle.generateKey({ name: 'ML-DSA-65' }, true, ['sign', 'verify'])) as webcrypto.CryptoKeyPair;
  const spki = await subtle.exportKey('spki', keyPair.publicKey);
  const publicKey = await subtle.importKey('spki', spki, 'ML-DSA-65', true, ['verify']);
  const signature = await subtle.sign({ name: 'ML-DSA-65', context }, keyPair.privateKey, message);
  return subtle.verify({ name: 'ML-DSA-65', context }, publicKey, signature, message);
}

export async function mldsaWithGlobalWebCrypto(): Promise<boolean> {
  const keyPair = (await globalThis.crypto.subtle.generateKey('ML-DSA-44', false, ['sign', 'verify'])) as CryptoKeyPair;
  const signature = await globalThis.crypto.subtle.sign('ML-DSA-44', keyPair.privateKey, message);
  return globalThis.crypto.subtle.verify('ML-DSA-44', keyPair.publicKey, signature, message);
}

export function mldsaWithNoblePostQuantum(): boolean {
  const seed = webcrypto.getRandomValues(new Uint8Array(32));
  const { secretKey, publicKey } = ml_dsa65.keygen(seed);
  const signature = ml_dsa65.sign(message, secretKey, { context });
  return ml_dsa65.verify(signature, message, publicKey, { context });
}

export function mldsaWithNoblePostQuantumParameterSets(): boolean {
  const small = ml_dsa44.keygen();
  const large = ml_dsa87.keygen();
  ml_dsa44.sign(message, small.secretKey);
  const signature = ml_dsa87.sign(message, large.secretKey, { extraEntropy: false });
  return ml_dsa87.verify(signature, message, ml_dsa87.getPublicKey(large.secretKey));
}

export function mldsaWithNoblePostQuantumNamespace(): boolean {
  const keys = nobleMlDsa.ml_dsa65.keygen();
  const signature = nobleMlDsa.ml_dsa65.sign(message, keys.secretKey);
  return nobleMlDsa.ml_dsa65.verify(signature, message, keys.publicKey);
}

export async function mldsaWithLiboqs(): Promise<boolean> {
  const signer = await createMLDSA65();
  const { publicKey, secretKey } = signer.generateKeyPair();
  const signature = signer.sign(message, secretKey);
  const isValid = signer.verify(message, signature, publicKey);
  signer.destroy();
  return isValid;
}

export async function mldsa87WithLiboqs(): Promise<boolean> {
  const signer = await createMLDSA87();
  const keys = signer.generateKeyPair();
  const signature = signer.sign(message, keys.secretKey);
  return signer.verify(message, signature, keys.publicKey);
}

export async function mldsaWithLiboqsSigSubpath(): Promise<boolean> {
  const signer = await oqsSig.createMLDSA44();
  const keys = signer.generateKeyPair();
  const signature = signer.sign(message, keys.secretKey);
  return signer.verify(message, signature, keys.publicKey);
}

export async function mldsaWithPQClean(): Promise<boolean> {
  const { publicKey, privateKey } = await PQClean.sign.generateKeyPair('ml-dsa-65');
  const signature = await privateKey.sign(message);
  return publicKey.verify(message, signature);
}

export async function mldsaWithPQCleanImportedKeys(): Promise<boolean> {
  const generated = await pqcleanSign.generateKeyPair('ml-dsa-87');
  const publicKey = new pqcleanSign.PublicKey('ml-dsa-87', generated.publicKey.export());
  const privateKey = new pqcleanSign.PrivateKey('ml-dsa-87', generated.privateKey.export());
  const signature = await privateKey.sign(message);
  return publicKey.verify(message, signature);
}

export async function mldsaWithJose(): Promise<string> {
  const { publicKey, privateKey } = await joseGenerateKeyPair('ML-DSA-65', { extractable: true });
  const jwt = await new SignJWT({ sub: 'sample-subject' })
    .setProtectedHeader({ alg: 'ML-DSA-65' })
    .setIssuedAt()
    .setExpirationTime('5m')
    .sign(privateKey);
  const { payload } = await jwtVerify(jwt, publicKey, { algorithms: ['ML-DSA-65'] });
  return String(payload.sub);
}

export async function mldsaWithJoseImportedJwk(): Promise<string> {
  const generated = await joseGenerateKeyPair('ML-DSA-44', { extractable: true });
  const jwk = await exportJWK(generated.privateKey);
  const privateKey = await importJWK(jwk, 'ML-DSA-44');
  return new CompactSign(message).setProtectedHeader({ alg: 'ML-DSA-44' }).sign(privateKey);
}

export async function mldsaWithAwsKms(): Promise<boolean> {
  const client = new KMSClient({ region: 'us-east-1' });
  const created = await client.send(
    new CreateKeyCommand({ KeySpec: 'ML_DSA_65', KeyUsage: 'SIGN_VERIFY', Description: 'synthetic sample key' })
  );
  const keyId = created.KeyMetadata?.KeyId ?? 'alias/sample-mldsa-key';
  const signed = await client.send(
    new SignCommand({ KeyId: keyId, Message: message, MessageType: 'RAW', SigningAlgorithm: 'ML_DSA_SHAKE_256' })
  );
  const verified = await client.send(
    new VerifyCommand({
      KeyId: keyId,
      Message: message,
      MessageType: 'RAW',
      Signature: signed.Signature,
      SigningAlgorithm: 'ML_DSA_SHAKE_256'
    })
  );
  return verified.SignatureValid === true;
}

export async function mldsaWithGoogleCloudKms(): Promise<Uint8Array | string | null | undefined> {
  const client = new KeyManagementServiceClient();
  const parent = client.keyRingPath('sample-project', 'global', 'sample-ring');
  const [cryptoKey] = await client.createCryptoKey({
    parent,
    cryptoKeyId: 'sample-mldsa-key',
    cryptoKey: {
      purpose: 'ASYMMETRIC_SIGN',
      versionTemplate: { algorithm: 'PQ_SIGN_ML_DSA_65', protectionLevel: 'SOFTWARE' }
    }
  });
  const [response] = await client.asymmetricSign({ name: `${cryptoKey.name}/cryptoKeyVersions/1`, data: message });
  return response.signature;
}

export async function mldsaWithMldsaWasm(): Promise<boolean> {
  const keyPair = await mldsa.generateKey({ name: 'ML-DSA-65' }, true, ['sign', 'verify']);
  const signature = await mldsa.sign({ name: 'ML-DSA-65', context }, keyPair.privateKey, message);
  return mldsa.verify({ name: 'ML-DSA-65', context }, keyPair.publicKey, signature, message);
}

export function mldsaWithTheQrl(): boolean {
  const publicKey = new Uint8Array(CryptoPublicKeyBytes);
  const secretKey = new Uint8Array(CryptoSecretKeyBytes);
  cryptoSignKeypair(null, publicKey, secretKey);
  const signature = new Uint8Array(CryptoBytes);
  cryptoSignSignature(signature, message, secretKey, true, context);
  return cryptoSignVerify(signature, message, publicKey, context);
}

export async function mldsaWithDashlane(): Promise<boolean> {
  const signer = await signBuilder();
  const { publicKey, privateKey } = await signer.keypair();
  const { signature } = await signer.sign(message, privateKey);
  return signer.verify(signature, message, publicKey);
}

export async function mldsaWithDilithiumCrystals(): Promise<boolean> {
  const keyPair = await dilithium.keyPair();
  const signature = await dilithium.signDetached(message, keyPair.privateKey);
  return dilithium.verifyDetached(signature, message, keyPair.publicKey);
}
