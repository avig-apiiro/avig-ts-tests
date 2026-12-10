'use strict';

const { generateKeyPairSync, sign, verify } = require('node:crypto');
const nodeCrypto = require('crypto');
const { subtle } = require('crypto').webcrypto;
const { ml_dsa65 } = require('@noble/post-quantum/ml-dsa.js');
const { createMLDSA44 } = require('@oqs/liboqs-js');
const PQClean = require('pqclean');
const { Sign } = require('pqclean');
const jose = require('jose');
const { KMSClient, SignCommand } = require('@aws-sdk/client-kms');
const dilithiumReady = require('dilithium-crystals-js');
const dilithium5 = require('@theqrl/dilithium5');

const message = Buffer.from('synthetic sample payload');

function mldsaWithNodeCrypto() {
  const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-44');
  const signature = sign(null, message, privateKey);
  return verify(null, message, publicKey, signature);
}

function mldsaWithNodeCryptoNamespace() {
  const keys = nodeCrypto.generateKeyPairSync('ml-dsa-87');
  const signature = nodeCrypto.sign(null, message, keys.privateKey);
  return nodeCrypto.verify(null, message, keys.publicKey, signature);
}

async function mldsaWithWebCrypto() {
  const keyPair = await subtle.generateKey({ name: 'ML-DSA-87' }, true, ['sign', 'verify']);
  const signature = await subtle.sign('ML-DSA-87', keyPair.privateKey, message);
  return subtle.verify('ML-DSA-87', keyPair.publicKey, signature, message);
}

function mldsaWithNoblePostQuantum() {
  const keys = ml_dsa65.keygen(nodeCrypto.randomBytes(32));
  const signature = ml_dsa65.sign(message, keys.secretKey);
  return ml_dsa65.verify(signature, message, keys.publicKey);
}

async function mldsaWithLiboqs() {
  const signer = await createMLDSA44();
  const keys = signer.generateKeyPair();
  const signature = signer.sign(message, keys.secretKey);
  const isValid = signer.verify(message, signature, keys.publicKey);
  signer.destroy();
  return isValid;
}

function mldsaWithPQCleanClassic() {
  const signer = new Sign('ml-dsa-44');
  const { publicKey, privateKey } = signer.keypair();
  const signature = signer.sign(privateKey, message);
  return signer.verify(publicKey, message, signature);
}

async function mldsaWithPQClean() {
  const { publicKey, privateKey } = await PQClean.sign.generateKeyPair('ml-dsa-65');
  const signature = await privateKey.sign(message);
  return publicKey.verify(message, signature);
}

async function mldsaWithJose() {
  const { publicKey, privateKey } = await jose.generateKeyPair('ML-DSA-87');
  const jws = await new jose.CompactSign(message).setProtectedHeader({ alg: 'ML-DSA-87' }).sign(privateKey);
  const { payload } = await jose.compactVerify(jws, publicKey, { algorithms: ['ML-DSA-87'] });
  return Buffer.from(payload).equals(message);
}

async function mldsaWithAwsKms() {
  const client = new KMSClient({ region: 'us-east-1' });
  const result = await client.send(
    new SignCommand({
      KeyId: 'alias/sample-mldsa-key',
      Message: message,
      MessageType: 'RAW',
      SigningAlgorithm: 'ML_DSA_SHAKE_256'
    })
  );
  return result.Signature;
}

async function mldsaWithDilithiumCrystalsJs() {
  const dilithium = await dilithiumReady;
  const kind = 1;
  const { publicKey, privateKey } = dilithium.generateKeys(kind);
  const { signature } = dilithium.sign(message, privateKey, kind);
  const { result } = dilithium.verify(signature, message, publicKey, kind);
  return result === 0;
}

function mldsaWithTheQrlDilithium5() {
  const publicKey = new Uint8Array(dilithium5.CryptoPublicKeyBytes);
  const secretKey = new Uint8Array(dilithium5.CryptoSecretKeyBytes);
  dilithium5.cryptoSignKeypair(null, publicKey, secretKey);
  const signature = new Uint8Array(dilithium5.CryptoBytes);
  dilithium5.cryptoSignSignature(signature, message, secretKey, false);
  return dilithium5.cryptoSignVerify(signature, message, publicKey);
}

module.exports = {
  mldsaWithNodeCrypto,
  mldsaWithNodeCryptoNamespace,
  mldsaWithWebCrypto,
  mldsaWithNoblePostQuantum,
  mldsaWithLiboqs,
  mldsaWithPQCleanClassic,
  mldsaWithPQClean,
  mldsaWithJose,
  mldsaWithAwsKms,
  mldsaWithDilithiumCrystalsJs,
  mldsaWithTheQrlDilithium5
};
