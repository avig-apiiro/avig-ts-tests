'use strict';

const { generateKeyPairSync, sign, verify } = require('node:crypto');
const nodeCrypto = require('crypto');
const { slh_dsa_sha2_128s } = require('@noble/post-quantum/slh-dsa.js');
const slhDsa = require('@noble/post-quantum/slh-dsa.js');
const { sphincs } = require('sphincs');
const { superSphincs } = require('supersphincs');
const PQClean = require('pqclean');
const { Sign } = require('pqclean');

const message = Buffer.from('synthetic sample payload');

function sphincsplusWithNodeCrypto() {
  const { publicKey, privateKey } = generateKeyPairSync('slh-dsa-sha2-256s');
  const signature = sign(null, message, privateKey);
  return verify(null, message, publicKey, signature);
}

function sphincsplusWithNodeCryptoCallback() {
  return new Promise((resolve, reject) => {
    nodeCrypto.generateKeyPair('slh-dsa-shake-192f', {}, (err, publicKey, privateKey) => {
      if (err) {
        reject(err);
        return;
      }
      const signature = nodeCrypto.sign(null, message, privateKey);
      resolve(nodeCrypto.verify(null, message, publicKey, signature));
    });
  });
}

function sphincsplusWithNoblePostQuantum() {
  const keys = slh_dsa_sha2_128s.keygen();
  const signature = slh_dsa_sha2_128s.sign(message, keys.secretKey);
  return slh_dsa_sha2_128s.verify(signature, message, keys.publicKey);
}

function sphincsplusWithNoblePostQuantumNamespace() {
  const keys = slhDsa.slh_dsa_shake_128f.keygen();
  const signature = slhDsa.slh_dsa_shake_128f.sign(message, keys.secretKey);
  return slhDsa.slh_dsa_shake_128f.verify(signature, message, keys.publicKey);
}

async function sphincsplusWithSphincs() {
  const keyPair = await sphincs.keyPair();
  const signature = await sphincs.signDetached(message, keyPair.privateKey);
  return sphincs.verifyDetached(signature, message, keyPair.publicKey);
}

async function sphincsplusWithSuperSphincs() {
  const keyPair = await superSphincs.keyPair();
  const signed = await superSphincs.sign(message, keyPair.privateKey);
  return superSphincs.open(signed, keyPair.publicKey);
}

async function sphincsplusWithPQClean() {
  const { publicKey, privateKey } = await PQClean.sign.generateKeyPair('sphincs-sha2-128f-simple');
  const signature = await privateKey.sign(message);
  return publicKey.verify(message, signature);
}

async function sphincsplusWithPQCleanImportedKeys() {
  const generated = await PQClean.sign.generateKeyPair('sphincs-shake-256s-simple');
  const publicKey = new PQClean.sign.PublicKey('sphincs-shake-256s-simple', generated.publicKey.export());
  const privateKey = new PQClean.sign.PrivateKey('sphincs-shake-256s-simple', generated.privateKey.export());
  const signature = await privateKey.sign(message);
  return publicKey.verify(message, signature);
}

function sphincsplusWithPQCleanClassic() {
  const signer = new Sign('sphincs-sha2-192s-simple');
  const { publicKey, privateKey } = signer.keypair();
  const signature = signer.sign(privateKey, message);
  return signer.verify(publicKey, message, signature);
}

module.exports = {
  sphincsplusWithNodeCrypto,
  sphincsplusWithNodeCryptoCallback,
  sphincsplusWithNoblePostQuantum,
  sphincsplusWithNoblePostQuantumNamespace,
  sphincsplusWithSphincs,
  sphincsplusWithSuperSphincs,
  sphincsplusWithPQClean,
  sphincsplusWithPQCleanImportedKeys,
  sphincsplusWithPQCleanClassic,
};
