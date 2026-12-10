'use strict';

const { randomBytes } = require('node:crypto');
const { falcon512 } = require('@noble/post-quantum/falcon.js');
const { getKernel } = require('falcon-sign');
const falconSign = require('falcon-sign');
const PQClean = require('pqclean');
const { Sign } = require('pqclean');
const { falcon } = require('falcon-crypto');

const message = Buffer.from('synthetic sample payload');

function falconWithNoblePostQuantum() {
  const keys = falcon512.keygen(randomBytes(48));
  const signature = falcon512.sign(message, keys.secretKey);
  return falcon512.verify(signature, message, keys.publicKey);
}

async function falconWithFalconSign() {
  const falcon512Kernel = await getKernel('falcon512_n3_v1');
  const keypair = falcon512Kernel.genkey();
  const signature = falcon512Kernel.sign(message, keypair.sk);
  falcon512Kernel.publicKeyCreate(keypair.sk);
  return falcon512Kernel.verify(signature, message, keypair.pk);
}

async function falcon1024WithFalconSign() {
  const falcon1024Kernel = await falconSign.getKernel('falcon1024_n3_v1');
  const keypair = falcon1024Kernel.genkey();
  const signature = falcon1024Kernel.sign(message, keypair.sk);
  return falcon1024Kernel.verify(signature, message, keypair.pk);
}

function falconWithPQCleanClassic() {
  const signer = new Sign('falcon-512');
  const { publicKey, privateKey } = signer.keypair();
  const signature = signer.sign(privateKey, message);
  return signer.verify(publicKey, message, signature);
}

async function falconWithPQClean() {
  const { publicKey, privateKey } = await PQClean.sign.generateKeyPair('falcon-1024');
  const signature = await privateKey.sign(message);
  return publicKey.verify(message, signature);
}

function falconWithPQCleanClassicNamespace() {
  const signer = new PQClean.Sign('falcon-padded-512');
  const keys = signer.keypair();
  return signer.sign(keys.privateKey, message);
}

async function falconWithFalconCrypto() {
  const keyPair = await falcon.keyPair();
  const signature = await falcon.signDetached(message, keyPair.privateKey);
  return falcon.verifyDetached(signature, message, keyPair.publicKey);
}

module.exports = {
  falconWithNoblePostQuantum,
  falconWithFalconSign,
  falcon1024WithFalconSign,
  falconWithPQCleanClassic,
  falconWithPQClean,
  falconWithPQCleanClassicNamespace,
  falconWithFalconCrypto,
};
