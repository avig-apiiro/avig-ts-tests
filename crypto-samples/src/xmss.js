'use strict';

const { randomBytes } = require('node:crypto');
const libqrl = require('qrllib/build/libjsqrl.js');
require('qrllib/build/offline-libjsqrl');
const { generate, sign, verify } = require('@transmute/xmss');
const transmuteXmss = require('@transmute/xmss');

const message = Buffer.from('synthetic sample payload');

function whenReady(qrl) {
  if (qrl.calledRun) {
    return Promise.resolve(qrl);
  }
  return new Promise((resolve) => {
    qrl.onRuntimeInitialized = () => resolve(qrl);
  });
}

function toUint8Vector(qrl, bytes) {
  const vector = new qrl.Uint8Vector();
  for (const byte of bytes) {
    vector.push_back(byte);
  }
  return vector;
}

async function xmssWithQrllib() {
  const qrl = await whenReady(libqrl);
  const height = 10;
  const signer = qrl.Xmss.fromParameters(toUint8Vector(qrl, randomBytes(48)), height, qrl.eHashFunction.SHA2_256);
  const publicKey = toUint8Vector(qrl, Buffer.from(signer.getPK(), 'hex'));
  const messageVector = toUint8Vector(qrl, message);
  const signature = signer.sign(messageVector);
  return qrl.Xmss.verify(messageVector, signature, publicKey);
}

async function xmssWithQrllibOfflineGlobal() {
  const qrl = await whenReady(globalThis.QRLLIB);
  const signer = qrl.Xmss.fromParameters(qrl.getRandomSeed(48), 4, qrl.eHashFunction.SHAKE_128);
  const publicKey = toUint8Vector(qrl, Buffer.from(signer.getPK(), 'hex'));
  const messageVector = toUint8Vector(qrl, message);
  const signature = signer.sign(messageVector);
  return qrl.Xmss.verify(messageVector, signature, publicKey);
}

async function xmssWithTransmute() {
  const jwk = await generate();
  const signature = await sign(message, jwk);
  return verify(message, signature, jwk);
}

async function xmssWithTransmuteNamespace() {
  const jwk = await transmuteXmss.generate();
  const signature = await transmuteXmss.sign(message, jwk);
  return transmuteXmss.verify(message, signature, jwk);
}

module.exports = {
  xmssWithQrllib,
  xmssWithQrllibOfflineGlobal,
  xmssWithTransmute,
  xmssWithTransmuteNamespace,
};
