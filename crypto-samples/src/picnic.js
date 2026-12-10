'use strict';

const { Signature, Sigs } = require('liboqs-node');
const oqs = require('liboqs-node');

const message = Buffer.from('synthetic sample payload');

function picnicWithLiboqsNode() {
  if (!Sigs.isAlgorithmEnabled('picnic_L1_FS')) {
    return false;
  }
  const signer = new Signature('picnic_L1_FS');
  const publicKey = signer.generateKeypair();
  const signature = signer.sign(message);
  return signer.verify(message, signature, publicKey);
}

function picnicWithLiboqsNodeNamespace() {
  const signer = new oqs.Signature('picnic3_L5');
  const publicKey = signer.generateKeypair();
  const restored = new oqs.Signature('picnic3_L5', signer.exportSecretKey());
  const signature = restored.sign(message);
  return signer.verify(message, signature, publicKey);
}

module.exports = {
  picnicWithLiboqsNode,
  picnicWithLiboqsNodeNamespace,
};
