const { createSign, createVerify } = require('node:crypto');
const nodeCrypto = require('crypto');
const { gostCrypto, gostEngine } = require('node-gost-crypto');
const gostCryptoLib = require('gost-crypto');
const cryptoPro = require('crypto-pro-js');

const message = 'synthetic sample payload';

// Needs a Node build linked against a system OpenSSL that loads the GOST engine or provider (gost-engine).
function gostWithNodeCrypto(privateKeyPem, publicKeyPem) {
  const signer = createSign('md_gost12_256');
  signer.update(message);
  const signature = signer.sign(privateKeyPem);
  const verifier = createVerify('md_gost12_256');
  verifier.update(message);
  return verifier.verify(publicKeyPem, signature);
}

function gostWithNodeCryptoNamespace(privateKeyPem, publicKeyPem) {
  const data = Buffer.from(message, 'utf8');
  const signature = nodeCrypto.sign('md_gost12_512', data, privateKeyPem);
  return nodeCrypto.verify('md_gost12_512', data, publicKeyPem, signature);
}

async function gostWithNodeGostCrypto() {
  const keyPair = await gostCrypto.subtle.generateKey(
    { name: 'GOST R 34.10', version: 2012, length: 256, namedCurve: 'S-256-A' },
    false,
    ['sign', 'verify']
  );
  const data = Buffer.from(message, 'utf8');
  const signature = await gostCrypto.subtle.sign('GOST R 34.10-256', keyPair.privateKey, data);
  return gostCrypto.subtle.verify('GOST R 34.10-256', keyPair.publicKey, signature, data);
}

function gostWithNodeGostEngine() {
  const signer = gostEngine.getGostSign({ name: 'GOST R 34.10', version: 2012, length: 512, namedCurve: 'T-512-A' });
  const keys = signer.generateKey();
  const data = Buffer.from(message, 'utf8');
  const signature = signer.sign(keys.privateKey, data);
  return signer.verify(keys.publicKey, signature, data);
}

async function gostWithGostCrypto() {
  const algorithm = { name: 'GOST R 34.10', version: 2012, length: 512, namedCurve: 'T-512-A' };
  const keyPair = await gostCryptoLib.subtle.generateKey(algorithm, true, ['sign', 'verify']);
  const data = Buffer.from(message, 'utf8');
  const signature = await gostCryptoLib.subtle.sign('GOST R 34.10-512/GOST R 34.11-512', keyPair.privateKey, data);
  return gostCryptoLib.subtle.verify('GOST R 34.10-512/GOST R 34.11-512', keyPair.publicKey, signature, data);
}

async function gostWithCryptoProJs() {
  const [certificate] = await cryptoPro.getUserCertificates();
  const attached = await cryptoPro.createAttachedSignature(certificate.thumbprint, message);
  const cosigned = await cryptoPro.addAttachedSignature(certificate.thumbprint, attached);
  const messageHash = await cryptoPro.createHash(message);
  const detached = await cryptoPro.createDetachedSignature(certificate.thumbprint, messageHash);
  return [cosigned, detached];
}

module.exports = {
  gostWithNodeCrypto,
  gostWithNodeCryptoNamespace,
  gostWithNodeGostCrypto,
  gostWithNodeGostEngine,
  gostWithGostCrypto,
  gostWithCryptoProJs
};
