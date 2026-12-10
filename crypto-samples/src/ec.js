"use strict";

const crypto = require("node:crypto");
const { encrypt, decrypt, PrivateKey } = require("eciesjs");
const eccrypto = require("eccrypto");
const EthCrypto = require("eth-crypto");
const ecies = require("ecies");
const { CipherSuite, HkdfSha256, Aes256Gcm } = require("@hpke/core");
const { DhkemX25519HkdfSha256 } = require("@hpke/dhkem-x25519");
const jose = require("jose");
const openpgp = require("openpgp");

const message = Buffer.from("synthetic sample payload");

function ecWithEciesjs() {
  const receiver = new PrivateKey();
  const sealed = encrypt(receiver.publicKey.toHex(), message);
  return decrypt(receiver.secret, sealed);
}

async function ecWithEccrypto() {
  const privateKey = eccrypto.generatePrivate();
  const publicKey = eccrypto.getPublic(privateKey);
  const sealed = await eccrypto.encrypt(publicKey, message);
  return eccrypto.decrypt(privateKey, sealed);
}

async function ecWithEthCrypto() {
  const identity = EthCrypto.createIdentity();
  const sealed = await EthCrypto.encryptWithPublicKey(identity.publicKey, "synthetic sample payload");
  return EthCrypto.decryptWithPrivateKey(identity.privateKey, sealed);
}

function ecWithEcies() {
  const ecdh = crypto.createECDH("secp256k1");
  ecdh.generateKeys();
  const sealed = ecies.encrypt("synthetic sample payload", ecdh.getPublicKey("hex"), "secp256k1");
  return ecies.decrypt(sealed, ecdh.getPrivateKey("hex"), "secp256k1");
}

async function ecWithHpke() {
  const suite = new CipherSuite({
    kem: new DhkemX25519HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Aes256Gcm(),
  });
  const recipient = await suite.kem.generateKeyPair();
  const sealed = await suite.seal({ recipientPublicKey: recipient.publicKey }, message);
  return suite.open({ recipientKey: recipient.privateKey, enc: sealed.enc }, sealed.ct);
}

async function ecWithJose() {
  const { publicKey, privateKey } = await jose.generateKeyPair("ECDH-ES+A256KW", { crv: "X25519" });
  const jwe = await new jose.CompactEncrypt(message)
    .setProtectedHeader({ alg: "ECDH-ES+A256KW", enc: "A256GCM" })
    .encrypt(publicKey);
  const { plaintext } = await jose.compactDecrypt(jwe, privateKey);
  return plaintext;
}

async function ecWithOpenpgp() {
  const { privateKey, publicKey } = await openpgp.generateKey({
    type: "curve25519",
    userIDs: [{ name: "Sample User", email: "sample@example.invalid" }],
    format: "object",
  });
  const encrypted = await openpgp.encrypt({
    message: await openpgp.createMessage({ text: "synthetic sample payload" }),
    encryptionKeys: publicKey,
  });
  const { data } = await openpgp.decrypt({
    message: await openpgp.readMessage({ armoredMessage: encrypted }),
    decryptionKeys: privateKey,
  });
  return data;
}

module.exports = {
  ecWithEciesjs,
  ecWithEccrypto,
  ecWithEthCrypto,
  ecWithEcies,
  ecWithHpke,
  ecWithJose,
  ecWithOpenpgp,
};
