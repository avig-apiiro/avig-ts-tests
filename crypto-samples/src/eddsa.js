"use strict";

const crypto = require("node:crypto");
const { generateKeyPair, sign, verify } = require("crypto");
const { subtle } = require("crypto").webcrypto;
const nacl = require("tweetnacl");
const sodium = require("libsodium-wrappers");
const sodiumNative = require("sodium-native");
const EdDSA = require("elliptic").eddsa;
const jose = require("jose");
const sshpk = require("sshpk");
const ed25519 = require("ed25519");

const message = Buffer.from("synthetic sample payload");

function eddsaWithNodeCrypto(callback) {
  generateKeyPair("ed25519", (error, publicKey, privateKey) => {
    if (error) {
      callback(error);
      return;
    }
    const signature = sign(null, message, privateKey);
    callback(null, verify(null, message, publicKey, signature));
  });
}

function eddsaWithNodeCryptoKeyObject() {
  const { privateKey } = crypto.generateKeyPairSync("ed448");
  const publicKey = crypto.createPublicKey(privateKey);
  const signature = crypto.sign(null, message, privateKey);
  return crypto.verify(null, message, publicKey, signature);
}

async function eddsaWithWebCrypto() {
  const keyPair = await subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const signature = await subtle.sign("Ed25519", keyPair.privateKey, message);
  return subtle.verify("Ed25519", keyPair.publicKey, signature, message);
}

function eddsaWithTweetnacl() {
  const keyPair = nacl.sign.keyPair.fromSeed(new Uint8Array(32).fill(7));
  const signedMessage = nacl.sign(message, keyPair.secretKey);
  return nacl.sign.open(signedMessage, keyPair.publicKey);
}

async function eddsaWithLibsodium() {
  await sodium.ready;
  const keyPair = sodium.crypto_sign_seed_keypair(new Uint8Array(32).fill(7));
  const signedMessage = sodium.crypto_sign(message, keyPair.privateKey);
  return sodium.crypto_sign_open(signedMessage, keyPair.publicKey);
}

function eddsaWithSodiumNative() {
  const publicKey = Buffer.alloc(sodiumNative.crypto_sign_PUBLICKEYBYTES);
  const secretKey = Buffer.alloc(sodiumNative.crypto_sign_SECRETKEYBYTES);
  sodiumNative.crypto_sign_keypair(publicKey, secretKey);
  const signature = Buffer.alloc(sodiumNative.crypto_sign_BYTES);
  sodiumNative.crypto_sign_detached(signature, message, secretKey);
  return sodiumNative.crypto_sign_verify_detached(signature, message, publicKey);
}

function eddsaWithElliptic() {
  const curve = new EdDSA("ed25519");
  const key = curve.keyFromSecret(crypto.randomBytes(32));
  const signature = key.sign(message).toHex();
  return key.verify(message, signature);
}

async function eddsaWithJose() {
  const { publicKey, privateKey } = await jose.generateKeyPair("EdDSA", { crv: "Ed25519" });
  const jws = await new jose.CompactSign(message).setProtectedHeader({ alg: "EdDSA" }).sign(privateKey);
  const { payload } = await jose.compactVerify(jws, publicKey);
  return Buffer.from(payload).toString("utf8");
}

function eddsaWithSshpk() {
  const privateKey = sshpk.generatePrivateKey("ed25519");
  const signer = privateKey.createSign("sha512");
  signer.update(message);
  return signer.sign().toString("ssh");
}

function eddsaWithEd25519Native() {
  const keyPair = ed25519.MakeKeypair(Buffer.alloc(32, 7));
  const signature = ed25519.Sign(message, keyPair);
  return ed25519.Verify(message, signature, keyPair.publicKey);
}

module.exports = {
  eddsaWithNodeCrypto,
  eddsaWithNodeCryptoKeyObject,
  eddsaWithWebCrypto,
  eddsaWithTweetnacl,
  eddsaWithLibsodium,
  eddsaWithSodiumNative,
  eddsaWithElliptic,
  eddsaWithJose,
  eddsaWithSshpk,
  eddsaWithEd25519Native,
};
