"use strict";

const crypto = require("node:crypto");
const { generateKeyPairSync, sign, verify } = require("crypto");
const EC = require("elliptic").ec;
const ecdsa = require("ecdsa");
const BigInteger = require("bigi");
const secp256r1 = require("secp256r1");
const secp256k1 = require("secp256k1");
const ellipticcurve = require("starkbank-ecdsa");
const { derToJose, joseToDer } = require("ecdsa-sig-formatter");
const { KJUR, KEYUTIL } = require("jsrsasign");
const jwt = require("jsonwebtoken");
const jose = require("jose");
const eccrypto = require("@toruslabs/eccrypto");

const text = "synthetic sample payload";
const message = Buffer.from(text);
const digest = crypto.createHash("sha256").update(message).digest();

function randomScalar(isValid) {
  let candidate;
  do {
    candidate = crypto.randomBytes(32);
  } while (!isValid(candidate));
  return candidate;
}

function ecdsaWithNodeCrypto() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const signer = crypto.createSign("SHA256");
  signer.update(message);
  const signature = signer.sign(privateKey);
  return crypto.createVerify("SHA256").update(message).verify(publicKey, signature);
}

function ecdsaWithNodeCryptoOneShot() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "secp256k1" });
  const signature = sign("sha256", message, { key: privateKey, dsaEncoding: "ieee-p1363" });
  return verify("sha256", message, { key: publicKey, dsaEncoding: "ieee-p1363" }, signature);
}

async function ecdsaWithWebCrypto() {
  const { subtle } = crypto.webcrypto;
  const keyPair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-521" }, false, ["sign", "verify"]);
  const signature = await subtle.sign({ name: "ECDSA", hash: "SHA-512" }, keyPair.privateKey, message);
  return subtle.verify({ name: "ECDSA", hash: "SHA-512" }, keyPair.publicKey, signature, message);
}

function ecdsaWithElliptic() {
  const ec = new EC("p256");
  const key = ec.keyFromPrivate(crypto.randomBytes(32));
  const signature = key.sign(digest);
  const recovered = ec.recoverPubKey(digest, signature, signature.recoveryParam);
  return ec.keyFromPublic(recovered).verify(digest, signature);
}

function ecdsaWithEcdsa() {
  const privateKey = BigInteger.fromBuffer(crypto.randomBytes(32));
  const publicKey = ecdsa.curve.G.multiply(privateKey);
  const signature = ecdsa.sign(digest, privateKey);
  return ecdsa.verify(digest, signature, publicKey);
}

function ecdsaWithSecp256r1() {
  const privateKey = randomScalar((candidate) => secp256r1.privateKeyVerify(candidate));
  const publicKey = secp256r1.publicKeyCreate(privateKey);
  const { signature } = secp256r1.sign(digest, privateKey);
  return secp256r1.verify(digest, signature, publicKey);
}

function ecdsaWithSecp256k1Native() {
  const privateKey = randomScalar((candidate) => secp256k1.privateKeyVerify(candidate));
  const publicKey = secp256k1.publicKeyCreate(privateKey);
  const { signature, recid } = secp256k1.ecdsaSign(digest, privateKey);
  const recovered = secp256k1.ecdsaRecover(signature, recid, digest);
  return secp256k1.ecdsaVerify(signature, digest, recovered) && secp256k1.ecdsaVerify(signature, digest, publicKey);
}

function ecdsaWithStarkbankEcdsa() {
  const { Ecdsa, PrivateKey } = ellipticcurve;
  const privateKey = new PrivateKey();
  const signature = Ecdsa.sign(text, privateKey);
  return Ecdsa.verify(text, signature, privateKey.publicKey());
}

function ecdsaWithEcdsaSigFormatter() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const derSignature = crypto.sign("sha256", message, privateKey);
  const joseSignature = derToJose(derSignature, "ES256");
  return crypto.verify("sha256", message, publicKey, joseToDer(joseSignature, "ES256"));
}

function ecdsaWithJsrsasignJws() {
  const { prvKeyObj, pubKeyObj } = KEYUTIL.generateKeypair("EC", "secp384r1");
  const token = KJUR.jws.JWS.sign("ES384", JSON.stringify({ alg: "ES384", typ: "JWT" }), JSON.stringify({ sub: "sample-user" }), prvKeyObj);
  return KJUR.jws.JWS.verify(token, pubKeyObj, ["ES384"]);
}

function ecdsaWithJsonwebtoken() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-384" });
  const token = jwt.sign({ sub: "sample-user" }, privateKey, { algorithm: "ES384" });
  return jwt.verify(token, publicKey, { algorithms: ["ES384"] });
}

async function ecdsaWithJose() {
  const { privateKey, publicKey } = await jose.generateKeyPair("ES512");
  const jws = await new jose.CompactSign(message).setProtectedHeader({ alg: "ES512" }).sign(privateKey);
  const { payload } = await jose.compactVerify(jws, publicKey);
  return Buffer.from(payload).toString();
}

async function ecdsaWithToruslabsEccrypto() {
  const privateKey = eccrypto.generatePrivate();
  const publicKey = eccrypto.getPublic(privateKey);
  const signature = await eccrypto.sign(privateKey, digest);
  return eccrypto.verify(publicKey, digest, signature);
}

module.exports = {
  ecdsaWithNodeCrypto,
  ecdsaWithNodeCryptoOneShot,
  ecdsaWithWebCrypto,
  ecdsaWithElliptic,
  ecdsaWithEcdsa,
  ecdsaWithSecp256r1,
  ecdsaWithSecp256k1Native,
  ecdsaWithStarkbankEcdsa,
  ecdsaWithEcdsaSigFormatter,
  ecdsaWithJsrsasignJws,
  ecdsaWithJsonwebtoken,
  ecdsaWithJose,
  ecdsaWithToruslabsEccrypto,
};
