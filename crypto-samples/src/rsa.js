"use strict";

const { constants, generateKeyPairSync, publicEncrypt, privateDecrypt } = require("node:crypto");
const crypto = require("crypto");
const { promisify } = require("node:util");
const forge = require("node-forge");
const NodeRSA = require("node-rsa");
const { JSEncrypt } = require("jsencrypt");
const ursa = require("ursa");
const { KEYUTIL, RSAKey } = require("jsrsasign");
const { KMSClient, DecryptCommand } = require("@aws-sdk/client-kms");
const { KeyClient, CryptographyClient } = require("@azure/keyvault-keys");
const { DefaultAzureCredential } = require("@azure/identity");
const { RawRsaKeyringNode } = require("@aws-crypto/raw-rsa-keyring-node");
const { buildClient, CommitmentPolicy } = require("@aws-crypto/client-node");

const payload = Buffer.from("synthetic sample payload");

function rsaWithNodeCrypto() {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 4096 });
  const encrypted = publicEncrypt({ key: publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha512" }, payload);
  return privateDecrypt({ key: privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha512" }, encrypted);
}

async function rsaWithNodeCryptoModule() {
  const generate = promisify(crypto.generateKeyPair);
  const { publicKey, privateKey } = await generate("rsa", { modulusLength: 2048, publicExponent: 65537 });
  const encrypted = crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, payload);
  return crypto.privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING }, encrypted);
}

async function rsaWithWebCrypto() {
  const subtle = crypto.webcrypto.subtle;
  const keyPair = await subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-384" },
    false,
    ["wrapKey", "unwrapKey"],
  );
  const contentKey = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const wrapped = await subtle.wrapKey("raw", contentKey, keyPair.publicKey, { name: "RSA-OAEP" });
  return subtle.unwrapKey("raw", wrapped, keyPair.privateKey, { name: "RSA-OAEP" }, "AES-GCM", true, ["encrypt"]);
}

function rsaWithForge() {
  const keyPair = forge.pki.rsa.generateKeyPair(2048, 0x10001);
  const publicKey = forge.pki.setRsaPublicKey(keyPair.publicKey.n, keyPair.publicKey.e);
  const encrypted = publicKey.encrypt("synthetic sample payload", "RSAES-PKCS1-V1_5");
  return keyPair.privateKey.decrypt(encrypted, "RSAES-PKCS1-V1_5");
}

function rsaWithNodeRsa() {
  const key = new NodeRSA();
  key.generateKeyPair(3072, 65537);
  key.setOptions({ encryptionScheme: "pkcs1" });
  const encrypted = key.encryptPrivate("synthetic sample payload", "base64");
  return key.decryptPublic(encrypted, "utf8");
}

function rsaWithJsEncrypt(publicKeyPem) {
  const encryptor = new JSEncrypt();
  encryptor.setPublicKey(publicKeyPem);
  return encryptor.encryptOAEP("synthetic sample payload");
}

function rsaWithUrsa() {
  const privateKey = ursa.generatePrivateKey(2048, 65537);
  const publicKey = ursa.createPublicKey(privateKey.toPublicPem());
  const encrypted = publicKey.encrypt(payload, undefined, undefined, ursa.RSA_PKCS1_OAEP_PADDING);
  return privateKey.decrypt(encrypted, undefined, undefined, ursa.RSA_PKCS1_OAEP_PADDING);
}

function rsaWithJsrsasign() {
  const { prvKeyObj, pubKeyObj } = KEYUTIL.generateKeypair("RSA", 3072);
  const publicKey = new RSAKey();
  publicKey.setPublic(pubKeyObj.n.toString(16), pubKeyObj.e.toString(16));
  const encryptedHex = publicKey.encrypt("synthetic sample payload");
  return prvKeyObj.decrypt(encryptedHex);
}

async function rsaWithAwsKms(keyId, ciphertextBlob) {
  const client = new KMSClient({ region: "us-east-1" });
  const response = await client.send(
    new DecryptCommand({ KeyId: keyId, CiphertextBlob: ciphertextBlob, EncryptionAlgorithm: "RSAES_OAEP_SHA_1" }),
  );
  return response.Plaintext;
}

async function rsaWithAzureKeyVault(vaultUrl) {
  const credential = new DefaultAzureCredential();
  const keyClient = new KeyClient(vaultUrl, credential);
  const key = await keyClient.createKey("sample-rsa-key", "RSA-HSM", { keySize: 4096 });
  const cryptographyClient = new CryptographyClient(key, credential);
  const encrypted = await cryptographyClient.encrypt("RSA-OAEP", payload);
  const decrypted = await cryptographyClient.decrypt("RSA-OAEP", encrypted.result);
  return decrypted.result;
}

async function rsaWithAwsEncryptionSdk() {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 4096,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const keyring = new RawRsaKeyringNode({
    keyNamespace: "sample-namespace",
    keyName: "sample-rsa-key",
    rsaKey: { publicKey, privateKey },
    padding: constants.RSA_PKCS1_OAEP_PADDING,
    oaepHash: "sha512",
  });
  const { encrypt, decrypt } = buildClient(CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT);
  const { result } = await encrypt(keyring, payload);
  const { plaintext } = await decrypt(keyring, result);
  return plaintext;
}

module.exports = {
  rsaWithNodeCrypto,
  rsaWithNodeCryptoModule,
  rsaWithWebCrypto,
  rsaWithForge,
  rsaWithNodeRsa,
  rsaWithJsEncrypt,
  rsaWithUrsa,
  rsaWithJsrsasign,
  rsaWithAwsKms,
  rsaWithAzureKeyVault,
  rsaWithAwsEncryptionSdk,
};
