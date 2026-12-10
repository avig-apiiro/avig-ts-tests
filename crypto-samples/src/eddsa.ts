import { generateKeyPairSync, sign, verify, webcrypto } from "node:crypto";
import * as nodeCrypto from "crypto";
import { Crypto as PeculiarCrypto } from "@peculiar/webcrypto";
import { ed25519, ed25519ph } from "@noble/curves/ed25519.js";
import { ed448 } from "@noble/curves/ed448.js";
import * as nobleEd25519 from "@noble/ed25519";
import * as stablelibEd25519 from "@stablelib/ed25519";
import nacl from "tweetnacl";
import sodium from "libsodium-wrappers";
import { eddsa } from "elliptic";
import { generateKeyPair, importJWK, exportJWK, SignJWT, jwtVerify } from "jose";
import * as openpgp from "openpgp";
import sshpk from "sshpk";
import forge from "node-forge";
import { KMSClient, CreateKeyCommand, SignCommand, VerifyCommand } from "@aws-sdk/client-kms";
import { KeyManagementServiceClient } from "@google-cloud/kms";

const message = new TextEncoder().encode("synthetic sample payload");

export function eddsaWithNodeCrypto(): boolean {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const signature = sign(null, message, privateKey);
  return verify(null, message, publicKey, signature);
}

export function eddsaWithNodeCryptoEd448(): boolean {
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync("ed448", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const signature = nodeCrypto.sign(null, message, privateKey);
  return nodeCrypto.verify(null, message, publicKey, signature);
}

export async function eddsaWithWebCrypto(): Promise<boolean> {
  const { subtle } = webcrypto;
  const keyPair = (await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as webcrypto.CryptoKeyPair;
  const rawPublicKey = await subtle.exportKey("raw", keyPair.publicKey);
  const publicKey = await subtle.importKey("raw", rawPublicKey, "Ed25519", true, ["verify"]);
  const signature = await subtle.sign("Ed25519", keyPair.privateKey, message);
  return subtle.verify({ name: "Ed25519" }, publicKey, signature, message);
}

export async function eddsaWithWebCryptoEd448(): Promise<boolean> {
  const keyPair = (await nodeCrypto.subtle.generateKey("Ed448", false, ["sign", "verify"])) as webcrypto.CryptoKeyPair;
  const signature = await nodeCrypto.subtle.sign({ name: "Ed448", context: new Uint8Array(0) }, keyPair.privateKey, message);
  return nodeCrypto.subtle.verify({ name: "Ed448", context: new Uint8Array(0) }, keyPair.publicKey, signature, message);
}

export async function eddsaWithPeculiarWebCrypto(): Promise<boolean> {
  const peculiar = new PeculiarCrypto();
  const keyPair = (await peculiar.subtle.generateKey({ name: "EdDSA", namedCurve: "Ed25519" } as EcKeyGenParams, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const signature = await peculiar.subtle.sign({ name: "EdDSA" }, keyPair.privateKey, message);
  return peculiar.subtle.verify({ name: "EdDSA" }, keyPair.publicKey, signature, message);
}

export function eddsaWithNobleCurves(): boolean {
  const { secretKey, publicKey } = ed25519.keygen();
  const signature = ed25519.sign(message, secretKey);
  const prehashed = ed25519ph.sign(message, secretKey);
  return ed25519.verify(signature, message, publicKey) && ed25519ph.verify(prehashed, message, publicKey);
}

export function eddsaWithNobleCurvesEd448(): boolean {
  const secretKey = ed448.utils.randomSecretKey();
  const publicKey = ed448.getPublicKey(secretKey);
  const signature = ed448.sign(message, secretKey);
  return ed448.verify(signature, message, publicKey);
}

export async function eddsaWithNobleEd25519(): Promise<boolean> {
  const { secretKey, publicKey } = await nobleEd25519.keygenAsync();
  const signature = await nobleEd25519.signAsync(message, secretKey);
  return nobleEd25519.verifyAsync(signature, message, publicKey);
}

export function eddsaWithStablelib(): boolean {
  const keyPair = stablelibEd25519.generateKeyPair();
  const signature = stablelibEd25519.sign(keyPair.secretKey, message);
  return stablelibEd25519.verify(keyPair.publicKey, message, signature);
}

export function eddsaWithTweetnacl(): boolean {
  const keyPair = nacl.sign.keyPair();
  const signature = nacl.sign.detached(message, keyPair.secretKey);
  return nacl.sign.detached.verify(message, signature, keyPair.publicKey);
}

export async function eddsaWithLibsodium(): Promise<boolean> {
  await sodium.ready;
  const keyPair = sodium.crypto_sign_keypair();
  const signature = sodium.crypto_sign_detached(message, keyPair.privateKey);
  return sodium.crypto_sign_verify_detached(signature, message, keyPair.publicKey);
}

export function eddsaWithElliptic(): boolean {
  const curve = new eddsa("ed25519");
  const key = curve.keyFromSecret(Buffer.from(webcrypto.getRandomValues(new Uint8Array(32))));
  const signature = key.sign(Buffer.from(message)).toHex();
  return curve.verify(Buffer.from(message), signature, key.getPublic());
}

export async function eddsaWithJose(): Promise<string> {
  const { publicKey, privateKey } = await generateKeyPair("Ed25519", { extractable: true });
  const verificationKey = await importJWK(await exportJWK(publicKey), "EdDSA");
  const token = await new SignJWT({ sub: "sample-subject" })
    .setProtectedHeader({ alg: "Ed25519" })
    .setIssuedAt()
    .sign(privateKey);
  const { payload } = await jwtVerify(token, verificationKey);
  return String(payload.sub);
}

export async function eddsaWithOpenpgp(): Promise<boolean> {
  const { privateKey, publicKey } = await openpgp.generateKey({
    type: "curve25519",
    userIDs: [{ name: "Sample User", email: "sample@example.invalid" }],
    format: "object",
  });
  const signed = await openpgp.sign({
    message: await openpgp.createMessage({ text: "synthetic sample payload" }),
    signingKeys: privateKey,
    detached: true,
  });
  const result = await openpgp.verify({
    message: await openpgp.createMessage({ text: "synthetic sample payload" }),
    signature: await openpgp.readSignature({ armoredSignature: signed }),
    verificationKeys: publicKey,
  });
  await result.signatures[0].verified;
  return true;
}

export async function eddsaWithOpenpgpLegacyCurve(): Promise<string> {
  const { privateKey } = await openpgp.generateKey({
    type: "ecc",
    curve: "ed25519Legacy",
    userIDs: [{ name: "Sample User", email: "sample@example.invalid" }],
  });
  return privateKey;
}

export function eddsaWithSshpk(): boolean {
  const privateKey = sshpk.generatePrivateKey("ed25519");
  const signer = privateKey.createSign("sha512");
  signer.update(Buffer.from(message));
  const signature = signer.sign();
  const verifier = privateKey.toPublic().createVerify("sha512");
  verifier.update(Buffer.from(message));
  return verifier.verify(signature);
}

export function eddsaWithForge(): boolean {
  const { publicKey, privateKey } = forge.pki.ed25519.generateKeyPair();
  const signature = forge.pki.ed25519.sign({ message: "synthetic sample payload", encoding: "utf8", privateKey });
  return forge.pki.ed25519.verify({ message: "synthetic sample payload", encoding: "utf8", signature, publicKey });
}

export async function eddsaWithAwsKms(): Promise<boolean> {
  const client = new KMSClient({ region: "us-east-1" });
  const created = await client.send(
    new CreateKeyCommand({ KeySpec: "ECC_NIST_EDWARDS25519", KeyUsage: "SIGN_VERIFY", Description: "sample signing key" }),
  );
  const keyId = created.KeyMetadata?.KeyId;
  const signed = await client.send(
    new SignCommand({ KeyId: keyId, Message: message, MessageType: "RAW", SigningAlgorithm: "ED25519_SHA_512" }),
  );
  const verified = await client.send(
    new VerifyCommand({
      KeyId: keyId,
      Message: message,
      MessageType: "RAW",
      Signature: signed.Signature,
      SigningAlgorithm: "ED25519_SHA_512",
    }),
  );
  return verified.SignatureValid === true;
}

export async function eddsaWithGoogleCloudKms(): Promise<Uint8Array | string | null | undefined> {
  const client = new KeyManagementServiceClient();
  const parent = client.keyRingPath("sample-project", "global", "sample-key-ring");
  const [cryptoKey] = await client.createCryptoKey({
    parent,
    cryptoKeyId: "sample-signing-key",
    cryptoKey: {
      purpose: "ASYMMETRIC_SIGN",
      versionTemplate: { algorithm: "EC_SIGN_ED25519" },
    },
  });
  const [response] = await client.asymmetricSign({
    name: `${cryptoKey.name}/cryptoKeyVersions/1`,
    data: message,
  });
  return response.signature;
}
