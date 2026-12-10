import { createHash, generateKeyPairSync, createSign, createVerify, randomBytes, webcrypto } from "node:crypto";
import * as nodeCrypto from "crypto";
import { Crypto } from "@peculiar/webcrypto";
import elliptic from "elliptic";
import { KJUR, KEYUTIL } from "jsrsasign";
import { generateKeyPair, SignJWT, jwtVerify, exportPKCS8, importPKCS8 } from "jose";
import jwt from "jsonwebtoken";
import nodeJose from "node-jose";
import { createSigner, createVerifier } from "fast-jwt";
import jwa from "jwa";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { p256 } from "@noble/curves/nist.js";
import * as secp from "@noble/secp256k1";
import secp256k1Native from "secp256k1";
import * as eccrypto from "eccrypto";
import EthCrypto from "eth-crypto";
import * as ecc from "tiny-secp256k1";
import { Wallet, SigningKey, verifyMessage, id } from "ethers";
import { privateKeyToAccount, generatePrivateKey } from "viem/accounts";
import * as viem from "viem";
import sshpk from "sshpk";
import * as openpgp from "openpgp";
import * as pkijs from "pkijs";
import { KMSClient, SignCommand, VerifyCommand } from "@aws-sdk/client-kms";
import { DefaultAzureCredential } from "@azure/identity";
import { KeyClient, CryptographyClient } from "@azure/keyvault-keys";
import { KeyManagementServiceClient } from "@google-cloud/kms";

const text = "synthetic sample payload";
const message = new TextEncoder().encode(text);

function sha256(data: Uint8Array): Buffer {
  return createHash("sha256").update(data).digest();
}

export function ecdsaWithNodeCrypto(): boolean {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const signer = createSign("SHA256");
  signer.update(message);
  const signature = signer.sign({ key: privateKey, dsaEncoding: "ieee-p1363" });
  const verifier = createVerify("SHA256");
  verifier.update(message);
  return verifier.verify({ key: publicKey, dsaEncoding: "ieee-p1363" }, signature);
}

export async function ecdsaWithNodeCryptoOneShot(): Promise<boolean> {
  const { publicKey, privateKey } = await new Promise<{ publicKey: nodeCrypto.KeyObject; privateKey: nodeCrypto.KeyObject }>(
    (resolve, reject) =>
      nodeCrypto.generateKeyPair("ec", { namedCurve: "secp384r1" }, (error, generatedPublicKey, generatedPrivateKey) =>
        error ? reject(error) : resolve({ publicKey: generatedPublicKey, privateKey: generatedPrivateKey })
      )
  );
  const signature = nodeCrypto.sign("sha384", message, privateKey);
  return nodeCrypto.verify("sha384", message, publicKey, signature);
}

export async function ecdsaWithWebCrypto(): Promise<boolean> {
  const { subtle } = webcrypto;
  const keyPair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const signature = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, message);
  const jwk = await subtle.exportKey("jwk", keyPair.publicKey);
  const publicKey = await subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
  return subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey, signature, message);
}

export async function ecdsaWithPeculiarWebCrypto(): Promise<boolean> {
  const crypto = new Crypto();
  const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, false, ["sign", "verify"]);
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-384" }, keyPair.privateKey, message);
  return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-384" }, keyPair.publicKey, signature, message);
}

export function ecdsaWithElliptic(): boolean {
  const ec = new elliptic.ec("secp256k1");
  const key = ec.genKeyPair();
  const digest = sha256(message);
  const signature = key.sign(digest);
  const publicKey = ec.keyFromPublic(key.getPublic("hex"), "hex");
  return publicKey.verify(digest, signature);
}

export function ecdsaWithJsrsasignSignature(): boolean {
  const { prvKeyObj, pubKeyObj } = KEYUTIL.generateKeypair("EC", "secp256r1");
  const signer = new KJUR.crypto.Signature({ alg: "SHA256withECDSA" });
  signer.init(prvKeyObj);
  signer.updateString(text);
  const signatureHex = signer.sign();
  const verifier = new KJUR.crypto.Signature({ alg: "SHA256withECDSA" });
  verifier.init(pubKeyObj);
  verifier.updateString(text);
  return verifier.verify(signatureHex);
}

export function ecdsaWithJsrsasignEcdsa(): boolean {
  const ec = new KJUR.crypto.ECDSA({ curve: "secp256r1" });
  const { ecprvhex, ecpubhex } = ec.generateKeyPairHex();
  const digestHex = sha256(message).toString("hex");
  const signatureHex = ec.signHex(digestHex, ecprvhex);
  return ec.verifyHex(digestHex, signatureHex, ecpubhex);
}

export async function ecdsaWithJose(): Promise<string | undefined> {
  const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
  const token = await new SignJWT({ sub: "sample-user" })
    .setProtectedHeader({ alg: "ES256" })
    .setIssuedAt()
    .setExpirationTime("2h")
    .sign(privateKey);
  const { payload } = await jwtVerify(token, publicKey, { algorithms: ["ES256"] });
  const reimported = await importPKCS8(await exportPKCS8(privateKey), "ES256");
  return reimported.type === "private" ? payload.sub : undefined;
}

export function ecdsaWithJsonwebtoken(): string | jwt.JwtPayload {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const token = jwt.sign({ sub: "sample-user" }, privateKey, { algorithm: "ES256", expiresIn: "1h" });
  return jwt.verify(token, publicKey, { algorithms: ["ES256"] });
}

export async function ecdsaWithNodeJose(): Promise<Buffer> {
  const keystore = nodeJose.JWK.createKeyStore();
  const key = await keystore.generate("EC", "P-256", { alg: "ES256", use: "sig" });
  const jws = await nodeJose.JWS.createSign({ format: "compact", fields: { alg: "ES256" } }, key)
    .update(Buffer.from(message))
    .final();
  const result = await nodeJose.JWS.createVerify(keystore).verify(String(jws));
  return result.payload;
}

export function ecdsaWithFastJwt(): unknown {
  const { privateKey, publicKey } = generateKeyPairSync("ec", {
    namedCurve: "P-256",
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  const signer = createSigner({ key: privateKey, algorithm: "ES256" });
  const verifier = createVerifier({ key: publicKey, algorithms: ["ES256"] });
  return verifier(signer({ sub: "sample-user" }));
}

export function ecdsaWithJwa(): boolean {
  const { privateKey, publicKey } = generateKeyPairSync("ec", {
    namedCurve: "P-384",
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  const ecdsa = jwa("ES384");
  const signature = ecdsa.sign(text, privateKey);
  return ecdsa.verify(text, signature, publicKey);
}

export function ecdsaWithNobleCurvesSecp256k1(): boolean {
  const { secretKey, publicKey } = secp256k1.keygen();
  const signature = secp256k1.sign(message, secretKey);
  return secp256k1.verify(signature, message, publicKey);
}

export function ecdsaWithNobleCurvesNist(): boolean {
  const { secretKey, publicKey } = p256.keygen();
  const signature = p256.sign(message, secretKey);
  return p256.verify(signature, message, publicKey);
}

export async function ecdsaWithNobleSecp256k1(): Promise<boolean> {
  const { secretKey, publicKey } = secp.keygen();
  const signature = await secp.signAsync(message, secretKey);
  return secp.verifyAsync(signature, message, publicKey);
}

export function ecdsaWithSecp256k1Native(): boolean {
  let privateKey: Buffer;
  do {
    privateKey = randomBytes(32);
  } while (!secp256k1Native.privateKeyVerify(privateKey));
  const publicKey = secp256k1Native.publicKeyCreate(privateKey);
  const digest = sha256(message);
  const { signature } = secp256k1Native.ecdsaSign(digest, privateKey);
  return secp256k1Native.ecdsaVerify(signature, digest, publicKey);
}

export async function ecdsaWithEccrypto(): Promise<null> {
  const privateKey = eccrypto.generatePrivate();
  const publicKey = eccrypto.getPublic(privateKey);
  const digest = sha256(message);
  const signature = await eccrypto.sign(privateKey, digest);
  return eccrypto.verify(publicKey, digest, signature);
}

export function ecdsaWithEthCrypto(): boolean {
  const identity = EthCrypto.createIdentity();
  const messageHash = EthCrypto.hash.keccak256(text);
  const signature = EthCrypto.sign(identity.privateKey, messageHash);
  return EthCrypto.recover(signature, messageHash) === identity.address;
}

export function ecdsaWithTinySecp256k1(): boolean {
  let privateKey: Uint8Array;
  do {
    privateKey = randomBytes(32);
  } while (!ecc.isPrivate(privateKey));
  const publicKey = ecc.pointFromScalar(privateKey);
  const digest = sha256(message);
  const signature = ecc.sign(digest, privateKey);
  return publicKey !== null && ecc.verify(digest, publicKey, signature);
}

export async function ecdsaWithEthers(): Promise<boolean> {
  const wallet = Wallet.createRandom();
  const signature = await wallet.signMessage(text);
  const signingKey = new SigningKey(wallet.privateKey);
  const digestSignature = signingKey.sign(id(text));
  return verifyMessage(text, signature) === wallet.address && digestSignature.r.length > 0;
}

export async function ecdsaWithViem(): Promise<boolean> {
  const account = privateKeyToAccount(generatePrivateKey());
  const signature = await account.signMessage({ message: text });
  return viem.verifyMessage({ address: account.address, message: text, signature });
}

export function ecdsaWithSshpk(): boolean {
  const privateKey = sshpk.generatePrivateKey("ecdsa", { curve: "nistp256" });
  const signer = privateKey.createSign("sha256");
  signer.update(Buffer.from(message));
  const signature = signer.sign();
  const verifier = privateKey.toPublic().createVerify("sha256");
  verifier.update(Buffer.from(message));
  return verifier.verify(signature);
}

export async function ecdsaWithOpenpgp(): Promise<string> {
  const { privateKey } = await openpgp.generateKey({
    type: "ecc",
    curve: "nistP256",
    userIDs: [{ name: "Sample User" }],
    format: "object",
  });
  const unsigned = await openpgp.createMessage({ text });
  return openpgp.sign({ message: unsigned, signingKeys: privateKey });
}

export async function ecdsaWithPkijs(): Promise<ArrayBuffer> {
  const engine = pkijs.getCrypto(true);
  const keyParameters = pkijs.getAlgorithmParameters("ECDSA", "generateKey");
  const keyPair = (await engine.generateKey(keyParameters.algorithm as EcKeyGenParams, true, ["sign", "verify"])) as CryptoKeyPair;
  const signParameters = pkijs.getAlgorithmParameters("ECDSA", "sign");
  return engine.sign(signParameters.algorithm as EcdsaParams, keyPair.privateKey, message);
}

export async function ecdsaWithAwsKms(keyId: string): Promise<boolean> {
  const client = new KMSClient({});
  const digest = sha256(message);
  const signed = await client.send(
    new SignCommand({ KeyId: keyId, Message: digest, MessageType: "DIGEST", SigningAlgorithm: "ECDSA_SHA_256" })
  );
  const verified = await client.send(
    new VerifyCommand({
      KeyId: keyId,
      Message: digest,
      MessageType: "DIGEST",
      Signature: signed.Signature,
      SigningAlgorithm: "ECDSA_SHA_256",
    })
  );
  return verified.SignatureValid ?? false;
}

export async function ecdsaWithAzureKeyVault(vaultUrl: string): Promise<boolean> {
  const credential = new DefaultAzureCredential();
  const keyClient = new KeyClient(vaultUrl, credential);
  const key = await keyClient.createEcKey("sample-signing-key", { curve: "P-256" });
  const cryptographyClient = new CryptographyClient(key, credential);
  const digest = sha256(message);
  const { result: signature } = await cryptographyClient.sign("ES256", digest);
  const { result: dataSignature } = await cryptographyClient.signData("ES256", message);
  const { result: valid } = await cryptographyClient.verify("ES256", digest, signature);
  return valid && dataSignature.length > 0;
}

export async function ecdsaWithGoogleCloudKms(projectId: string, locationId: string, keyRingId: string): Promise<Uint8Array | string | null | undefined> {
  const client = new KeyManagementServiceClient();
  const cryptoKeyId = "sample-signing-key";
  await client.createCryptoKey({
    parent: client.keyRingPath(projectId, locationId, keyRingId),
    cryptoKeyId,
    cryptoKey: {
      purpose: "ASYMMETRIC_SIGN",
      versionTemplate: { algorithm: "EC_SIGN_P256_SHA256" },
    },
  });
  const [response] = await client.asymmetricSign({
    name: client.cryptoKeyVersionPath(projectId, locationId, keyRingId, cryptoKeyId, "1"),
    digest: { sha256: sha256(message) },
  });
  return response.signature;
}
