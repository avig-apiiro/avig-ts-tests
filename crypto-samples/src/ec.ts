import { randomBytes } from "node:crypto";
import { encrypt, decrypt, PrivateKey } from "eciesjs";
import eccrypto from "eccrypto";
import * as torusEccrypto from "@toruslabs/eccrypto";
import EthCrypto from "eth-crypto";
import * as eciesGeth from "ecies-geth";
import { CipherSuite, DhkemP256HkdfSha256, HkdfSha256, Aes128Gcm } from "@hpke/core";
import { generateKeyPair, CompactEncrypt, compactDecrypt, exportJWK, importJWK } from "jose";
import nodeJose from "node-jose";
import * as openpgp from "openpgp";

const message = new TextEncoder().encode("synthetic sample payload");

export function ecWithEciesjs(): Uint8Array {
  const receiver = new PrivateKey();
  const sealed = encrypt(receiver.publicKey.toHex(), message);
  return decrypt(receiver.secret, sealed);
}

export async function ecWithEccrypto(): Promise<Buffer> {
  const privateKey = eccrypto.generatePrivate();
  const publicKey = eccrypto.getPublic(privateKey);
  const sealed = await eccrypto.encrypt(publicKey, Buffer.from(message));
  return eccrypto.decrypt(privateKey, sealed);
}

export async function ecWithToruslabsEccrypto(): Promise<Uint8Array> {
  const privateKey = torusEccrypto.generatePrivate();
  const publicKey = torusEccrypto.getPublic(privateKey);
  const sealed = await torusEccrypto.encrypt(publicKey, message);
  return torusEccrypto.decrypt(privateKey, sealed);
}

export async function ecWithEthCrypto(): Promise<string> {
  const identity = EthCrypto.createIdentity();
  const sealed = await EthCrypto.encryptWithPublicKey(identity.publicKey, "synthetic sample payload");
  return EthCrypto.decryptWithPrivateKey(identity.privateKey, sealed);
}

export async function ecWithEciesGeth(): Promise<Buffer> {
  const privateKey = randomBytes(32);
  const publicKey = await eciesGeth.getPublic(privateKey);
  const sealed = await eciesGeth.encrypt(publicKey, Buffer.from(message));
  return eciesGeth.decrypt(privateKey, sealed);
}

export async function ecWithHpke(): Promise<ArrayBuffer> {
  const suite = new CipherSuite({
    kem: new DhkemP256HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Aes128Gcm(),
  });
  const recipient = await suite.kem.generateKeyPair();
  const sealed = await suite.seal({ recipientPublicKey: recipient.publicKey }, message);
  return suite.open({ recipientKey: recipient.privateKey, enc: sealed.enc }, sealed.ct);
}

export async function ecWithJose(): Promise<Uint8Array> {
  const { publicKey, privateKey } = await generateKeyPair("ECDH-ES", { crv: "P-256", extractable: true });
  const recipientKey = await importJWK(await exportJWK(publicKey), "ECDH-ES+A256KW");
  const jwe = await new CompactEncrypt(message)
    .setProtectedHeader({ alg: "ECDH-ES+A256KW", enc: "A256GCM" })
    .encrypt(recipientKey);
  const { plaintext } = await compactDecrypt(jwe, privateKey);
  return plaintext;
}

export async function ecWithNodeJose(): Promise<Buffer> {
  const keystore = nodeJose.JWK.createKeyStore();
  const key = await keystore.generate("EC", "P-256", { alg: "ECDH-ES", use: "enc" });
  const jwe = await nodeJose.JWE.createEncrypt({ format: "compact", fields: { alg: "ECDH-ES", enc: "A256GCM" } }, key)
    .update(Buffer.from(message))
    .final();
  const result = await nodeJose.JWE.createDecrypt(keystore).decrypt(jwe);
  return result.plaintext;
}

export async function ecWithOpenpgp(): Promise<string> {
  const { privateKey, publicKey } = await openpgp.generateKey({
    type: "ecc",
    curve: "nistP256",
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
