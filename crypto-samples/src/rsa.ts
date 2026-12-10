import { constants, generateKeyPairSync, privateDecrypt, publicEncrypt, randomBytes, webcrypto } from "node:crypto";
import * as crypto from "crypto";
import { Crypto } from "@peculiar/webcrypto";
import forge from "node-forge";
import NodeRSA from "node-rsa";
import JSEncrypt from "jsencrypt";
import { CompactEncrypt, compactDecrypt, exportSPKI, generateKeyPair, importSPKI } from "jose";
import nodeJose from "node-jose";
import { KEYUTIL, KJUR } from "jsrsasign";
import * as openpgp from "openpgp";
import { CreateKeyCommand, DecryptCommand, EncryptCommand, KMSClient } from "@aws-sdk/client-kms";
import { CryptographyClient, KeyClient } from "@azure/keyvault-keys";
import { DefaultAzureCredential } from "@azure/identity";
import { KeyManagementServiceClient } from "@google-cloud/kms";
import { CommitmentPolicy, RawRsaKeyringNode, buildClient } from "@aws-crypto/client-node";

const payload = new TextEncoder().encode("synthetic sample payload");

export function rsaWithNodeCrypto(): Buffer {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 3072,
    publicExponent: 0x10001,
  });
  const encrypted = publicEncrypt(
    { key: publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    payload,
  );
  return privateDecrypt(
    { key: privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    encrypted,
  );
}

export function rsaWithNodeCryptoNamespace(): { pssKeyType: string | undefined; recovered: Buffer } {
  const pss = crypto.generateKeyPairSync("rsa-pss", {
    modulusLength: 2048,
    hashAlgorithm: "sha256",
    mgf1HashAlgorithm: "sha256",
  });
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const rawSignature = crypto.privateEncrypt(
    { key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING },
    Buffer.from(payload),
  );
  return {
    pssKeyType: pss.publicKey.asymmetricKeyType,
    recovered: crypto.publicDecrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, rawSignature),
  };
}

export async function rsaWithWebCrypto(): Promise<ArrayBuffer> {
  const keyPair = await webcrypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"],
  );
  const spki = await webcrypto.subtle.exportKey("spki", keyPair.publicKey);
  const publicKey = await webcrypto.subtle.importKey("spki", spki, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
  const encrypted = await webcrypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, payload);
  return webcrypto.subtle.decrypt("RSA-OAEP", keyPair.privateKey, encrypted);
}

export async function rsaWithPeculiarWebCrypto(): Promise<ArrayBuffer> {
  const peculiar = new Crypto();
  const keyPair = await peculiar.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 4096,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-512",
    },
    false,
    ["encrypt", "decrypt"],
  );
  const encrypted = await peculiar.subtle.encrypt({ name: "RSA-OAEP" }, keyPair.publicKey, payload);
  return peculiar.subtle.decrypt("RSA-OAEP", keyPair.privateKey, encrypted);
}

export function rsaWithForge(): string {
  const keyPair = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
  const oaepOptions = { md: forge.md.sha256.create(), mgf1: { md: forge.md.sha256.create() } };
  const encrypted = keyPair.publicKey.encrypt("synthetic sample payload", "RSA-OAEP", oaepOptions);
  return keyPair.privateKey.decrypt(encrypted, "RSA-OAEP", oaepOptions);
}

export function rsaWithNodeRsa(): string {
  const key = new NodeRSA({ b: 2048 });
  key.setOptions({ encryptionScheme: "pkcs1_oaep" });
  const encrypted = key.encrypt("synthetic sample payload", "base64");
  return key.decrypt(encrypted, "utf8");
}

export function rsaWithJsEncrypt(): string | false {
  const generator = new JSEncrypt({ default_key_size: "2048" });
  generator.getKey();
  const encryptor = new JSEncrypt();
  encryptor.setPublicKey(generator.getPublicKey());
  const encrypted = encryptor.encrypt("synthetic sample payload");
  if (encrypted === false) {
    return false;
  }
  const decryptor = new JSEncrypt();
  decryptor.setPrivateKey(generator.getPrivateKey());
  return decryptor.decrypt(encrypted);
}

export async function rsaWithJose(): Promise<Uint8Array> {
  const { publicKey, privateKey } = await generateKeyPair("RSA-OAEP-256", { modulusLength: 3072, extractable: true });
  const recipientKey = await importSPKI(await exportSPKI(publicKey), "RSA-OAEP-256");
  const jwe = await new CompactEncrypt(payload)
    .setProtectedHeader({ alg: "RSA-OAEP-256", enc: "A256GCM" })
    .encrypt(recipientKey);
  const { plaintext } = await compactDecrypt(jwe, privateKey);
  return plaintext;
}

export async function rsaWithNodeJose(): Promise<Buffer> {
  const keystore = nodeJose.JWK.createKeyStore();
  const key = await keystore.generate("RSA", 2048, { alg: "RSA-OAEP", use: "enc" });
  const jwe = await nodeJose.JWE.createEncrypt({ format: "compact", fields: { alg: "RSA-OAEP", enc: "A256GCM" } }, key)
    .update(Buffer.from(payload))
    .final();
  const result = await nodeJose.JWE.createDecrypt(keystore).decrypt(jwe);
  return result.plaintext;
}

export function rsaWithJsrsasign(): string {
  const { prvKeyObj, pubKeyObj } = KEYUTIL.generateKeypair("RSA", 2048);
  const encryptedHex = KJUR.crypto.Cipher.encrypt("synthetic sample payload", pubKeyObj, "RSAOAEP256");
  return KJUR.crypto.Cipher.decrypt(encryptedHex, prvKeyObj, "RSAOAEP256");
}

export async function rsaWithOpenpgp(): Promise<string> {
  const { privateKey, publicKey } = await openpgp.generateKey({
    type: "rsa",
    rsaBits: 3072,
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

export async function rsaWithAwsKms(): Promise<Uint8Array | undefined> {
  const client = new KMSClient({ region: "us-east-1" });
  const created = await client.send(new CreateKeyCommand({ KeySpec: "RSA_3072", KeyUsage: "ENCRYPT_DECRYPT" }));
  const keyId = created.KeyMetadata?.KeyId;
  const encrypted = await client.send(
    new EncryptCommand({ KeyId: keyId, Plaintext: payload, EncryptionAlgorithm: "RSAES_OAEP_SHA_256" }),
  );
  const decrypted = await client.send(
    new DecryptCommand({ KeyId: keyId, CiphertextBlob: encrypted.CiphertextBlob, EncryptionAlgorithm: "RSAES_OAEP_SHA_256" }),
  );
  return decrypted.Plaintext;
}

export async function rsaWithAzureKeyVault(vaultUrl: string): Promise<Uint8Array> {
  const credential = new DefaultAzureCredential();
  const keyClient = new KeyClient(vaultUrl, credential);
  const key = await keyClient.createRsaKey("sample-rsa-key", { keySize: 3072 });
  const cryptographyClient = new CryptographyClient(key, credential);
  const encrypted = await cryptographyClient.encrypt({ algorithm: "RSA-OAEP-256", plaintext: payload });
  const wrapped = await cryptographyClient.wrapKey("RSA-OAEP", randomBytes(32));
  await cryptographyClient.unwrapKey("RSA-OAEP", wrapped.result);
  const decrypted = await cryptographyClient.decrypt({ algorithm: "RSA-OAEP-256", ciphertext: encrypted.result });
  return decrypted.result;
}

export async function rsaWithGoogleCloudKms(keyVersionName: string): Promise<Uint8Array | string | null | undefined> {
  const client = new KeyManagementServiceClient();
  const [publicKey] = await client.getPublicKey({ name: keyVersionName });
  const ciphertext = publicEncrypt(
    { key: publicKey.pem ?? "", padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    payload,
  );
  const [result] = await client.asymmetricDecrypt({ name: keyVersionName, ciphertext });
  return result.plaintext;
}

export async function rsaWithAwsEncryptionSdk(): Promise<Buffer> {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 3072,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const keyring = new RawRsaKeyringNode({
    keyNamespace: "sample-namespace",
    keyName: "sample-rsa-key",
    rsaKey: { publicKey, privateKey },
    padding: constants.RSA_PKCS1_OAEP_PADDING,
    oaepHash: "sha256",
  });
  const { encrypt, decrypt } = buildClient(CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT);
  const { result } = await encrypt(keyring, payload);
  const { plaintext } = await decrypt(keyring, result);
  return plaintext;
}
