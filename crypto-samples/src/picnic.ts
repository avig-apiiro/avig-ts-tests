// liboqs-node ships no type declarations.
// @ts-ignore
import { Signature, Sigs } from 'liboqs-node';
// @ts-ignore
import * as oqs from 'liboqs-node';
// @ts-ignore
import liboqs from 'liboqs-node';

const message = Buffer.from('synthetic sample payload');

export function picnicWithLiboqsNode(): boolean {
  if (!Sigs.isAlgorithmEnabled('picnic3_L1')) {
    return false;
  }
  const signer = new Signature('picnic3_L1');
  const publicKey: Buffer = signer.generateKeypair();
  const signature: Buffer = signer.sign(message);
  return signer.verify(message, signature, publicKey);
}

export function picnicWithLiboqsNodeNamespace(): boolean {
  const signer = new oqs.Signature('picnic_L3_FS');
  const publicKey: Buffer = signer.generateKeypair();
  const secretKey: Buffer = signer.exportSecretKey();
  const restored = new oqs.Signature('picnic_L3_FS', secretKey);
  const signature: Buffer = restored.sign(message);
  const verifier = new oqs.Signature('picnic_L3_FS');
  return verifier.verify(message, signature, publicKey);
}

export function picnicWithLiboqsNodeDefault(): boolean {
  const signer = new liboqs.Signature('picnic_L5_full');
  const details = signer.getDetails();
  const publicKey: Buffer = signer.generateKeypair();
  const signature: Buffer = signer.sign(message);
  return details.maxSignatureLength >= signature.length && signer.verify(message, signature, publicKey);
}
