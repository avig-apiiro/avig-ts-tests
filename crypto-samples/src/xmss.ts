// qrllib ships Emscripten bundles without type declarations.
// @ts-ignore
import libqrl from 'qrllib/build/libjsqrl.js';
// @ts-ignore
import * as qrllibNamespace from 'qrllib/build/libjsqrl.js';
// @ts-ignore
import 'qrllib/build/offline-libjsqrl.js';
import { generate, sign, verify } from '@transmute/xmss';
import * as transmuteXmss from '@transmute/xmss';
import { randomBytes } from 'node:crypto';

declare const QRLLIB: any;

const message = Buffer.from('synthetic sample payload');

function whenReady(qrl: any): Promise<any> {
  if (qrl.calledRun) {
    return Promise.resolve(qrl);
  }
  return new Promise((resolve) => {
    qrl.onRuntimeInitialized = () => resolve(qrl);
  });
}

function toUint8Vector(qrl: any, bytes: Uint8Array): any {
  const vector = new qrl.Uint8Vector();
  for (const byte of bytes) {
    vector.push_back(byte);
  }
  return vector;
}

export async function xmssWithQrllib(): Promise<boolean> {
  const qrl = await whenReady(libqrl);
  const seed = qrl.getRandomSeed(48);
  const height = 10;
  const signer = qrl.Xmss.fromParameters(seed, height, qrl.eHashFunction.SHAKE_128);
  const publicKey = toUint8Vector(qrl, Buffer.from(signer.getPK(), 'hex'));
  const messageVector = toUint8Vector(qrl, message);
  const signature = signer.sign(messageVector);
  return qrl.Xmss.verify(messageVector, signature, publicKey);
}

export async function xmssWithQrllibBasic(): Promise<boolean> {
  const qrl = await whenReady(qrllibNamespace.default ?? qrllibNamespace);
  const height = 6;
  const wotsParamW = 4;
  const signer = qrl.XmssBasic.fromParameters(
    toUint8Vector(qrl, randomBytes(48)),
    height,
    qrl.eHashFunction.SHA2_256,
    qrl.eAddrFormatType.SHA256_2X,
    wotsParamW,
  );
  signer.setIndex(1);
  const publicKey = toUint8Vector(qrl, Buffer.from(signer.getPK(), 'hex'));
  const messageVector = toUint8Vector(qrl, message);
  const signature = signer.sign(messageVector);
  return qrl.XmssBasic.verify(messageVector, signature, publicKey, height);
}

export async function xmssWithQrllibOfflineGlobal(): Promise<boolean> {
  const qrl = await whenReady(QRLLIB);
  const signer = qrl.Xmss.fromParameters(qrl.getRandomSeed(48), 8, qrl.eHashFunction.SHAKE_256);
  const restored = qrl.Xmss.fromHexSeed(signer.getHexSeed());
  const publicKey = toUint8Vector(qrl, Buffer.from(restored.getPK(), 'hex'));
  const messageVector = toUint8Vector(qrl, message);
  const signature = restored.sign(messageVector);
  return qrl.Xmss.verify(messageVector, signature, publicKey);
}

export async function xmssWithTransmute(): Promise<boolean> {
  const jwk = await generate();
  const signature = await sign(message, jwk);
  return verify(message, signature, jwk);
}

export async function xmssWithTransmuteNamespace(): Promise<boolean> {
  const jwk = await transmuteXmss.generate();
  const signature = await transmuteXmss.sign(message, jwk);
  return transmuteXmss.verify(message, signature, jwk);
}
