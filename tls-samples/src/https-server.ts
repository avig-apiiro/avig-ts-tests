import https from 'node:https';

export function createServer(): https.Server {
  return new https.Server({ ciphers: 'ECDHE-ECDSA-AES256-GCM-SHA384' });
}
