import tls from 'node:tls';

export function createContext(): tls.SecureContext {
  return tls.createSecureContext({
    minVersion: 'TLSv1.2',
    ciphers: 'TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-AES128-GCM-SHA256',
    ecdhCurve: 'X25519:prime256v1',
    sigalgs: 'ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256',
  });
}
