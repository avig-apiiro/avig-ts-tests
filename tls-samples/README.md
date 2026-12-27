# Node TLS samples

Expected `TLS Node` framework usage per file. Multiple values are joined with U+001F, shown here as a comma.

| File | Expected |
|---|---|
| `secure-context.ts` | `TlsCipherSuites` = TLS_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256<br>`TlsGroups` = x25519, secp256r1<br>`TlsSignatureSchemes` = ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256<br>versions 1.2, 1.3 |
| `agent-cipher-keywords.js` (module scope) | `TlsCipherList` = HIGH:!aNULL:!MD5, no `TlsCipherSuites` |
| `mixed-cipher-string.js` | `TlsCipherList` = ECDHE-RSA-AES128-GCM-SHA256:HIGH:!aNULL, no `TlsCipherSuites` |
| `joined-ciphers.js` | `TlsCipherSuites` = TLS_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 |
| `combined-calls.js` | `TlsCipherSuites` = TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 |
| `legacy-signature-scheme.js` | `TlsSignatureSchemes` = rsa_pkcs1_sha256 |
| `separate-functions.js` | `TlsGroups` = X25519MLKEM768 only |
| `version-range.js` | `TlsCipherSuites` = TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, version 1.2 only |
| `unresolved-options.js` | detected, none of the four properties |
| `joined-express-route.js` | no TLS usage; API route `/api/users` |
| `default-separator.js` | `TlsCipherSuites` = TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 |
| `tls-server.js` | `TlsSignatureSchemes` = ecdsa_secp384r1_sha384, rsa_pss_rsae_sha384 |
| `tls-socket.js` | `TlsGroups` = secp521r1 |
| `https-server.ts` | `TlsCipherSuites` = TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 |
| `https-request.js` | `TlsCipherSuites` = TLS_CHACHA20_POLY1305_SHA256<br>`TlsGroups` = x25519 |
| `https-get-url.js` (options after the URL) | `TlsCipherSuites` = TLS_AES_256_GCM_SHA384 |
| `module-and-function.js` | `TlsGroups` = x25519 only, the function wins over module scope |
| `joined-sequelize-model.js` | no TLS usage; data model `audit_log` with field `message` |
