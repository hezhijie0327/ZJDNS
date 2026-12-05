# Transport Layer Security (TLS)

This repository is an extension of the golang standard library [crypto/tls](https://pkg.go.dev/crypto/tls)

## Install

```shell
go get gitlab.com/go-extension/tls
```

## Features

- AES CCM cipher
- ARIA cipher
- CAMELLIA cipher
- SM4 cipher, CurveSM2
- Kernel TLS (KTLS)
- Encrypt-then-MAC (RFC 7366)
- TLS 1.3 0-RTT (Early Data)
- TLS 1.3 FFDHE Key Exchange (RFC 7919)
- TLS 1.3 Delegated Credential (RFC 9345)
- Compressed certificate
- Record Size Limit
- Application-Layer Protocol Settings (ALPS)
- GREASE
- Custom extension
- The latest SSLKEYLOGFILE specification (RFC 9850)
- Custom fingerprint for Client via [tlsfinger](https://gitlab.com/go-extension/tlsfinger)
- Custom fingerprint for Server

## Credits

- [uTLS](https://github.com/refraction-networking/utls)
- [Cloudflare tls-tris](https://github.com/cloudflare/tls-tris)
- [Cloudflare Golang](https://github.com/cloudflare/go)
- [goktls](https://github.com/secure-for-ai/goktls/)
