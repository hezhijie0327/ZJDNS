# routedns Mutual-TLS Interop

Live interop between ZJDNS and [folbricht/routedns](https://github.com/folbricht/routedns)
over mutual-TLS DoT, in both directions:

- **Direction A** — ZJDNS as the mTLS *client*: ZJDNS-A forwards to a routedns
  DoT listener that runs `mutual-tls = true` (RequireAndVerifyClientCert),
  presenting `upstreams[].client_cert`.
- **Direction B** — routedns as the mTLS *client*: routedns presents
  `client-crt`/`client-key` to ZJDNS-A's DoT listener, which arms
  `RequireAndVerifyClientCert` via `certificate.tls.client_ca_file`.

Verified live: both directions answer from the far end's zone rule under
load (2700/2776 queries, 0 fail), and the client certificate observed on the
wire carries the configured SAN.

## Layout

```text
benchclient ──udp──▶ ZJDNS-A ──DoT+mTLS──▶ routedns-A ──udp──▶ ZJDNS-B
 (query A)            :5311   client_cert   :5314            :5321 zone
                                                            fwd.interop.mtlstest.net = 192.0.2.54

benchclient ──udp──▶ routedns-B ──DoT+mTLS──▶ ZJDNS-A
 (query B)            :5313   client-crt     :5312 zone
                                             interop.mtlstest.net = 192.0.2.53
```

`minter.go` mints the shared PKI (ECDSA P-256, one CA): `ca.pem`,
`server.pem`/`server.key` (SAN `dns.example.org` + loopback, ServerAuth) and
`client.pem`/`client.key` (SAN `zjdns.clients.test`, ClientAuth).

## Steps

```bash
# 0. Build the binaries (routedns needs its own module checkout).
git clone --depth 1 https://github.com/folbricht/routedns /tmp/routedns
(cd /tmp/routedns && go build -o routedns.exe ./cmd/routedns)
go build -o zjdns.exe ./cmd/zjdns
(cd docs && go build -o benchclient.exe ./benchmark/loadtest)

# 1. Mint the certificates into this directory.
go run minter.go certs

# 2. Validate the ZJDNS configs.
go run ../../cmd/zjdns --check --config zjdns-a.json
go run ../../cmd/zjdns --check --config zjdns-b.json

# 3. Start the four processes (run from this directory — the configs
#    reference certs/ relatively).
zjdns.exe --config zjdns-a.json &
zjdns.exe --config zjdns-b.json &
routedns.exe routedns-a.toml &
routedns.exe routedns-b.toml &

# 4. Direction A: ZJDNS presents the client certificate to routedns.
go run query-probe.go 127.0.0.1:5311 fwd.interop.mtlstest.net
#   rcode=0 ancount=1 A=192.0.2.54

# 5. Direction B: routedns presents the client certificate to ZJDNS.
go run query-probe.go 127.0.0.1:5313 interop.mtlstest.net
#   rcode=0 ancount=1 A=192.0.2.53

# 6. Load both directions (answer content still verified by step 4/5).
benchclient.exe -proto udp -addr 127.0.0.1:5311 \
  -qname "fwd.interop.mtlstest.net." -workers 4 -seconds 4
benchclient.exe -proto udp -addr 127.0.0.1:5313 \
  -qname "interop.mtlstest.net." -workers 4 -seconds 4
```

## Configuration notes

- routedns listener options: `mutual-tls = true` requires `ca` (the pool the
  client chains are verified against); its own server certificate rides
  `server-crt`/`server-key`. routedns resolver options: `client-crt` +
  `client-key` present the client identity, `ca` pins the trusted root for
  the server certificate, `server-name` is the verification name.
- ZJDNS: `certificate.tls.client_ca_file` arms RequireAndVerifyClientCert on
  every TLS-family listener; `upstreams[].client_cert` carries the outbound
  identity. The upstream uses `skip_tls_verify: true` +
  `privacy_profile: "opportunistic"` because the rigs' server certificate is
  minted from a private CA (ZJDNS has no per-upstream CA-file option; use
  `cert_hashes` pins for a verified variant).

## Gotchas

- **Do not use `.test` names**: RFC 6761 special-use domains are answered
  locally by ZJDNS's Special middleware (NXDOMAIN) before the upstream is
  consulted — the interop chain then never sees a query. Any ordinary TLD
  (`.net` here) works; an operator zone rule outranks the registry default,
  which is why `interop.mtlstest.net` (zone on ZJDNS-A) resolves.
- **routedns has no static resolver type** — its final hop needs a real
  server, hence ZJDNS-B serving the zone over plain UDP.
- **ExecuteTLCP/ExecuteTLS double-dial**: a failed pooled attempt is retried
  on a fresh connection — interop test servers must accept in a loop, not
  once (see the TransportDial test note in the mTLS tests).

## ZJDNS ↔ ZJDNS (same-software both ends)

The same two credentials also drive an all-ZJDNS chain — the client shape
(`upstreams[].client_cert`) against the armed shape
(`certificate.tls.client_ca_file`), no third-party tool involved:

```bash
cd z2z
go run ../../../cmd/zjdns --check --config server-armed.json
go run ../../../cmd/zjdns --check --config server-client.json
go run ../../../cmd/zjdns --config server-armed.json &   # armed DoT :15412, zone z2z.mtlstest.net, UDP :15411
go run ../../../cmd/zjdns --config server-client.json &  # udp :15421 → DoT+mTLS upstream :15412
dig @127.0.0.1 -p 15421 z2z.mtlstest.net A +short        # 192.0.2.61
```

Negative control: drop `client_cert` from `server-client.json` and the same
dig returns nothing (the armed listener aborts the handshake with
`certificate_required`; the upstream exchange fails).  Live-verified in the
2026-12-30 audit round together with the routedns directions above.
