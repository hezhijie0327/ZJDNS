# Debug Guide

## Directory Layout

```text
docs/debug/
├── debug.md                # this file
├── pprof-dual.sh           # dual-end load test & pprof collection script (see the "Dual-End Load Test" section)
├── port-share-matrix.sh    # shared-port matrix: every subset of HTTPS/HTTPoverTLCP/DNSCrypt/ODoH (+DoH3) on one port, started and probed
├── domains.txt             # 186 domains (sorted, deduped) for batch tests
├── loopback/               # ZJDNS ↔ ZJDNS protocol loopback tests
│   ├── server.json         # server: all protocols + self-signed TLS + DNSCrypt + TLCP/DTLCP
│   ├── server-dnssec.json  # server: recursive mode, bogus answers fail closed (dnssec_enforce written explicitly)
│   ├── server-shared.json  # server: shared ports (TCP 20443: HTTPS+HTTPoverTLCP+DNSCrypt, TCP 20853: DoT+TLCP-DoT, UDP 20443: HTTP3+DNSCrypt, UDP 20853: DoQ+DTLS+DTLCP)
│   ├── server-odoh-relay.json  # server: ODoH relay-only instance (/proxy over TLS and TLCP, port 10446)
│   ├── recursive-mqtype.json          # server: recursive mode + mqtype [1,28] (RFC 10029 merge)
│   ├── client-udp.json     # client: UDP → server
│   ├── client-tcp.json     # client: TCP → server
│   ├── client-tls.json     # client: TLS → server
│   ├── client-https.json   # client: HTTPS → server
│   ├── client-http3.json   # client: HTTP3 → server
│   ├── client-odoh.json    # client: ODoH → server (configs auto-fetched)
│   ├── client-odoh-relay.json # client: ODoH via the relay instance (/proxy) → server
│   ├── client-odoh-tlcp-relay.json    # client: ODoH over TLCP via the relay instance → shared-port server
│   ├── client-quic.json    # client: QUIC → server
│   ├── client-dtls.json    # client: DTLS → server
│   ├── client-tlcp.json    # client: TLCP → server
│   ├── client-http-tlcp.json           # client: HTTP over TLCP → server
│   ├── client-dtlcp.json   # client: DTLCP → server
│   ├── client-mqtype.json  # client: UDP + mqtype [1,28] → server (RFC 10029 bundle)
│   ├── client-dnscrypt.json            # client: DNSCrypt (PQ preferred) → server
│   ├── client-dnscrypt-classic.json    # client: DNSCrypt (classical only) → server
│   ├── client-dnscrypt-ephemeral.json  # client: DNSCrypt + ephemeral_keys + PQ → server
│   ├── client-dnscrypt-ephemeral-classical.json  # client: DNSCrypt + ephemeral_keys (classical only) → server
│   ├── client-shared-tls.json          # client: TLS → shared port 20853 (TLS+TLCP)
│   ├── client-shared-quic.json         # client: QUIC → shared port 20853 (QUIC+DTLS+DTLCP)
│   ├── client-shared-https.json        # client: HTTPS → shared port 20443 (HTTPS+HTTPoverTLCP)
│   ├── client-shared-dtls.json         # client: DTLS → shared port 20853 (QUIC+DTLS+DTLCP)
│   ├── client-shared-tlcp.json         # client: TLCP → shared port 20853 (TLS+TLCP)
│   ├── client-shared-dtlcp.json        # client: DTLCP → shared port 20853 (QUIC+DTLS+DTLCP)
│   ├── client-shared-http-tlcp.json    # client: HTTPoverTLCP → shared port 20443 (HTTPS+HTTPoverTLCP)
│   ├── client-shared-odoh.json         # client: ODoH over TLS → shared port 20443
│   ├── client-shared-odoh-tlcp.json    # client: ODoH over TLCP → shared port 20443
│   └── client-shared-odoh3.json        # client: ODoH over HTTP/3 → shared port 20443
├── routedns/               # ZJDNS ↔ RouteDNS tests
│   ├── dtls-client.toml    # RouteDNS DTLS client → ZJDNS DTLS server
│   │                            #   Prerequisite: generate cert with the openssl
│   │                            #   command in the toml's header (SAN IP:127.0.0.1,
│   │                            #   cert outside /tmp) and configure ZJDNS to use it
│   └── README.md           # mutual-TLS DoT interop, both directions
│       #   minter.go (PKI), zjdns-a.json / routedns-a.toml (ZJDNS client →
│       #   routedns mutual-tls listener), zjdns-b.json / routedns-b.toml
│       #   (routedns client → ZJDNS mTLS listener), query-probe.go (answer
│       #   check).  See routedns/README.md for the full steps.
├── dnscrypt/               # ZJDNS ↔ DNSCrypt-proxy tests
│   ├── zjdns-server.json          # ZJDNS DNSCrypt server (dual-cert: classical + PQ)
│   ├── proxy-pq.toml                     # DNSCrypt-proxy client (pqdnscrypt=true, default)
│   ├── proxy-classic.toml                # DNSCrypt-proxy client (pqdnscrypt=false)
│   ├── proxy-classic-ephemeral.toml      # DNSCrypt-proxy client (classical + ephemeral keys)
│   ├── relay-server.json                 # ZJDNS Anonymized DNSCrypt relay target (anonymized on)
│   └── proxy-relay.toml                  # DNSCrypt-proxy routed via the ZJDNS relay → Quad9
├── defense/                # Anti-pollution defense scenarios
│   ├── spoofguard.json              # forwarding UDP + spoofguard (8.8.8.8)
│   ├── splitguard.json              # forwarding TCP + splitguard (8.8.8.8)
│   ├── hopguard.json                # forwarding UDP + hopguard (TTL-based, 8.8.8.8)
│   ├── hopguard-spoofguard.json     # forwarding UDP + hopguard + spoofguard (8.8.8.8)
│   ├── spoofguard-socks5.json           # forwarding UDP + spoofguard over SOCKS5 proxy
│   ├── poisonguard.json             # recursive + poisonguard (content detection)
│   └── recursive-defense.json       # recursive all five: poisonguard + spoofguard + splitguard + hopguard + capsguard
├── upstream/               # ZJDNS → external upstream tests
│   ├── alidns-tls.json      # AliDNS via TLS
│   ├── alidns-https.json    # AliDNS via HTTPS
│   ├── alidns-http3.json    # AliDNS via HTTP3
│   ├── alidns-quic.json     # AliDNS via QUIC
│   ├── quad9-dnscrypt.json  # Quad9 via DNSCrypt
│   ├── dnspod-http-tlcp.json  # DNSpod via HTTP over TLCP (ShangMi)
│   └── fallback.json        # recursive primary + 8.8.8.8 fallback (delayed adoption,
│                            #   EDE 65280, background cache fill) + pprof for leak checks
└── rfc8998/                 # RFC 8998 (SM cipher suites for TLS 1.3) tests
    └── smpeer/              # SM-only TLS peer tool: DoT/DoH client + SM-only DoT server
                             #   (build: go build -o /tmp/smpeer ./docs/debug/rfc8998/smpeer)
```

RouteDNS, DNSCrypt-proxy, and AdGuard DNS Proxy are external tools tested
against ZJDNS. RouteDNS and DNSCrypt-proxy have config files in `routedns/`
and `dnscrypt/` respectively; dnsproxy is CLI-only (flags inline).

## Prerequisites

```bash
# Build ZJDNS
go build -o /tmp/zjdns ./cmd/zjdns
```

> [!NOTE]
> **Windows (Git Bash)**: `pkill` is unavailable — use `taskkill //F //IM zjdns.exe` (or
> record the PID and `taskkill //F //PID <pid>`). Config paths like `/tmp/...` are
> Unix-style; on Windows use `C:/Users/<user>/AppData/Local/Temp/...` (Go
> binaries resolve `/tmp` as a Windows path and will fail to find the file).
> Prefix `openssl -subj` with `MSYS_NO_PATHCONV=1` to prevent Git Bash from
> rewriting the path.

### DNSCrypt-proxy (external)

> [!IMPORTANT]
> **Must be built from source.** Homebrew's `dnscrypt-proxy` (2.1.18) packages an
> older Go compiler that lacks the X-Wing PQ KEM implementation. Only the
> source build supports `pqdnscrypt`.

```bash
git clone https://github.com/dnscrypt/dnscrypt-proxy.git /tmp/dnscrypt-proxy
cd /tmp/dnscrypt-proxy
go build -o dnscrypt-proxy ./dnscrypt-proxy
# Binary: /tmp/dnscrypt-proxy/dnscrypt-proxy
```

### Anonymized DNSCrypt Relay (external)

ZJDNS as an Anonymized DNSCrypt relay target (dnscrypt-proxy routes a real
public resolver through it):

```bash
/tmp/zjdns -config docs/debug/dnscrypt/relay-server.json &   # relay on 127.0.0.1:22444
sleep 2
/tmp/dnscrypt-proxy -config docs/debug/dnscrypt/proxy-relay.toml &  # listen 127.0.0.1:2553
sleep 3
dig @127.0.0.1 -p 2553 cloudflare.com A
```

Gates (2026-12-06, dnscrypt-proxy 2.1.21; re-verified 2026-12-16 on a master
build):

- proxy log: `Anonymized DNS: routing [quad9-relayed] via [zjdns-relay]`
- relay log (debug): `relay forwarded … query, returned 317B certificate
  response` and `… encrypted response` lines; no `i/o timeout` beyond
  Quad9's own UDP loss retries
- answers match a direct Quad9 query

Notes:

- Each target needs its own explicit `relay.addresses.allow` entry.  The
  default gate requires a **globally routable** target (§10.3), and a
  non-empty allow list default-denies everything it did not list.
  `relay-server.json` lists two: loopback (`127.0.0.0/8`, `::1`) opts in to
  the single-host closed loop, and `149.112.112.0/24` admits the Quad9
  target `proxy-relay.toml` names — a loopback-only list denied it with
  `target denied by the destination policy`.  Unit tests use the same allow
  entries — no gate bypass seam.
- The relay's hop to the target is a direct UDP dial.  From a network without
  a stable path to Quad9, run the single-host loop instead: route a stamp for
  the local target (`127.0.0.1:12443` — `loopback/server.json` or
  `dnscrypt/zjdns-server.json`) through the same relay; it exercises the
  identical relay path (dnscrypt-proxy → relay 22444 → local target).
- dnscrypt-proxy fetches certs through the relay padded to ~3172B; smaller
  unpadded probes are correctly dropped by the anti-amplification bound
  (response must not exceed the encapsulated query).
- The worker-saturation path drops relay queries on purpose (forwarding is
  never "cheap work" for an inline read loop).

### RouteDNS (external)

> [!IMPORTANT]
> **Must be built from source.** No prebuilt binaries are distributed.

```bash
git clone https://github.com/folbricht/routedns.git /tmp/routedns
cd /tmp/routedns
go build -o routedns ./cmd/routedns
# Binary: /tmp/routedns/routedns
```

RouteDNS DTLS **requires a pre-generated CA certificate**. ZJDNS uses
`self_signed: true` which generates an in-memory cert each startup — RouteDNS
cannot verify this without the matching CA cert on disk. See § RouteDNS DTLS
Test below for setup instructions.

### AdGuard DNS Proxy (external)

```bash
git clone https://github.com/AdguardTeam/dnsproxy.git /tmp/dnsproxy
cd /tmp/dnsproxy
go build -o dnsproxy .
# Binary: /tmp/dnsproxy/dnsproxy
```

### TLS / TLCP Certificates

ZJDNS loopback and upstream tests use `self_signed: true` on the server and
`"privacy_profile": "opportunistic"` together with `skip_tls_verify: true` on
the client's upstream — the only profile under which a skipped certificate
check loads (RFC 8310 §5); no external cert generation is needed.

## Loopback Tests (ZJDNS ↔ ZJDNS)

Start the server once (all protocols):

```bash
/tmp/zjdns -config docs/debug/loopback/server.json &
sleep 3
```

### Client Ports Reference

All forwarding clients accept queries on both **UDP and TCP** (same port).
The "Protocol" column is the upstream forwarding protocol.
`recursive-mqtype.json` is a standalone recursive instance (not a forwarding
client) — point `client-mqtype.json` at it via `sed 's/10533/13733/'`.

| Client Config | Client Port | Upstream | Server Port |
| `client-udp.json` | 10553 | UDP | 10533 |
| `client-tcp.json` | 10653 | TCP | 10533 |
| `client-tls.json` | 10753 | DoT | 10853 |
| `client-https.json` | 11853 | DoH | 10443 |
| `client-json.json` | 11853 | JSON API upstream line → the standalone json listener | 10480 |
| `client-http3.json` | 13953 | DoH3 | 10444 |
| `client-odoh.json` | 12953 | ODoH (target) | 10445 |
| `client-odoh-relay.json` | 12954 | ODoH via relay | 10446 (/proxy) → 10445 |
| `client-odoh-tlcp-relay.json` | 12958 | ODoH over TLCP via relay | 10446 (/proxy) → 20443 |
| `client-quic.json` | 10953 | DoQ | 10784 |
| `client-dtls.json` | 14953 | DTLS | 10434 |
| `client-tlcp.json` | 14553 | TLCP | 10850 |
| `client-http-tlcp.json` | 13553 | TLCP DoH | 10440 |
| `client-dtlcp.json` | 14653 | DTLCP | 8542 |
| `client-mqtype.json` | 10453 | UDP + mqtype [1,28] | 10533 |
| `client-dnscrypt.json` | 12444 | DNSCrypt (PQ) | 12443 |
| `client-dnscrypt-classic.json` | 12445 | DNSCrypt (classical) | 12443 |
| `client-dnscrypt-ephemeral.json` | 12446 | DNSCrypt + ephemeral_keys + PQ | 12443 |
| `client-dnscrypt-ephemeral-classical.json` | 22544 | DNSCrypt + ephemeral_keys (classical only) | 12443 |
| `recursive-mqtype.json` | 13733 | recursive + mqtype [1,28] | — (self) |

#### Shared Port Clients (server-shared.json)

| Client Config | Client Port | Upstream | Shared Server Port |
| `client-shared-tls.json` | 21753 | DoT | 20853 (TLS+TLCP) |
| `client-shared-quic.json` | 21953 | DoQ | 20853 (QUIC+DTLS+DTLCP) |
| `client-shared-https.json` | 21853 | DoH | 20443 (HTTPS+HTTPoverTLCP) |
| `client-shared-dtls.json` | 21954 | DTLS | 20853 (QUIC+DTLS+DTLCP) |
| `client-shared-tlcp.json` | 21553 | TLCP DoT | 20853 (TLS+TLCP) |
| `client-shared-dtlcp.json` | 21653 | DTLCP | 20853 (QUIC+DTLS+DTLCP) |
| `client-shared-http-tlcp.json` | 21554 | HTTPoverTLCP | 20443 (HTTPS+HTTPoverTLCP) |
| `client-shared-odoh.json` | 21955 | ODoH over TLS | 20443 |
| `client-shared-odoh-tlcp.json` | 21956 | ODoH over TLCP | 20443 |
| `client-shared-odoh3.json` | 21957 | ODoH over HTTP/3 | 20443 |

> [!NOTE]
> Forwarding client configs set `tcp` to the same port as `udp`. Without it,
> the default TCP port 53 (privileged) makes non-root startup fail with
> "no available tcp addresses for port 53".

### Quick Tests

**Test methodology**: The server listens on both UDP and TCP for 10533 — `dig`
works with either. Forwarding clients (`client-*.json`) also listen on both
UDP and TCP (same port) and forward queries over the configured upstream
protocol (TLS/QUIC/HTTPS/etc.).

```bash
# Direct to server — UDP or TCP both work.
dig @127.0.0.1 -p 10533 www.baidu.com A +short

# Forwarding clients — UDP (dig default) or +tcp, same port.
/tmp/zjdns -config docs/debug/loopback/client-tls.json &
sleep 2
dig @127.0.0.1 -p 10753 www.baidu.com A +short          # UDP (default)
dig @127.0.0.1 -p 10753 www.baidu.com A +short +tcp     # TCP
pkill -f "client-tls"

# ODoH client — the first query fetches the target key config from
# /.well-known/odohconfigs (cached 24h; a 401 refetches automatically).
# client-odoh-relay.json additionally routes the sealed query through the
# relay instance (server-odoh-relay.json, /proxy) — start it too.
/tmp/zjdns -config docs/debug/loopback/client-odoh.json &
sleep 2
dig @127.0.0.1 -p 12953 www.baidu.com A +short
pkill -f "client-odoh.json"
```

### MQTYPE Tests (RFC 10029)

Two MQTYPE paths for ZJDNS ↔ ZJDNS: forward + recursive (both merge locally).

**Scenario A — forward local merge (client-mqtype → server)**:

The server runs in forward mode (to 223.5.5.5). The client sets `mqtype: [1, 28]`;
A queries automatically attach MQQUERY{AAAA} and are forwarded to the server; on
receiving the client's MQQUERY the server **merges locally** (forward mode also goes
through middleware/mqtype.go, resolving each QTx independently via its own upstream).
The real upstream does not support MQTYPE → each QTx falls back to a separate plain
query → merge succeeds → MQTYPE-Response echoed back → client warms the cache +
strips the bundle (the client sees only A); the second AAAA query hits the cache.

```bash
/tmp/zjdns -config docs/debug/loopback/client-mqtype.json &
sleep 2
dig +tcp @127.0.0.1 -p 10453 www.cloudflare.com A +short   # normal A answer
dig +tcp @127.0.0.1 -p 10453 www.cloudflare.com AAAA +short  # resolved independently
pkill -f "client-mqtype"
```

**Scenario B — recursive local merge (client-mqtype → recursive-mqtype)**:

recursive-mqtype runs in recursive mode and merges locally on receiving the
client's MQQUERY (middleware/mqtype.go: per-QTx resolution + merge +
MQTYPE-Response echo). The client receives the merged response → warms the
cache + strips the bundled types → the client sees only the primary type.

```bash
/tmp/zjdns -config docs/debug/loopback/recursive-mqtype.json &
sleep 2
# client → recursive-mqtype (10453 → 13733)
sed 's/10533/13733/' docs/debug/loopback/client-mqtype.json > /tmp/client-mqtype-rec.json
/tmp/zjdns -config /tmp/client-mqtype-rec.json &
sleep 2
dig +tcp @127.0.0.1 -p 10453 www.cloudflare.com A +short     # only A visible (AAAA stripped)
dig +tcp @127.0.0.1 -p 10453 www.cloudflare.com AAAA +short  # warm cache hit (0ms)
pkill -f "client-mqtype"; pkill -f "recursive-mqtype"
```

**Direct merge verification** (dig with MQQUERY; option 20 data = uint16 list, AAAA=28 → `001c`):

```bash
dig +tcp +ednsopt=20:001c @127.0.0.1 -p 13733 www.cloudflare.com A +short
# → A + AAAA returned merged; FORMERR check: +ednsopt=20:001c001c (duplicate) → FORMERR
```

> client-mqtype.json listens on port 10453; recursive-mqtype.json on port 13733
> (no conflict with server.json's 10533 or server-dnssec.json's 12733).

### Shared Port Tests (port sharing verification)

`server-shared.json` combines multiple protocols on the same port (first-packet demultiplexing):

| Shared Port | Protocols                                | Demux          |
| ----------- | ---------------------------------------- | -------------- |
| TCP 20443   | HTTPS + HTTPoverTLCP + DNSCrypt(TCP)     | first-bytes    |
| TCP 20853   | TLS(DoT) + TLCP(DoT)                     | first-bytes    |
| UDP 20443   | HTTP3(DoH3) + DNSCrypt(UDP)              | first-datagram |
| UDP 20853   | QUIC(DoQ) + DTLS + DTLCP                 | first-datagram |

```bash
# 1. Start the shared-port server
/tmp/zjdns -config docs/debug/loopback/server-shared.json &
sleep 3

# 2. Verify each protocol works through the shared port, one by one
# TLS (DoT) — shared TCP 20853
/tmp/zjdns -config docs/debug/loopback/client-shared-tls.json &
sleep 2
dig @127.0.0.1 -p 21753 www.baidu.com A +short
pkill -f "client-shared-tls"

# QUIC (DoQ) — shared udp 20853
/tmp/zjdns -config docs/debug/loopback/client-shared-quic.json &
sleep 2
dig @127.0.0.1 -p 21953 www.baidu.com A +short
pkill -f "client-shared-quic"

# HTTPS — shared tcp 20443
/tmp/zjdns -config docs/debug/loopback/client-shared-https.json &
sleep 2
dig @127.0.0.1 -p 21853 www.baidu.com A +short
pkill -f "client-shared-https"

# DTLS — shared udp 20853
/tmp/zjdns -config docs/debug/loopback/client-shared-dtls.json &
sleep 2
dig @127.0.0.1 -p 21954 www.baidu.com A +short +time=5
pkill -f "client-shared-dtls"

# TLCP (DoT) — shared tcp 20853
/tmp/zjdns -config docs/debug/loopback/client-shared-tlcp.json &
sleep 2
dig @127.0.0.1 -p 21553 www.baidu.com A +short
pkill -f "client-shared-tlcp"

# DTLCP — shared udp 20853
/tmp/zjdns -config docs/debug/loopback/client-shared-dtlcp.json &
sleep 2
dig @127.0.0.1 -p 21653 www.baidu.com A +short +time=5
pkill -f "client-shared-dtlcp"

# HTTPoverTLCP — shared tcp 20443
/tmp/zjdns -config docs/debug/loopback/client-shared-http-tlcp.json &
sleep 2
dig @127.0.0.1 -p 21554 www.baidu.com A +short
pkill -f "client-shared-http-tlcp"

# 3. Clean up
pkill -f "server-shared"
```

> All client-shared-\* configs point at the same shared port group (20853/20443),
> verifying that first-packet demultiplexing routes each protocol to the correct handler.

### Shared Port pprof Verification (zero-allocation verification)

The shared UDP port's dispatch path has been verified via pprof to make zero heap
allocations (`addrKey` replaces `src.String()`, `PacketBufPool` replaces `make([]byte, n)`):

```bash
# 1. Start the shared-port server with pprof enabled
/tmp/zjdns -config <(jq '.server.pprof="6060"' docs/debug/loopback/server-shared.json) &
sleep 3

# 2. Capture baseline allocs
curl -s http://127.0.0.1:6060/debug/pprof/allocs -o /tmp/allocs-before.pb.gz

# 3. Start the clients and send batch queries (100+ each for QUIC/DTLS/DTLCP)
#    (use the client configs from Shared Port Tests above)

# 4. Capture post-query allocs and compare
curl -s http://127.0.0.1:6060/debug/pprof/allocs -o /tmp/allocs-after.pb.gz
go tool pprof -top -base /tmp/allocs-before.pb.gz /tmp/allocs-after.pb.gz
# Expect: zero new allocations on the shared/udp.go / dtlcp.go dispatch paths
```

### Connection Pool Tests (connection reuse verification)

Verify that each protocol establishes **exactly 1 connection** serving multiple
queries (RFC 7766 pipelining / socket reuse) instead of dialing per query.
Evidence: the "dialed" count in the pool logs should be 1 and "falling back"
should be 0 (zero downgrades to per-query connections).

```bash
# 1. Build + start the all-protocol server (DTLS 10434 / DTLCP 8542 / DNSCrypt 12443, etc.)
go build -o /tmp/zjdns ./cmd/zjdns
/tmp/zjdns -config docs/debug/loopback/server.json &
sleep 3

# 2. For each client config (ports in the table below), send 5 queries, then tally the pool logs
#    Counting criteria (all should hold for 5 queries):
#    - ConnPool family (tcp/tls/dtls/tlcp/dtlcp):  "TCPPOOL: dialed new connection" = 1
#    - UDPPool family (udp/dnscrypt):              "UDPPOOL: dialed new socket" = 1
#    - DoQ (quic):                                 "UPSTREAM: dialed new QUIC connection" = 1
#    - DoH/DoH3/DoH-TLCP (http keep-alive):        lsof -nP -p <pid> connection count = 1
#    - All protocols:                              "falling back" = 0

/tmp/zjdns -config docs/debug/loopback/client-dtls.json &
sleep 2
for i in 1 2 3 4 5; do dig @127.0.0.1 -p 14953 www.baidu.com A +short +time=3 +tries=1; done
grep -c "TCPPOOL: dialed new connection" /tmp/zjdns.log   # expect 1
grep -c "falling back" /tmp/zjdns.log                     # expect 0
pkill -f "client-dtls"

# The DoH family has no pool logs; count connections with lsof:
/tmp/zjdns -config docs/debug/loopback/client-https.json &
sleep 2
for i in 1 2 3 4 5; do dig @127.0.0.1 -p 11853 www.baidu.com A +short +time=3 +tries=1; done
lsof -nP -p $! | grep -c "ESTABLISHED"                    # expect 1 (HTTP keep-alive reuse)
pkill -f "client-https"
```

> [!NOTE]
> Most "ERROR" matches in the logs are false matches on `rcode=NOERROR` — filter them out with `grep -i "error" | grep -v NOERROR` before tallying.
> DTLS connection reuse has no control-message support on Windows (hopguard degrades), but the connection pool itself is unaffected.

### Dual-End Load Test & pprof Collection (ZJDNS ↔ ZJDNS)

Complements [loadtest.md](../benchmark/loadtest.md) (benchclient direct, single
end): this method exercises the **full protocol chain** from `docs/debug/loopback`
— ZJDNS forwarding clients (12 protocols + 4 DNSCrypt variants) → ZJDNS
all-protocol server, with pprof enabled on both ends. Used to verify protocol-stack
E2E correctness, connection pool reuse, and memory/goroutine leaks. **Re-verify
with this procedure after audit fixes.**

#### One-Click Script (recommended)

```bash
bash docs/debug/pprof-dual.sh           # all 14 protocol clients
bash docs/debug/pprof-dual.sh tls quic  # specific protocols
```

The script automatically: generates dual-end configs (injects a separate pprof
port into server/client each, plus spill persistence on the server) → starts the
server → per-protocol dig smoke test + benchclient load test → pprof sampling on
both ends → stops and prints a summary (panic / falling back / pool dialed counts).
Artifacts land in `/tmp/zjdns-pprof/` (g-\<proto\>.prof = client goroutine,
h-\<proto\>.prof = client heap, hs-\<proto\>.prof = server heap, plus per-end logs).

#### Manual Procedure

```bash
# 1. Build
go build -o /tmp/zjdns ./cmd/zjdns
(cd docs && go build -o /tmp/benchclient ./benchmark/loadtest)

# 2. Generate dual-end configs: copy from loopback and inject pprof (ports below)
#    server:  pprof=16060, the features.state_file entries
#    client-*: separate pprof port each (17061-17074)
# 3. Start server + each client, dig smoke test + load test + sampling:
/tmp/zjdns -config /tmp/zjdns-pprof/server.json &
/tmp/zjdns -config /tmp/zjdns-pprof/client-tls.json &
sleep 2.5
dig @127.0.0.1 -p 10753 www.baidu.com A +short        # smoke test
/tmp/benchclient -proto udp -addr 127.0.0.1:10753 -workers 8 -seconds 8
curl -s "http://127.0.0.1:17063/debug/pprof/heap" -o /tmp/h.prof
curl -s "http://127.0.0.1:17063/debug/pprof/goroutine" -o /tmp/g.prof
# 4. Analysis (same as loadtest.md §4-5: inuse_space / goroutine / memory convergence comparison)
go tool pprof -top -inuse_space /tmp/h.prof
go tool pprof -top /tmp/g.prof
```

#### Pass Criteria

| Metric             | Pass criterion                                                        | Check command                          |
| ------------------ | --------------------------------------------------------------------- | -------------------------------------- |
| Protocol connectivity | 14/14 dig smoke tests pass                                         | smoke column in script output          |
| Load test          | ok>0 and fail=0                                                       | ok/fail columns in script output       |
| goroutine          | Post-load matches the previous sample (± protocol-inherent structure) | `go tool pprof -top g-*.prof`          |
| Memory convergence | Two load rounds on the same end show identical inuse_space (zero growth after warm-up) | compare the two `-inuse_space` runs |
| No panic           | `PANIC` count = 0 across all logs                                     | `grep -c PANIC /tmp/zjdns-pprof/*.log` |
| Pool reuse         | Per protocol "dialed" = 1, "falling back" = 0                         | see the counting criteria in "Connection Pool Tests" |

> [!IMPORTANT]
> **Memory convergence is the core of leak detection**: memory growth in the
> first load round is warm-up (zstd encoder, lrumap capacity preallocation, dns
> message pools); the second round must match the first **exactly**.
> 2026-08 audit practice: round1=16.59MB → round2=16.08MB → idle=16.08MB.
> If the second round still grows, run `go tool pprof -top -inuse_space` first
> to see what the growth consists of before locating it.

#### Known Issues Found (reference)

| Date    | Issue                                                          | Fix                                                                           |
| ------- | -------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| 2026-08 | Recursive-mode UDP pool keyed unboundedly by authoritative NS address; dead connections pinned (H1) | `ReapDead` periodic reaping + empty-key deletion (pool/udp.go)                |
| 2026-08 | Proxied DoQ/DoH3 leaked the SOCKS5 relay: 2 fds + 1 goroutine per connection (H3) | quic.Conn Context.Done hook closes pconn (tls/quic.go)                        |
| 2026-08 | Snapshot save held the LRU lock across the disk write; periodic saves stalled the entire cache (H5) | Collect under the lock, serialize outside it; later replaced by spillfile append writes (spill on eviction, no periodic full saves) |
| 2026-12 | `pprof-dual.sh` never started the ODoH relay instance — the odoh-relay leg POSTed `/proxy` on 10446 with no listener, the smoke dig timed out and the "ok" column counted SERVFAILs; stale `*-manual.log`/`e2e-run.log` in `$WORK` also polluted the falling-back/dialed summary counts | Script now generates + starts `server-odoh-relay.json` (pprof 16061) and cleans `*.log`/`*.prof` before the run (pprof-dual.sh) |

### RFC Feature Tests

```bash
# RFC 9606 RESINFO: auto-enabled together with DDR (config/load.go shouldEnableDDR).
dig @127.0.0.1 -p 10533 resolver.arpa TYPE261 +noall +answer   # qnamemin exterr=... infourl=...

# RFC 8482 minimal ANY: HINFO "RFC8482" instead of REFUSED/full zone.
dig @127.0.0.1 -p 10533 example.com ANY +short

# RFC 9824: NXNAME(128) queries MUST NOT be forwarded — REFUSED + EDE 30.
dig @127.0.0.1 -p 10533 example.com TYPE128 +short

# RFC 9715: oversized responses are truncated (TC=1) at 1400 bytes and the
# client retries over TCP.  Serve a large answer via a zone rule, then:
dig @127.0.0.1 -p 10533 big.test A +bufsize=4096 +ignore   # expect "tc" flag
dig @127.0.0.1 -p 10533 big.test A +bufsize=4096           # TCP retry, full answer

# NXDOMAIN propagation: miss and cache-hit must both report NXDOMAIN.
dig @127.0.0.1 -p 10533 nonexistent-xyz12345.com A +short  # NXDOMAIN (repeat → hit)

# RFC 8020 NXDOMAIN cut: after a cached NXDOMAIN, any deeper name answers
# instantly from the cut — no upstream query (recursive mode + log_level
# debug:CACHE shows "CACHE: RFC 8020 NXDOMAIN cut").
dig @127.0.0.1 -p 10533 deep.sub.nonexistent-xyz12345.com A +noall +comments  # NXDOMAIN, 0ms
```

### RFC 8198 Aggressive NSEC Caching (recursive mode)

On a recursive + DNSSEC-validating instance, a validated NXDOMAIN feeds the
RRSIG-validated NSEC/NSEC3 records into the range index (`cache/nsec.go`); other
names within the same range synthesize NXDOMAIN/NODATA locally without any
upstream query. The forwarding AD heuristic does not participate; NSEC3 Opt-Out
zones (e.g. .com/.de) do not synthesize.

```bash
/tmp/zjdns -config <(jq '.server.log_level="debug:CACHE"' docs/debug/loopback/server-dnssec.json) &
sleep 3

# 1) prime: validated NXDOMAIN indexes the zone's NSEC ranges
dig @127.0.0.1 -p 12733 no-such-probe.ippacket.stream A +short
# 2) a fresh name inside the cached NSEC range (data→ns1) synthesizes without
#    an upstream round trip — server log shows:
#    "CACHE: RFC 8198 synthesized NXDOMAIN for mail-test.ippacket.stream. (type=A)"
dig @127.0.0.1 -p 12733 mail-test.ippacket.stream A +noall +comments   # NXDOMAIN, Query time: 0ms
grep "RFC 8198 synthesized" /tmp/zjdns-dnssec.log

# Wildcard synthesis (RFC 8198 §5.3): a wildcard expansion seen for one name
# lets other names the covering NSEC denies be answered from cache.
# dig @127.0.0.1 -p 12733 <any-wildcard-expanded-name> A   # primes the wildcard table

# Opt-Out zones must NOT synthesize (each query resolves upstream):
dig @127.0.0.1 -p 12733 probe-one-test.de A +noall +comments           # NXDOMAIN
grep -c "RFC 8198 synthesized.*\.de\." /tmp/zjdns-dnssec.log           # expect 0

pkill -f "server-dnssec"
```

## DNSSEC Test

Verifies DNSSEC enforcement (bogus → SERVFAIL, valid → NOERROR):

```bash
/tmp/zjdns -config docs/debug/loopback/server-dnssec.json &
sleep 2

# Bogus signature → SERVFAIL
dig @127.0.0.1 -p 12733 sigfail.ippacket.stream A +short
# Expected: SERVFAIL (no answer)

# Valid signature → NOERROR
dig @127.0.0.1 -p 12733 sigok.ippacket.stream A +short
# Expected: valid A record

pkill -f "server-dnssec"
```

### Forward upstream DNSSEC capability probe

With `dnssec_enforce: true` on a forwarding upstream, ZJDNS probes the
upstream once at startup (`. DNSKEY`, DO=1, the same CD=0 mode as ordinary
client queries) and logs a Warn when the NOERROR answer carries no RRSIG:

```bash
# /tmp/enforce-forward.json: upstream 223.5.5.5:53 with dnssec_enforce
/tmp/zjdns -config /tmp/enforce-forward.json &
# Expected: SECURITY: upstream 223.5.5.5:53 answered . DNSKEY without an RRSIG —
#           it strips DNSSEC records; dnssec_enforce will fail closed for signed names ...
# 8.8.8.8 / Quad9 DNSCrypt preserve RRSIGs → no warning.

dig @127.0.0.1 -p 15357 www.dnssec-failed.org A +dnssec
# Expected: SERVFAIL + a DNSSEC EDE whose extra text names the stripping upstream —
#           EDE 12 (NSEC Missing) for a host name under the signed zone,
#           EDE 10 (RRSIGs Missing) at a zone apex.
```

The probe rides the normal transport dispatch, so DoH/DoH3/DoT/DoQ/
DNSCrypt/TLCP upstreams are covered by the same code path; transport errors
are inconclusive and never warned about.

### Offline KSK (SEP not required)

Two deployment shapes read as an "offline KSK", and both validate through
the ordinary DS match — there is no separate recovery path:

- **A key without the SEP bit** (`VerifyDelegationDS`): the SEP bit is a
  deployment convention (RFC 4034 §2.1.2), not a validation requirement. A DS
  digest matching any DNSKEY suffices, and that key must then sign the whole
  RRset (RFC 4035 §5.2). `jellyfin.org` is the live example: its parent DS is
  computed from a key published with flags=256, and the same key signs every
  RRset.
- **A KSK kept offline but published** in the DNSKEY RRset under a long-lived
  RRSIG: the DS match and the self-signature verify as for any other zone, for
  as long as that RRSIG stays valid.

A KSK that is *never published* in the DNSKEY RRset cannot be trusted —
nothing from the parent then authenticates the keys that are published. The
CDS/CDNSKEY "recovery" path (RFC 7344) once tried for that case never changed
a verdict and has been removed: RFC 7344 addresses the parental agent, not
the validator. The shapes above are pinned by `TestFetchZoneDNSKEYs_TrustShapes`.

```bash
/tmp/zjdns -config docs/debug/loopback/server-dnssec.json &
sleep 2

# Key without the SEP bit — validated through the ordinary DS match
dig @127.0.0.1 -p 12733 jellyfin.org A +dnssec
# Expected: "flags: qr rd ra ad", and in the server log:
#   SECURITY: verified zone DNSKEY for jellyfin.org. via DS match (key_tag=28389)

# A-record lookups may time out when the authoritative NS is unreachable
# (jellyfin uses Gandi NS; out-of-bailiwick resolution takes longer) — a
# network limitation, not a DNSSEC issue.

pkill -f "server-dnssec"
```

## Defense Tests

Defense mechanisms are split into forwarding and recursive scenarios, tested independently:

### Spoofguard (forwarding UDP EDNS OPT gate)

```bash
/tmp/zjdns -config docs/debug/defense/spoofguard.json &
sleep 2

dig @127.0.0.1 -p 10533 www.google.com A +short

# EDNS-gate + richness: the query carries EDNS, non-EDNS single-answer
# responses are collected as a low-priority fallback (re-query confirmed),
# and the richest EDNS response wins.
# Expected log: "UPSTREAM: UDP spoofguard non-EDNS fallback #N" (collecting, waiting for EDNS) → "UPSTREAM: UDP spoofguard EDNS candidate"

pkill -f "spoofguard"
```

### Spoofguard + SOCKS5 (forwarding UDP over proxy)

```bash
# Start a SOCKS5 proxy — the repo ships a minimal UDP-ASSOCIATE server
# (docs/debug/socks5srv; the things-go helper this section used before is
# gone upstream and its library does not relay UDP).
go build -o /tmp/socks5srv ./docs/debug/socks5srv
/tmp/socks5srv &   # listens on 127.0.0.1:11080, no auth
sleep 1

/tmp/zjdns -config docs/debug/defense/spoofguard-socks5.json &
sleep 2

dig @127.0.0.1 -p 10533 www.google.com A +short

# Same detection logic over SOCKS5 UDP ASSOCIATE
# Expected: "UPSTREAM: UDP spoofguard non-EDNS fallback #N" (collecting, waiting for EDNS) → "UPSTREAM: UDP spoofguard fast return"

pkill -f "spoofguard-socks5"
pkill -f "socks5"
```

### HopGuard (forwarding UDP IP TTL detection)

```bash
/tmp/zjdns -config docs/debug/defense/hopguard.json &
sleep 2

dig @127.0.0.1 -p 10533 www.google.com A +short

# IP-layer TTL fingerprint: while the baseline is learning, responses run the
# spoofguard collect discipline and only corroborated samples feed the baseline;
# once armed, first-datagram serving applies and responses deviating by more
# than ±2 are dropped.
# GFW injection points sit closer to the user than the real server, so their
# TTL differs.
# Expected log: "UPSTREAM: hopguard TTL/HopLimit capture not available on"
# (enabled on Linux; degraded notice on Windows)
#   → on TTL mismatch: silently dropped (continue, no WARN)

pkill -f "hopguard"
```

### HopGuard + Spoofguard (IP TTL + DNS content, two layers)

```bash
/tmp/zjdns -config docs/debug/defense/hopguard-spoofguard.json &
sleep 2

dig @127.0.0.1 -p 10533 www.google.com A +short

# TTL check acts as a pre-filter ahead of spoofguard content analysis.
# TTL mismatch → dropped; TTL match → spoofguard content analysis
# (fast signals AN/NS/AD run before the EDNS gate).
# The two signals are orthogonal: IP layer (routing topology) + DNS layer
# (packet format)

pkill -f "hopguard-spoofguard"
```

### Splitguard (forwarding TCP segmentation)

```bash
/tmp/zjdns -config docs/debug/defense/splitguard.json &
sleep 2

dig @127.0.0.1 -p 10533 www.google.com A +short

# Splitguard segments frames internally when the server forwards over TCP;
# independent of the client using UDP or TCP

pkill -f "splitguard"
```

### Poisonguard (recursive out-of-zone detection)

```bash
/tmp/zjdns -config docs/debug/defense/poisonguard.json &
sleep 2

dig @127.0.0.1 -p 10533 www.google.com A +short

# Every recursion hop validates response content, detecting root/TLD servers
# answering A/AAAA outside their authority.
# Hijacking triggers a TCP fallback.
# Expected log: "poison detected" / "tcp=true"

pkill -f "poisonguard"
```

### Recursive Defense (recursive, all five layers)

```bash
/tmp/zjdns -config docs/debug/defense/recursive-defense.json &
sleep 2

dig @127.0.0.1 -p 10533 www.google.com A +short

# hopguard: per-hop UDP IP TTL fingerprint validation
# spoofguard: per-hop UDP EDNS OPT gate
# poisonguard: content detection + hijack-triggered TCP fallback
# splitguard: segmentation on the TCP fallback to resist RST
# capsguard: per-hop 0x20 question-case randomization + echo verification

pkill -f "recursive-defense"
```

## JSON API Tests (`json` rider / standalone `json` listener)

The DNS-over-HTTPS JSON API: Google Public DNS's `/resolve` schema (GET
parameters in, a JSON document out; no RFC — Cloudflare documents that it
follows the same schema).  Dispatch is Cloudflare-style on every HTTP
family: the JSON representation is selected by `Accept: application/dns-json`
on the ridden listener's DoH path (default `/dns-query`), with no mount
settings needed; an extra path (e.g. `/resolve`) is opt-in through the
mount's `path`.

```json
{ "proto": "https", "port": "443", "path": "/dns-query",
  "riders": [ { "name": "json" } ] },
{ "proto": "json", "port": "10446" }
```

The rider mounts on `https` / `http3` / `http-tlcp`; the standalone
`{ "proto": "json" }` entry is a dedicated TLS listener (its `path` is the
API path, default `/dns-query`) and may serve beside the rider.  An extra
path needs no distinctness from the DoH path (equal is the same endpoint)
and must differ only from the odoh rider's path-claimed endpoints (relay,
configs) on that listener.

Cloudflare-style dispatch: `Accept: application/dns-json` is the one trigger,
on the DoH path and on a configured extra path (`/resolve`) alike.  A GET
without the media type reaches the DoH handler (400 without a `dns`
parameter); a wire GET (`?dns=…`) is never claimed.  The standalone listener
serves its API path with the same requirement.

```bash
# The DoH path with Accept: application/dns-json (default — no path needed).
curl -sk -H 'accept: application/dns-json' \
     'https://127.0.0.1/dns-query?name=example.com&type=A'
# {"Status":0,"TC":false,"RD":true,"RA":true,"AD":true,"CD":false,
#  "Question":[{"name":"example.com.","type":1}],
#  "Answer":[{"name":"example.com.","type":1,"TTL":300,"data":"..."}]}

# An extra path, when the mount sets "path": "/resolve" — same media type.
curl -sk -H 'accept: application/dns-json' \
     'https://127.0.0.1/resolve?name=example.com&type=AAAA'

# Without the Accept media type /dns-query reaches the DoH handler (400:
# no dns parameter); an unconfigured /resolve is its 404.
curl -sk -o /dev/null -w '%{http_code}\n' 'https://127.0.0.1/dns-query?name=example.com'

# Parameters: type takes a number or a mnemonic (default A); cd / do take
# empty, 0, false, 1, true; edns_client_subnet is IP/prefix, a bare address
# is the host route (/32, /128 — dns.google accepts it live), 0.0.0.0/0 =
# Google's privacy form; ct=application/dns-message returns the bare wire.
# A POST is NOT the JSON API (Google's docs say GET-only and the dispatch
# follows the strict form: wire POSTs belong to RFC 8484, the standalone
# site has no DoH handler so it 404s).
curl -sk -H 'accept: application/dns-json' \
     'https://127.0.0.1/dns-query?name=example.com&type=aaaa&do=1'
curl -sk -H 'accept: application/dns-json' \
     'https://127.0.0.1/dns-query?name=example.com&edns_client_subnet=1.2.3.4/24'
curl -sk -H 'accept: application/dns-json' \
     'https://127.0.0.1/dns-query?name=example.com&ct=application/dns-message' | xxd | head

# Standalone listener.
curl -sk -H 'accept: application/dns-json' \
     'https://127.0.0.1:10446/dns-query?name=localhost&type=A'

# Client errors: 400 with {"error": ...}.
curl -sk -H 'accept: application/dns-json' 'https://127.0.0.1/dns-query?type=A'
curl -sk -H 'accept: application/dns-json' 'https://127.0.0.1/dns-query?name=example.com&cd=2'
```

As an upstream (`upstreams[].proto: "json"`) the same client stack queries a
JSON API endpoint: the address is an https URL whose path is the endpoint
(e.g. `https://dns.google/resolve`, or a Cloudflare-style `/dns-query`),
with `server_name` and the other secure-upstream keys (`proxy`,
`tls_fingerprint`, `skip_tls_verify` under `privacy_profile: opportunistic`).

```json
{ "address": "https://dns.google/resolve", "proto": "json", "server_name": "dns.google" }
{ "address": "https://127.0.0.1:14443/dns-query", "proto": "json", "server_name": "dns.example.com", "privacy_profile": "opportunistic", "skip_tls_verify": true }
```

Expected headers on every API response: `Content-Type: application/dns-json`,
`Vary: Accept`, `Access-Control-Allow-Origin: *` (the format exists for
browser `fetch`), `Cache-Control: max-age=<smallest answer TTL>`
(`private,`-prefixed when the answer's ECS scope is non-zero).  A DNS
failure stays inside a 200 body (`"Status":2` / `3`); an EDE option on the
answer renders as `Comment`.  `AD` reports the validation result without
`do=1` (the built query carries the AD-understanding bit, RFC 6840 §5.7 —
Google and Cloudflare behave the same); `do=1` only adds the DNSSEC
records (RRSIG/NSEC…) to the sections.  Stats: `zjdns.stats` counts the API under its
own protocol buckets — `json` (DoH or the standalone listener), `json3`
(DoH3), `json-tlcp` (HTTP-over-TLCP).

## ODoH Tests (RFC 9230)

Oblivious DoH: the client HPKE-encrypts every query under the target's
published key config; a relay forwards ciphertext it cannot read.  ZJDNS
implements all three roles:

| Role | Endpoint | Config |
|------|----------|--------|
| Target | `POST {paths.target}` (default `/dns-query`) | an odoh site in `target` (default) or `dual` mode |
| Relay | `POST {paths.relay}?targethost=&targetpath=` (default `/proxy`) | an odoh site in `relay` (or `dual`) mode carrying a `relay{}` block — `ports: {allow, deny}` / `addresses: {allow, deny}` / `skip_tls_verify`; port entries are numbers or `"lo-hi"` ranges |
| Key config | `GET {paths.configs}` (default `/.well-known/odohconfigs`) | served in `target`/`dual` mode |

ODoH is configured as **three independent sites** declared in
`server.listeners[]` — one per transport family (TLS, QUIC, TLCP).  Each site
carries its own mode, its `paths: {target, relay, configs}` block, and its own
`relay{}` policy, so any family can be enabled, disabled, or tuned alone.  All
three families share one HPKE identity (`certificate.odoh.key_seed`): a client
picks the record layer with its upstream `proto` and sees the same target key
everywhere; relay policy is per family.

`mode` selects the role per family: `target` (default), `relay`, `dual`.
`certificate.odoh.key_seed` (hex, ≥16 bytes) pins the HPKE key across
restarts — identical seeds also derive identical keys in routedns
(`key-seed`), so the same hex works on both servers.  Without it a fresh
key is generated per boot (clients refetch configs automatically; a 401
from a rotated target triggers a refetch-and-retry on the client side).

### Transports and port sharing

Each site is either a rider on that family's HTTP listener or — for the TLS
family only — a standalone listener entry:

| Family | ODoH served over | Declared as |
|---------------------|------------------|-------------|
| TLS | HTTP/2 | an `odoh` rider on an `https` listener, or a standalone `{ "proto": "odoh" }` entry |
| QUIC | HTTP/3 | an `odoh` rider on the `http3` listener |
| TLCP | HTTP/1.1 | an `odoh` rider on the `http-tlcp` listener |

```json
{ "proto": "https", "port": "443", "path": "/dns-query",
  "riders": [ { "name": "odoh", "mode": "dual",
                "paths": { "target": "/dns-query", "relay": "/proxy",
                           "configs": "/.well-known/odohconfigs" },
                "relay": { "ports": { "allow": [443] },
                           "addresses": { "deny": ["10.0.0.0/8"] } } } ] }
```

Riding is explicit: the QUIC and TLCP families exist only as riders — there
is no standalone QUIC or TLCP ODoH — and a rider on a listener whose protocol
does not accept it is rejected at validation.  The TLS family without an
`https` listener to ride binds its own standalone listener.  One port can
still serve the TLS, TLCP (GB/T 38636), and QUIC record layers at once, the
way DoH itself shares 443: put the three listeners on it.

Requests are told apart inside the DoH handlers by path (the key-config and
relay endpoints) and, on a shared query path, by media type
(`application/oblivious-dns-message` vs `application/dns-message`).

| Upstream `proto` | Client hops | Requirement on target and relay |
|---------------------|-------------|---------------------------------|
| `odoh` | TLS | served over TLS (an odoh site on the `https` listener, or a standalone `odoh` entry) |
| `odoh-tlcp` | TLCP | served over TLCP (an `odoh` rider on the `http-tlcp` listener) |
| `odoh3` | QUIC | served over HTTP/3 (an `odoh` rider on the `http3` listener) |

The client hops are the key-config fetch from the target and the POST to the
relay (or target); a ZJDNS relay's own hop to the target is always TLS.  The
target is verified as `server_name` (else its URL hostname), a relay as its
own hostname.

Validation rules (`config/validate_ports.go`, `config/validate_odoh.go`): a
standalone `odoh` entry conflicts with any other listener on its port (it has
no demux partners).  The riding form shares the port exactly as its host
listener does — the TCP 443 group is anchored by `https`, and without it any
two TCP-side listeners conflict (`port conflict`); `http-tlcp` plus a
standalone `odoh` entry is such a conflict.  Within a family, `paths.relay`
and `paths.configs` must differ from `paths.target`, from each other, and
from the host listener's DoH `path` (a shadowing path makes the shadowed
endpoint unreachable); the target path is the media-type-dispatched exception
and may equal the DoH path.  DoT, plain TCP, and pprof ports cannot host ODoH
either.

`docs/debug/port-share-matrix.sh` starts every subset of
HTTPS / HTTPoverTLCP / DNSCrypt / ODoH — each with and without DoH3 — on one
port and probes all seven protocol paths, asserting that disabled ones are NOT
reachable (30/30 combinations pass):

```bash
go build -o /tmp/zjdns ./cmd/zjdns
BIN=/tmp/zjdns bash docs/debug/port-share-matrix.sh   # PORT=11443: 443 needs root, the logic is port-independent
```

### Relay behavior

| Aspect | Rule |
|--------|------|
| Destination policy | Public targets only by default: loopback, RFC 1918 / ULA, link-local, shared-address (RFC 6598), and the §10.3 special-use table are refused **after name resolution, at dial time** — 403 + `Proxy-Status: error="http_request_denied"` (`config.CompiledRelayPolicy` — the same compiled gate the DNSCrypt anonymized relay runs).  Vocabulary and conflict semantics are the ACL's (`addresses.allow`/`addresses.deny`, `ports.allow`/`ports.deny`; **allow wins** — a listed prefix admits its addresses outright, CGN/§10.3 ranges included, an explicit entry IS the risk acceptance); the one divergence: the DEFAULT posture (no allow entry matched) stays fail-closed — public unicast + §10.3/private rejections + 443 only, `deny` shapes it, a wide allow entry (`"0.0.0.0/0"` / `"1-65535"`) lifts it entirely; a relay is reachable by any client, so a listed private prefix makes it a door into the operator's network |
| Target TLS | Verified against system roots.  `skip_tls_verify` is for private or self-signed targets (loopback tests) |
| Request checks | POST + `application/oblivious-dns-message` (RFC 9230 §4.1): 405 / 415 / 400, each with `Proxy-Status: error="http_request_error"` |
| Routing | `targethost` (DNS name, IP literal, optional `:port`) and `targetpath` (rooted, no `..`).  The next hop is rebuilt from these values only; no client header reaches the target (§4.5) |
| Response gate | The target's status is forwarded unmodified with `Proxy-Status: received-status=N`, so a 401 from a rotated key reaches the client.  Bodies are relayed only with the ODoH media type — a 2xx without it is 502 `error="http_response_error"`, an error status is forwarded without the target's error body.  Always `Cache-Control: no-cache, no-store` (§4.1) |
| Unreachable target | 502 + `Proxy-Status: error="connection_failed"` |

### Loopback E2E (ZJDNS ↔ ZJDNS)

A relay never forwards to itself (loop detection), so the relay role runs
as its own instance — `server-odoh-relay.json` on 10446 — in front of the
dual-mode target on 10445:

```bash
/tmp/zjdns -config docs/debug/loopback/server.json &
/tmp/zjdns -config docs/debug/loopback/server-odoh-relay.json &
sleep 3

# Target path: configs discovery + encrypted exchange.
curl -sk https://127.0.0.1:10445/.well-known/odohconfigs | xxd -l 8   # 002c 0001 0028 ...
/tmp/zjdns -config docs/debug/loopback/client-odoh.json &
sleep 2
dig @127.0.0.1 -p 12953 www.baidu.com A +short
dig @127.0.0.1 -p 12953 nonexistent-blank-zzz.invalid A | grep status   # NXDOMAIN propagates
pkill -f "client-odoh.json"

# Relay path: client -> relay instance (/proxy) -> target instance.
/tmp/zjdns -config docs/debug/loopback/client-odoh-relay.json &
sleep 2
dig @127.0.0.1 -p 12954 www.baidu.com A +short
pkill -f "client-odoh-relay.json"
pkill -f "loopback/server-odoh-relay.json"; pkill -f "loopback/server.json"

# Shared port 20443: ODoH over TLS, TLCP, and HTTP/3 from one listener set
# (server-shared.json — HTTPS + HTTPoverTLCP + DNSCrypt + HTTP3 + ODoH).
/tmp/zjdns -config docs/debug/loopback/server-shared.json &
/tmp/zjdns -config docs/debug/loopback/server-odoh-relay.json &   # relay, reached over TLCP next
sleep 3
/tmp/zjdns -config docs/debug/loopback/client-shared-odoh.json &        # TLS
/tmp/zjdns -config docs/debug/loopback/client-shared-odoh-tlcp.json &   # TLCP
/tmp/zjdns -config docs/debug/loopback/client-shared-odoh3.json &  # HTTP/3
/tmp/zjdns -config docs/debug/loopback/client-odoh-tlcp-relay.json &    # TLCP -> relay -> TLS -> target
sleep 2
dig @127.0.0.1 -p 21955 www.baidu.com A +short
dig @127.0.0.1 -p 21956 www.baidu.com A +short
dig @127.0.0.1 -p 21957 www.baidu.com A +short
dig @127.0.0.1 -p 12958 www.baidu.com A +short
pkill -f "client-shared-odoh"; pkill -f "client-odoh-tlcp-relay.json"
pkill -f "loopback/server-odoh-relay.json"
pkill -f "loopback/server-shared.json"
```

Expected: valid answers on every path; NXDOMAIN survives the round trip;
`server.json` publishes one stable key config per boot.  The relay instance
shares 10446 between HTTPS and HTTP-over-TLCP, so clients reach `/proxy` over
either record layer.

### HTTP envelope behavior (target)

```bash
/tmp/zjdns -config docs/debug/loopback/server.json &
sleep 3
curl -sk -o /dev/null -w "%{http_code}\n" https://127.0.0.1:10445/dns-query                      # 405 (GET)
curl -sk -o /dev/null -w "%{http_code}\n" -X POST -H "Content-Type: application/dns-message" \
  --data-binary @/dev/null https://127.0.0.1:10445/dns-query                                     # 415 (wrong media type)
curl -sk -o /dev/null -w "%{http_code}\n" -X POST -H "Content-Type: application/oblivious-dns-message" \
  --data-binary "garbage" https://127.0.0.1:10445/dns-query                                      # 400 (bad envelope)
curl -sk -o /dev/null -w "%{http_code}\n" -X POST -H "Content-Type: application/oblivious-dns-message" \
  --data-binary "$(printf '\x01\xff\xff\x00\x00\x00\x00')" https://127.0.0.1:10445/dns-query   # 400 (malformed: key_id_len=0xffff overruns the body)
# 401 needs a WELL-FORMED envelope whose key_id the target does not know
# (RFC 9230 §6.1: type 0x01 ‖ u16 key_id_len ‖ key_id ‖ u16 enc_len ‖ ciphertext):
python3 -c "import sys; sys.stdout.buffer.write(bytes([0x01,0x00,0x20])+bytes(32)+bytes([0x00,0x04,1,2,3,4]))" > /tmp/odoh-401.bin
curl -sk -o /dev/null -w "%{http_code}\n" -X POST -H "Content-Type: application/oblivious-dns-message" \
  --data-binary @/tmp/odoh-401.bin https://127.0.0.1:10445/dns-query                             # 401 (unknown key_id, RFC 9230 §8)
pkill -f "loopback/server.json"
```

### HTTP envelope behavior (relay)

`curl -g` is required: curl would otherwise treat bracketed URL parts as globs.

```bash
/tmp/zjdns -config docs/debug/loopback/server-odoh-relay.json &
sleep 3
CT="Content-Type: application/oblivious-dns-message"
R=https://127.0.0.1:10446/proxy
status() { curl -sgk -D - -o /dev/null -X POST -H "$CT" --data-binary "x" "$1" \
  | grep -iE '^HTTP|proxy-status' | tr -d '\r'; }

curl -sk -o /dev/null -w "%{http_code}\n" $R                                                # 405 (GET)
status "$R"                                                                               # 400 (no routing)
status "$R?targethost=127.0.0.1:10446&targetpath=/dns-query"                              # 508 (names itself)
status "$R?targethost=a.example&targetpath=/&extra=1"                                     # 400 (unknown parameter)
status "$R?targethost=does-not-exist-zzz.invalid&targetpath=/dns-query"                   # 502 error="connection_failed"

# Destination policy: without a loopback allow entry a loopback target is refused.
python3 -c "import json; d=json.load(open('docs/debug/loopback/server-odoh-relay.json')); [r['relay'].update(addresses={'allow': []}) for l in d['server']['listeners'] for r in l.get('riders', []) if 'relay' in r]; [l.update(port='10448') for l in d['server']['listeners'] if l.get('port') == '10446']; json.dump(d, open('/tmp/relay-strict.json', 'w'), indent=2)" && chmod 600 /tmp/relay-strict.json
/tmp/zjdns -config /tmp/relay-strict.json &
sleep 2
status "https://127.0.0.1:10448/proxy?targethost=127.0.0.1:10445&targetpath=/dns-query"  # 403 error="http_request_denied"
pkill -f "relay-strict.json"; pkill -f "loopback/server-odoh-relay.json"
```

### Upstream stamps

An ODoH upstream may be written as a stamp instead of a URL.  A target stamp
(0x05) is the target URL; the relay form `sdns://<relay>/<target>` pairs an
ODoH relay stamp (0x85) with it and becomes the `relay` template.  `protocol`
stays optional — `odoh-tlcp` / `odoh3` pick the record layer of the
client hops, exactly as for a URL.

```bash
T=$(./zjdns --dnsstamp --encode --proto odoh-target --provider-name odoh.example.com --path /dns-query)
R=$(./zjdns --dnsstamp --encode --proto odoh-relay --stamp-addr 203.0.113.10 \
      --provider-name relay.example.com --path /proxy)
./zjdns --dnsstamp --decode "$T"                                 # address + protocol "odoh" + server_name
./zjdns --dnsstamp --decode "sdns://${R#sdns://}/${T#sdns://}"   # adds "relay": "https://relay.example.com/proxy{?targethost,targetpath}"

# Upstream entry: the whole chain in one stamp
# { "address": "sdns://<relay>/<target>", "proto": "odoh-tlcp" }
```

For a loopback run of that entry use `odoh-target --provider-name
127.0.0.1:11443` and `odoh-relay --stamp-addr 127.0.0.1:11446 --provider-name
127.0.0.1`, which match the shared-port target and the relay instance of
`docs/benchmark/loadtest.md` (ODoH over TLCP / HTTP/3); that relay lists
loopback under `addresses.allow`.

Every stamped upstream takes its `server_name` from the provider name minus
the port: public stamps carry the port on it (Quad9's DoH stamp says
`dns9.quad9.net:443`), and a port-bearing name fails certificate
verification.  A plain DNSCrypt stamp (0x01) fills `protocol`, `server_name`
and `public_key`; the DNSCrypt relay form — Anonymized DNSCrypt — is
rejected, because the upstream client does not speak it.

## ODoH Interop (ZJDNS ↔ RouteDNS)

routedns implements all three ODoH roles on the shared odoh-go library
(RFC 9230 wire format).  Verified matrix (all four paths answer real
upstream traffic):

| Path | Client | Target | Status |
|------|--------|--------|--------|
| A | routedns `protocol = "odoh"`, preset `target-config` | ZJDNS target | pass (A/AAAA/MX/TXT/NXDOMAIN) |
| A2 | routedns `protocol = "odoh"`, no `target-config` | ZJDNS target | pass (configs auto-discovered at `/.well-known/odohconfigs`) |
| B | ZJDNS `protocol: "odoh"` | routedns target | pass (auto `/.well-known/odohconfigs` discovery) |
| C | ZJDNS `protocol: "odoh"` + `relay` | ZJDNS relay → target | pass |
| D | routedns → routedns (control) | routedns target | pass |

> [!IMPORTANT]
> routedns's client strictly verifies TLS (no skip option) and its relay
> regex rejects IP targets — for loopback tests give BOTH servers the same
> `key_seed`/`key-seed` hex so the target configs are pinned (`target-config`
> on routedns clients), pin the ZJDNS cert as routedns's client `ca`, and
> generate a cert carrying an IP SAN for ZJDNS:

```bash
mkdir -p /tmp/zjdns-odoh-test
# One-time certs — the IP SANs cover the 127.0.0.1 loopback addresses, which
# routedns verifies strictly.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout /tmp/zjdns.crt.key -out /tmp/zjdns.crt \
  -subj "/CN=zjdns-test.local" -days 365 \
  -addext "subjectAltName=IP:127.0.0.1,DNS:zjdns-test.local,DNS:localhost"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout /tmp/rdns.key -out /tmp/rdns.crt \
  -subj "/CN=127.0.0.1" -days 365 \
  -addext "subjectAltName=IP:127.0.0.1,DNS:localhost"
```

`/tmp/zjdns-odoh-test/server.json` (ZJDNS target, dual mode, shared seed; its
plain UDP listener is the routedns target's backend):

```json
{
  "server": {
    "log_level": "warn",
    "listeners": [
      { "proto": "udp", "port": "10533" },
      { "proto": "odoh", "port": "10445", "mode": "dual",
        "paths": { "target": "/dns-query", "relay": "/proxy" } }
    ],
    "certificate": {
      "domain": "zjdns-test.local",
      "tls": { "cert_file": "/tmp/zjdns.crt", "key_file": "/tmp/zjdns.crt.key" },
      "odoh": { "key_seed": "a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7" }
    }
  },
  "upstreams": [{ "address": "223.5.5.5:53", "proto": "udp" }]
}
```

`/tmp/zjdns-odoh-test/rdns-target.toml` (routedns target, same seed):

```toml
[listeners.odoh-target]
address = "127.0.0.1:14533"
protocol = "odoh"
resolver = "backend"
key-seed = "a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7"
server-crt = "/tmp/rdns.crt"
server-key = "/tmp/rdns.key"

[resolvers.backend]
address = "127.0.0.1:10533"
protocol = "udp"
```

`/tmp/zjdns-odoh-test/rdns-client.toml` (routedns client → ZJDNS target;
`target-config` is the hex of ZJDNS's `/.well-known/odohconfigs`, which the
shared seed makes identical to routedns's own blob):

```toml
[resolvers.zjdns-odoh]
protocol = "odoh"
target = "https://127.0.0.1:10445/dns-query"
target-config = "<curl -sk https://127.0.0.1:10445/.well-known/odohconfigs | xxd -p | tr -d '\n'>"
ca = "/tmp/zjdns.crt"

[listeners.rdns-client]
address = "127.0.0.1:15353"
protocol = "udp"
resolver = "zjdns-odoh"
```

For path A2 drop the `target-config` line (routedns then fetches the configs
from the target); for path D point a routedns client at its own target:

```toml
[resolvers.rdns-odoh]
ca = "/tmp/rdns.crt"
protocol = "odoh"
target = "https://127.0.0.1:14533/dns-query"

[listeners.rdns-selftest]
address = "127.0.0.1:15354"
protocol = "udp"
resolver = "rdns-odoh"
```

```bash
chmod 600 /tmp/zjdns-odoh-test/*.json     # ZJDNS warns on world-readable configs
/tmp/zjdns -config /tmp/zjdns-odoh-test/server.json &
nohup /path/to/routedns /tmp/zjdns-odoh-test/rdns-target.toml &
nohup /path/to/routedns /tmp/zjdns-odoh-test/rdns-client.toml &
sleep 3

dig @127.0.0.1 -p 15353 example.com A +short            # path A (routedns -> ZJDNS)
# path B: any ZJDNS client with upstream protocol "odoh" pointing at
# https://127.0.0.1:14533/dns-query (configs auto-fetch, skip_tls_verify ok)
pkill -f "zjdns-odoh-test/rdns-"; pkill -f "zjdns-odoh-test/server.json"
```

> [!NOTE]
> routedns's client drops the target port when it posts through a proxy
> (`targethost` is the bare hostname) and its own relay accepts hostname
> targets on port 443 only.  A relayed path therefore needs the target on
> port 443 (root), so path C is exercised with a ZJDNS client in this
> loopback; the request format is the same either way
> (`POST /proxy?targethost=&targetpath=`, `application/oblivious-dns-message`).

> [!NOTE]
> routedns config files are positional arguments (`routedns file.toml`),
> not `--config`.  Path-B fetches configs directly from the target host
> (one unproxied request — routedns documents the same behavior).
> ZJDNS's relay accepts `host:port` targethosts and IP targets; routedns's
> relay regex accepts only bare hostnames, so loopback relay chains should
> use the ZJDNS relay — as its own instance (copy
> `loopback/server-odoh-relay.json` and point it at the target), because the
> relay refuses private destinations and untrusted target certificates unless
> a loopback entry under `addresses.allow` / `skip_tls_verify` is set.

## RouteDNS DTLS Test (ZJDNS ↔ RouteDNS)

> [!IMPORTANT]
> RouteDNS DTLS requires a CA certificate on disk. ZJDNS generates a new self-signed
> cert in memory on every startup, so the cert must be extracted and saved before
> RouteDNS can connect. Alternatively, configure ZJDNS with a fixed cert via
> `certificate.tls.cert_file` / `certificate.tls.key_file`.

> [!NOTE]
> ZJDNS serves dual-stack DTLS [1.2,1.3]; RouteDNS's pure-1.2 client
> interoperates. (Historical: a pion dual-stack HRR deadlock once pinned
> ZJDNS to 1.3-only — fixed upstream, see `server/protocol/tls/dtls.go`.)

### Setup (one-time)

```bash
# Generate a self-signed ECDSA cert that both ZJDNS and RouteDNS will use
# NOTE: on Windows Git Bash, prefix with MSYS_NO_PATHCONV=1 so the -subj
# path is not rewritten to a Windows path.
mkdir -p /tmp/zjdns-certs
MSYS_NO_PATHCONV=1 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout /tmp/zjdns-certs/key.pem -out /tmp/zjdns-certs/cert.pem \
  -days 30 -nodes -subj "/CN=zjdns-test.local" -addext "subjectAltName=IP:127.0.0.1"
```

### Test

ZJDNS must use the same certificate as RouteDNS. The default `server.json`
uses `self_signed: true` (ephemeral cert) — RouteDNS can't verify that.
Create a config with `cert_file`/`key_file` pointing to the generated cert:

```bash
# Create a DTLS-only server config with the fixed certificate.
# NOTE: on Windows, replace /tmp/zjdns-certs/... with the Windows absolute
# path (e.g. C:/Users/<user>/AppData/Local/Temp/zjdns-certs/...).
cat > /tmp/zjdns-dtls-server.json << 'CONF'
{
  "server": {
    "log_level": "debug",
    "listeners": [{ "proto": "udp", "port": "10533" }, { "proto": "tcp", "port": "10533" }, { "proto": "dtls", "port": "10434" }],
    "certificate": {
      "domain": "zjdns-test.local",
      "tls": { "cert_file": "/tmp/zjdns-certs/cert.pem", "key_file": "/tmp/zjdns-certs/key.pem" }
    }
  },
  "upstreams": [{ "proto": "recursive" }]
}
CONF

/tmp/zjdns -config /tmp/zjdns-dtls-server.json &
sleep 3
/tmp/routedns/routedns docs/debug/routedns/dtls-client.toml &
sleep 2
dig @127.0.0.1 -p 12053 www.baidu.com A +short
```

## DNSCrypt Tests (ZJDNS ↔ DNSCrypt-proxy)

## DNSCrypt Features (v3.7.12)

| Feature                        | RFC            | Config                 | Default                                                       |
| ------------------------------ | -------------- | ---------------------- | ------------------------------------------------------------- |
| Deterministic response padding | §5.4.5         | built-in               | SHA-256(sharedKey, clientNonce)                               |
| Server TC truncation           | §5.4.6         | built-in               | truncate + TC, never silent                                   |
| TCP 4096 response cap          | §5.4.7         | built-in               | enforced                                                      |
| Cert TC + classical preserve   | §5.5/§11.3     | built-in               | PQ omitted → TC=true                                          |
| EWMA adaptive query sizing     | §5.4.2         | built-in               | SimpleEWMA(2/31), shrink < ½ budget ≥512, TC doubles + resets |
| Client TC doubling             | §5.4.2         | built-in               | O(log n) escalation, ≤4096, TCP after 7 doublings             |
| Shared key cache               | §8             | built-in               | 2048-entry LRU                                                |
| PQ downgrade protection        | §11.9          | `pq_dnscrypt: true`     | refuses classical fallback                                    |
| Ephemeral keys                 | dnscrypt-proxy | `ephemeral_keys: true` | per-query X25519 key pair                                     |
| Weak key rejection             | §13.7          | built-in               | all-zero X25519 point rejected                                |

The server always serves both classical (XChacha20Poly1305) and post-quantum
(X-Wing KEM) certificates simultaneously. The proxy chooses which to use.

### Post-Quantum (pqdnscrypt=true, default)

```bash
/tmp/zjdns -config docs/debug/dnscrypt/zjdns-server.json &
sleep 3
/tmp/dnscrypt-proxy/dnscrypt-proxy -config docs/debug/dnscrypt/proxy-pq.toml &
sleep 3
dig @127.0.0.1 -p 13053 www.baidu.com A +short
# Expected log: "using the post-quantum X-Wing key exchange"
pkill -f "dnscrypt-proxy"
```

### Classic (pqdnscrypt=false)

```bash
/tmp/dnscrypt-proxy/dnscrypt-proxy -config docs/debug/dnscrypt/proxy-classic.toml &
sleep 3
dig @127.0.0.1 -p 13153 www.baidu.com A +short
# Expected: uses XChacha20-Poly1305 (classical only)
# Classical + ephemeral_keys (per-query forward secrecy)
	/tmp/dnscrypt-proxy/dnscrypt-proxy -config docs/debug/dnscrypt/proxy-classic-ephemeral.toml &
	sleep 3
	dig @127.0.0.1 -p 13253 www.baidu.com A +short
	# Expected: per-query X25519 key pairs
	pkill -f "dnscrypt-proxy"
pkill -f "dnscrypt-proxy"
```

### Loopback (ZJDNS ↔ ZJDNS)

ZJDNS server has DNSCrypt enabled by default (`server.json`). Use the
ZJDNS DNSCrypt forwarding clients:

```bash
# PQ preferred (default)
/tmp/zjdns -config docs/debug/loopback/client-dnscrypt.json &
sleep 2
dig @127.0.0.1 -p 12444 www.baidu.com A +short
pkill -f "client-dnscrypt"

# Classical only
/tmp/zjdns -config docs/debug/loopback/client-dnscrypt-classic.json &
sleep 2
dig @127.0.0.1 -p 12445 www.baidu.com A +short
pkill -f "client-dnscrypt-classic"

# Ephemeral keys (per-query forward secrecy) — PQ preferred
/tmp/zjdns -config docs/debug/loopback/client-dnscrypt-ephemeral.json &
sleep 2
dig @127.0.0.1 -p 12446 www.baidu.com A +short
pkill -f "client-dnscrypt-ephemeral"

# Ephemeral keys + classical only (no PQ downgrade protection)
/tmp/zjdns -config docs/debug/loopback/client-dnscrypt-ephemeral-classical.json &
sleep 2
dig @127.0.0.1 -p 22544 www.baidu.com A +short
pkill -f "client-dnscrypt-ephemeral-classical"
```

## Upstream Protocol Tests

### AliDNS (TLS / HTTPS / HTTP3 / QUIC)

```bash
# tls=11553  https=11653  quic=11753  http3=13653

/tmp/zjdns -config docs/debug/upstream/alidns-tls.json &
dig @127.0.0.1 -p 11553 www.baidu.com A +short
pkill -f "alidns-tls"

/tmp/zjdns -config docs/debug/upstream/alidns-https.json &
dig @127.0.0.1 -p 11653 www.baidu.com A +short
pkill -f "alidns-https"

/tmp/zjdns -config docs/debug/upstream/alidns-quic.json &
dig @127.0.0.1 -p 11753 www.baidu.com A +short
pkill -f "alidns-quic"

/tmp/zjdns -config docs/debug/upstream/alidns-http3.json &
dig @127.0.0.1 -p 13653 www.baidu.com A +short
pkill -f "alidns-http3"
```

### JSON API upstream interop (Google / Cloudflare, 2026-12-29 live run)

The two upstream fixtures query the reference JSON API providers through
the SOCKS proxy (10.192.7.1:7890 — this host's only egress).  Both answer
A/AAAA/NXDOMAIN end to end; the DNSSEC matrix over the Google upstream:
signed domain → AD, tampered (`dnssec-failed.org`) → NOERROR + EDE 6 with
`dnssec_enforce` unset (the forwarding default, RFC 6840 §5.9 outbound
CD=1 lets ZJDNS validate locally) and SERVFAIL with it set, CD=1
passthrough.  ZJDNS↔ZJDNS: `client-json.json` (the json upstream line)
against the loopback server's standalone json listener (10480) and its
`/resolve` rider (10443) resolves through the full chain.

```bash
/tmp/zjdns -config docs/debug/upstream/google-json.json &     # 11653
dig @127.0.0.1 -p 11653 example.com A +short
pkill -f "google-json"

/tmp/zjdns -config docs/debug/upstream/cloudflare-json.json & # 11654
dig @127.0.0.1 -p 11654 example.com A +short
pkill -f "cloudflare-json"

# Client line → standalone listener (three-hop: dig → client → server → Google)
/tmp/zjdns -config docs/debug/loopback/server.json &
/tmp/zjdns -config docs/debug/loopback/client-json.json &     # 11853
dig @127.0.0.1 -p 11853 example.com A +short
pkill -f "client-json"; pkill -f "loopback/server"
```

## TLCP / DTLCP (GuoMi / ShangMi) Tests

The main loopback server (`server.json`) has TLCP + DTLCP enabled alongside all
other protocols. No separate server config needed.

### TLCP Loopback (ZJDNS ↔ ZJDNS)

```bash
/tmp/zjdns -config docs/debug/loopback/server.json &
sleep 3

# TLCP DoT
/tmp/zjdns -config docs/debug/loopback/client-tlcp.json &
sleep 2
dig @127.0.0.1 -p 14553 www.baidu.com A +short
pkill -f "client-tlcp"

# TLCP DoH
/tmp/zjdns -config docs/debug/loopback/client-http-tlcp.json &
sleep 2
dig @127.0.0.1 -p 13553 www.baidu.com A +short
pkill -f "client-http-tlcp"
```

### DTLCP Loopback (ZJDNS ↔ ZJDNS)

```bash
/tmp/zjdns -config docs/debug/loopback/client-dtlcp.json &
sleep 2
dig @127.0.0.1 -p 14653 www.baidu.com A +short
pkill -f "client-dtlcp"
```

### DNSpod TLCP HTTPS (External Upstream)

> [!NOTE]
> Uses a direct IP address to avoid DNS resolution chicken-and-egg (TLCP
> connection requires resolving the hostname, which requires DNS).
> `server_name` still sends the correct SNI for the TLS handshake.

```bash
/tmp/zjdns -config docs/debug/upstream/dnspod-http-tlcp.json &
sleep 2
dig @127.0.0.1 -p 15553 www.baidu.com A +short
pkill -f "dnspod-http-tlcp"
```

### Quad9 (DNSCrypt)

> [!NOTE]
> Quad9 DNSCrypt (9.9.9.9:8443) may be unreachable from some networks
> (e.g. GFW blocks non-standard ports). If certificate fetch fails with
> "no valid dnscrypt certificate", the network blocks the connection.

```bash
/tmp/zjdns -config docs/debug/upstream/quad9-dnscrypt.json &
sleep 4
dig @127.0.0.1 -p 11853 www.baidu.com A +short +time=5
```

## RFC 8998 SM TLS 1.3 Tests (DoT / DoH)

ZJDNS enables RFC 8998 (`TLS_SM4_GCM_SM3` / `TLS_SM4_CCM_SM3` + `CurveSM2`) by
default on every eTLS path (server DoT/DoH, upstream DoT/DoH, `--probe`).
`smpeer` speaks **only** SM algorithms, so a completed handshake proves the
peer has RFC 8998 enabled. Known limits: eTLS has no `sm2sig_sm3` (0x0708) —
SM suites negotiate with ECDSA/RSA certs; DoQ/DoH3 (stdlib crypto/tls) are
out of scope.

```bash
go build -o /tmp/zjdns ./cmd/zjdns
go build -o /tmp/smpeer ./docs/debug/rfc8998/smpeer
```

### A. SM-only client → ZJDNS server (DoT + DoH)

```bash
/tmp/zjdns -config docs/debug/loopback/server.json &
sleep 3

/tmp/smpeer -mode client -addr 127.0.0.1:10853 -name www.baidu.com
# Verdict: negotiated ... cipher=TLS_SM4_GCM_SM3 group=CurveSM2 + a real A record
/tmp/smpeer -mode doh -addr 127.0.0.1:10443 -name www.qq.com
# Verdict: same as above + HTTP/1.1 200 OK
# Server-side corroboration: server log "TLS: handshake from ... cipher=TLS_SM4_GCM_SM3 group=CurveSM2 ja3=772,..."
```

### B. ZJDNS upstream client → SM-only server

```bash
/tmp/smpeer -mode server -addr 127.0.0.1:11853 -forward 223.5.5.5:53 &
sleep 1
sed 's/10853/11853/; s/zjdns-test.local/smpeer.local/; s/10753/11053/g' \
  docs/debug/loopback/client-tls.json > /tmp/client-sm-upstream.json
/tmp/zjdns -config /tmp/client-sm-upstream.json &
sleep 3
dig @127.0.0.1 -p 11053 www.taobao.com A +short
# Verdict: a real A record; client log "UPSTREAM: negotiated for 127.0.0.1:11853
#       — cipher=TLS_SM4_GCM_SM3 group=CurveSM2 profile=all"; smpeer side shows the same values
pkill -f "client-sm-upstream"; pkill -f smpeer
```

### C. Public DoT probe (informational)

```bash
# Normal interop regression (enlarged ClientHello must not break production
# upstreams) — negotiates AES, real cert chain verified:
/tmp/zjdns -config docs/debug/upstream/alidns-tls.json &
sleep 3 && dig @127.0.0.1 -p 11553 www.baidu.com A +short && pkill -f alidns-tls

# SM-only offer against public resolvers (expect handshake failure — no public
# RFC 8998 DoT deployment observed as of 2026-09; AliDNS/DNSPod serve ShangMi via
# TLCP instead):
/tmp/smpeer -mode client -addr 223.5.5.5:853 -server-name dns.alidns.com -name www.baidu.com
/tmp/smpeer -mode client -addr 1.12.12.12:853 -server-name dot.pub -name www.baidu.com
```

> [!NOTE]
> `smpeer` uses `-addr` for the TCP target and `-server-name` for SNI — dial by
> IP and set SNI separately (avoids DNS chicken-and-egg, same convention as
> the DNSpod TLCP test). Cross-library interop (Tongsuo/GmSSL clients) is not
> covered locally; eTLS is the SM reference peer.

## KTLS (kernel TLS offload) Verification

`features.ktls.kernel_tx` / `kernel_rx` require the eTLS layer to sit directly
on a raw `*net.TCPConn` — any wrapper conn beneath eTLS silently disables the
offload (v4.8.19 fixed this: the TCP demux sniffs via `MSG_PEEK` instead of
consuming + replaying, and connection caps sit above the eTLS layer).

```bash
# 1. Global counters (same netns as zjdns!). Cumulative since boot —
#    all-zero after real traffic means offload never engaged.
cat /proc/net/tls_stat          # TlsTxSw / TlsRxSw > 0 after queries

# 2. Per-connection confirmation (kernel ≥5.4):
ss --tls-info state established '( sport = :853 or sport = :443 )'

# 3. App-side ground truth (did zjdns even try? did the kernel accept?):
#    SOL_TCP=6, TLS_TX=38, TLS_RX=39 — look for setsockopt(6, 38/39, ...)
strace -f -e trace=setsockopt -p <zjdns_pid> 2>&1 | grep -E 'setsockopt\([0-9]+, 6, (38|39)'
```

> [!WARNING]
> `/proc/net/tls_stat` is **per network namespace**. In a container deployment
> read it inside the zjdns netns (`nsenter -n -t <pid> cat /proc/net/tls_stat`)
> — the host view stays zero even when offload works.
>
> KTLS needs a kernel ≥4.13 (1.2) / ≥5.1 (1.3 + AES-256-GCM); cipher support
> gates per kernel version (eTLS downgrades silently to software crypto).

## AdGuard DNS Proxy DoH3 Test

Test ZJDNS DoH3 interoperability with [AdGuard DNS Proxy](https://github.com/AdguardTeam/dnsproxy):

```bash
/tmp/zjdns -config docs/debug/loopback/server.json &
sleep 3

# dnsproxy: listen on UDP/TCP 53530, forward via DoH3 to ZJDNS
# h3:// scheme selects HTTP/3 directly (no --http3 flag needed)
# --insecure needed because ZJDNS uses a self-signed cert
# -l / -p: separate listen IP and port (not host:port format)
/tmp/dnsproxy/dnsproxy \
  -l 0.0.0.0 \
  -p 53530 \
  -u h3://127.0.0.1:10444/dns-query \
  --insecure \
  > /tmp/dnsproxy.log 2>&1 &
sleep 3

dig @127.0.0.1 -p 53530 example.com A +short
# Expected: valid A record

pkill -f dnsproxy
```

> [!NOTE]
> dnsproxy uses `h3://` scheme for HTTP/3 (not `https://` + `--http3` flag).
> Listen address uses separate `-l` (IP) and `-p` (port) flags, not `host:port`.

## Debug Config

For interactive debugging, create `config.debug.json` (not committed):

```json
{
  "server": {
    "log_level": "debug",
    "listeners": [
      { "proto": "udp", "port": "15353" },
      { "proto": "tcp", "port": "15353" }
    ],
    "features": {
      "latency_probe": [
        { "proto": "ping", "timeout": 200 },
        { "proto": "tcp", "port": 443, "timeout": 200 }
      ]
    }
  },
  "upstreams": [
    { "proto": "recursive", "dnssec_enforce": true, "defense": ["poisonguard", "splitguard"] }
  ]
}
```

Port 15353 (non-privileged), pure recursive, cache enabled with latency probing. Start: `./zjdns -config config.debug.json`.

### Test Domains

Verify hijack detection: `grep -E "poison detected|poisonguard triggered TCP fallback|tcp=true" /tmp/zjdns.log`.

```bash
# Poisonguard — hijack detection → TCP fallback
dig @127.0.0.1 -p 15353 www.google.com www.youtube.com chatgpt.com A +short

# Normal resolution (no fallback)
dig @127.0.0.1 -p 15353 www.baidu.com dns.weixin.qq.com.cn updates.cdn-apple.com A +short

# DNSSEC (bogus → SERVFAIL is the recursive default; "dnssec_enforce": false opts out)
dig @127.0.0.1 -p 15353 sigfail.ippacket.stream A +short   # bogus → SERVFAIL
dig @127.0.0.1 -p 15353 sigok.ippacket.stream A +short     # valid → NOERROR

# EDNS FORMERR retry
dig @127.0.0.1 -p 15353 zhijie-online.mail.protection.outlook.com A +short

# QNAME minimisation CNAME corner case (RFC 9156 §2.3)
dig @127.0.0.1 -p 15353 home.console.aliyun.com A

# Stats
dig @127.0.0.1 -p 15353 zjdns.whoami CH TXT +short        # client source IP
dig @127.0.0.1 -p 15353 zjdns.stats CH TXT +short
dig @127.0.0.1 -p 15353 zjdns.stats.rcode CH TXT +short
dig @127.0.0.1 -p 15353 zjdns.stats.clear CH TXT +short   # "cleared=<recorded queries>"
dig @127.0.0.1 -p 15353 zjdns.cache.clear CH TXT +short   # "cleared=<cache entries>"
dig @127.0.0.1 -p 15353 zjdns.latency.clear CH TXT +short # "cleared=<latency entries>"
dig @127.0.0.1 -p 15353 zjdns.querylog.clear CH TXT +short # "cleared=<journal counters>"
dig @127.0.0.1 -p 15353 zjdns.dnscrypt.clear CH TXT +short # "reset=1", or "error=dnscrypt server not enabled"

# A CH-class query no zone rule answers is REFUSED with EDE 18 (Prohibited) —
# CHAOS is served by zone rules alone and never forwarded upstream
dig @127.0.0.1 -p 15353 no-such-endpoint.zjdns CH TXT +short

# DNSCrypt cert-window persistence lives in the unified state file's dnscrypt
# namespace, written only when features.state_file is set (server/protocol/dnscrypt/persist.go);
# unset = no persistence, a restart mints a fresh window.  None of the configs
# above sets it — set features.state_file and inspect that file instead.
```

### Guard A/B Walk (Linux / macOS)

`guard-ab.sh` runs one Unix binary twice — the `defense` pipeline vs no defense, both recursive on the default `dnssec_enforce` posture — over `docs/debug/domains.txt` (A and AAAA, in parallel so both instances see the same network).  It prints the per-instance SERVFAIL / TIMEOUT / AD counts and every line whose rcode differs, and leaves `pairs.txt` plus both server logs under `~/zjdns-guard-ab/out/<timestamp>-<family>/`.  The exit status is non-zero when an instance fails to answer before or after the walk.

```bash
# Linux (native or WSL) or macOS.  From Git Bash prefix wsl.exe calls with MSYS_NO_PATHCONV=1
# and hand it a script file — it re-parses an inline command's variables.
go build -o /tmp/zjdns ./cmd/zjdns                                              # native build (Linux or macOS)
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o /tmp/zjdns-linux ./cmd/zjdns   # host cross-compile when WSL has no Go
ZJDNS_BIN=/path/to/zjdns-linux bash docs/debug/guard-ab.sh                    # dual stack, 8 workers
ZJDNS_BIN=/path/to/zjdns-linux bash docs/debug/guard-ab.sh "" 8 ipv4          # IPv4 only — removes the no-IPv6-route confound of a guest
KEEP=1 ZJDNS_BIN=/path/to/zjdns-linux bash docs/debug/guard-ab.sh             # leave both instances up for ad-hoc probing
pkill -f zjdns-guard-ab/guard.json                                           # then stop them (same for nodefense.json)

# Per-domain event trace out of a guard log (launches, transport outcomes, guard
# decisions, delegation steps); cleanest when the name was queried alone
bash docs/debug/guard-ab-trace.sh ~/zjdns-guard-ab/out/<run>/guard.log yandex.com A
```

Run it on Linux or macOS: hopguard's TTL capture builds only on Unix, so a Windows build proves nothing about the pipeline.  The `ipv4` family matters on a guest without an IPv6 default route — there an NS set reduced to its v6 glue is unreachable and reads as a guard-only failure.

Reading the result: EDE 23 on a recursive SERVFAIL is the middleware's default for a walk that ended without a validation verdict ("all N nameservers failed", a deadline) — look in the walk log; EDE 6 / 10 are DNSSEC verdicts.  The no-defense instance serves a forged answer inside an unsigned zone as insecure data (AD=0), so compare rescued answers against a trusted path before calling them correct.

## Query Stats & Debug

Query statistics and the per-RCODE domain journal are pure in-memory implementations (`internal/stats`): atomic counters plus a bounded top-N journal, recorded once per query by the Stats middleware and reset to zero on restart. The entire server has no SQLite — cache/latency/delegations (lrumap) and rules (snapshots) are all in memory; there is one kind of persistence: the unified multi-namespace state file (enabled by configuring `features.state_file`; `internal/statestore` over the `internal/spillfile` append-log: spill on eviction, promotion on miss, flush on shutdown, periodic single-pass compaction; one namespace each for cache entries, latency, delegation snapshots and the DNSCrypt identity).

```bash
# Real-time stats (aggregate counters)
dig @127.0.0.1 -p 15353 zjdns.stats CH TXT +short
# Example output:
# "entries=4 total=6 avg=12.7ms p50<=1ms p99<=100ms uptime=2m12s"
# "hit=2(33.3%) miss=4(66.7%)"
# "noerror=5(83.3%) nxdomain=1(16.7%)"
# "udp=6(100.0%)"
# "secure=3(50.0%) insecure=1(16.7%) bogus=2(33.3%)"

# Per-RCODE top-N domains (NXDOMAIN/SERVFAIL troubleshooting)
dig @127.0.0.1 -p 15353 zjdns.stats.rcode CH TXT +short
# Example output (RFC 1035 §4.1.1 mnemonics as labels):
# "noerror: example.com.=2 zjdns.stats.=1 ..."
# "nxdomain: nonexistent.example.com.=3"
# "servfail: dead.example.=5"

# Clear endpoints (loopback addresses only) — each answers with what it dropped
dig @127.0.0.1 -p 15353 zjdns.cache.clear CH TXT +short    # "cleared=<cache entries>"
dig @127.0.0.1 -p 15353 zjdns.stats.clear CH TXT +short    # "cleared=<recorded queries>"
dig @127.0.0.1 -p 15353 zjdns.querylog.clear CH TXT +short # "cleared=<journal counters>"
dig @127.0.0.1 -p 15353 zjdns.latency.clear CH TXT +short  # "cleared=<latency entries>"
```

Line semantics of `zjdns.stats` (zero-count entries are omitted):

| Line | Meaning |
|------|---------|
| `entries=` | Cache entries in the memory tier |
| `total=` | Journaled queries; every partition below sums to it |
| `avg=`, `p50<=`, `p99<=` | Mean elapsed time; the upper bound of the histogram bucket holding the rank (no interpolation; `>5s` when it lands in the overflow bucket) |
| `uptime=` | Time since start with adaptive units — compound `d`/`h`/`m`/`s` with carries, zero components omitted (`132s` → `2m12s`, `1d2h3m4s`) |
| Results | `hit` / `miss` / `stale` / `zone` / `any` / `acl` / `special` / `rejected` / `blocked` / `badcookie` / `error` / `other` — the outcome the deciding middleware set |
| RCODEs | RFC 1035 mnemonics `noerror` … `refused`; extended RCODEs fold into `other` |
| Protocols | The listener protocol (`udp` … `odoh-tlcp`); an unrecognised label folds into `other` |
| DNSSEC | `secure` = locally validated; `bogus` = a DNSSEC validation verdict (EDE 10, 12, …); `insecure` = no verdict — a provably unsigned delegation, or none reached (validation disabled, not applicable, out of budget). Percentages are relative to the three classes, which cover only the results that reached resolution |
| `poisoned` | Answers the poison detector flagged, relative to `total` |

A reachability failure is never `bogus`: a lame delegation (EDE 22) or an upstream's own network error (EDE 23) carries its code in the journal but no DNSSEC class. The lines are read without stopping writers — a query completing mid-read can land in `total` and miss a dimension (±1 per in-flight query).

`zjdns.stats.rcode` journals every non-hit result per `(rcode, qname)` — top 10 per RCODE, hits excluded. A `refused:` line grows when clients probe names that are refused (destructive endpoints from non-loopback addresses, CH queries no rule answers).

The entire server has **no database and no SQL tooling** — hot data lives in memory (`lrumap` cache/latency/delegations + `internal/stats` counters + snapshot rules); when `features.state_file` is configured, cache/latency/delegations get disk spill tiers as namespaces of the one unified state file (`internal/statestore`). All routine troubleshooting is done through `zjdns.stats`.

### Troubleshooting SERVFAIL Domains

Find domains that **only ever return SERVFAIL and never succeed** — these are often misjudged DNSSEC bogus, unreachable upstreams, and similar issues. First use `.stats.rcode` to see the `servfail` domains, then confirm the corresponding cache entries:

```bash
dig @127.0.0.1 -p 15353 zjdns.stats.rcode CH TXT +short | grep '^"servfail:'
```

An EDE on the answer names the cause: EDE 10 (RRSIGs Missing) or EDE 12 (NSEC Missing) with the text "upstream returned no … — it likely strips DNSSEC records" means the forwarding upstream strips DNSSEC records even for CD=1, DO=1 queries; a host name under a signed zone reads as EDE 12 (the denial of DS for the name lost its NSEC too), a zone apex as EDE 10. Switch to a DNSSEC-preserving upstream — with `dnssec_enforce: true` the same answers fail closed.

### TLCP (Guomi / Shangmi) Test

```bash
# External upstream (DNSPod, requires skip_tls_verify)
./zjdns -config <(echo '{"server":{"listeners":[{"proto":"udp","port":"53535"}]},"upstreams":[{"address":"https://sm2.doh.pub/dns-query","proto":"http-tlcp","server_name":"sm2.doh.pub","privacy_profile":"opportunistic","skip_tls_verify":true}]}') &

# Self-hosted TLCP server (self-signed SM2 certs)
./zjdns -config <(echo '{"server":{"listeners":[{"proto":"tlcp","port":"8530"},{"proto":"http-tlcp","port":"4430"}],"certificate":{"domain":"tlcp.local","tlcp":{"self_signed":true}}},"upstreams":[{"proto": "recursive"}]}') &

# TLCP HTTPS loopback
./zjdns -config <(echo '{"server":{"listeners":[{"proto":"udp","port":"55454"}]},"upstreams":[{"address":"https://127.0.0.1:4430/dns-query","proto":"http-tlcp","server_name":"ZJDNS TLCP","privacy_profile":"opportunistic","skip_tls_verify":true}]}') &
dig @127.0.0.1 -p 55454 www.baidu.com A +short

# DTLCP loopback (use [::1] on Windows)
./zjdns -config <(echo '{"server":{"listeners":[{"proto":"dtlcp","port":"8542"}],"certificate":{"domain":"dtlcp.local","tlcp":{"self_signed":true}}},"upstreams":[{"proto": "recursive"}]}') &
./zjdns -config <(echo '{"server":{"listeners":[{"proto":"udp","port":"55454"}]},"upstreams":[{"address":"127.0.0.1:8542","proto":"dtlcp","server_name":"dtlcp.local","privacy_profile":"opportunistic","skip_tls_verify":true}]}') &
dig @127.0.0.1 -p 55454 www.baidu.com A +short
```

## Post-Quantum DNSSEC Tests (dnstest.dev)

Live verification domains for the ML-DSA-44 DNSSEC validator (algorithm 18),
the ML-DSA-MTL verifier (algorithm 19, no public zone yet — unit-tested only,
see `server/resolver/dnssec/algo_mtl_test.go`), and the §8.2 downgrade guard.
Source: [dnstest.dev/post-quantum](https://dnstest.dev/post-quantum/) — ML-DSA-44
signatures are 2,420 bytes, so every signed response exceeds the 1232-byte EDNS
budget and a UDP truncation followed by a TCP retry is the expected transport.

```text
# Recursive mode — full local validation from the root, fail-closed
./zjdns -config <(echo '{"server":{"features":{"cache":{}},"listeners":[{"port":"12745","proto":"udp"},{"port":"12745","proto":"tcp"}],"log_level":"debug"},"upstreams":[{"proto":"recursive","dnssec_enforce":true}]}') &

# Forward mode — CD=1 upstreams, validated locally (enforce)
./zjdns -config <(echo '{"server":{"features":{"cache":{}},"listeners":[{"port":"12746","proto":"udp"},{"port":"12746","proto":"tcp"}],"log_level":"debug"},"upstreams":[{"address":"1.1.1.1:53","proto":"udp","dnssec_enforce":true},{"address":"8.8.8.8:53","proto":"udp","dnssec_enforce":true}]}') &
```

| Domain | Tests | Expected (both modes) |
|--------|-------|-----------------------|
| `valid.alg18.dnstest.dev` | Valid ML-DSA-44 signatures only; parent DS is algorithm 18 | NOERROR + **ad** |
| `invalid.alg18.dnstest.dev` | Deliberately invalid ML-DSA-44 signature | SERVFAIL (fail-closed) |
| `downgrade.alg18.dnstest.dev` | DS advertises 18+13; ML-DSA-44 path broken, P-256 valid | SERVFAIL — §8.2 downgrade guard rejects the weaker-path verdict |
| `upgrade.alg18.dnstest.dev` | Both advertised; only the ML-DSA-44 path validates | NOERROR + **ad** via the algorithm-18 path |
| `invalid.alg13.dnstest.dev` | Control: broken P-256, no PQ fallback | SERVFAIL (any validating resolver) |

```text
# Per domain (both instances):
dig @127.0.0.1 -p 12745 valid.alg18.dnstest.dev A +dnssec
dig @127.0.0.1 -p 12746 downgrade.alg18.dnstest.dev A +dnssec

# Reference: Cloudflare 1.1.1.1 implements the same matrix (PQ validation +
# downgrade protection) — our five results must match its five.
```

Log evidence to check (log_level debug):

```text
# Truncation → TCP fallback on the walk (2420-byte signatures):
DEBUG UPSTREAM: udp response truncated for valid.alg18.dnstest.dev., falling back to tcp
DEBUG UPSTREAM: udp fallback succeeded for valid.alg18.dnstest.dev. via tcp

# Downgrade guard rejection (all three funnels log the same tag):
DEBUG SECURITY: ml-dsa downgrade guard rejected downgrade.alg18.dnstest.dev.: ml-dsa-44 downgrade: ...
```

Verified 2026-12-26: recursive and forward modes, five domains, results aligned
with 1.1.1.1. Regression units: `downgrade_test.go`, `crypto_mtl_test.go`,
`algo_test.go` (`TestVerifyRRset_MLDSA44`, `TestSupportedAlgorithms`).

## RFC 8509 Root-Key Sentinel Tests

Trust-anchor sentinels let anyone probe which root KSKs the resolver trusts —
the detection mechanism for the October 2026 root rollover (KSK-2017 tag
20326 → KSK-2024 tag 38696).  ZJDNS embeds all three anchors (19036, 20326,
38696 — `server/resolver/dnssec/testdata/root-anchors.xml`) and implements the
sentinel labels (RFC 8509 §2: the flip happens after a Secure validation
verdict; CD=1, non-A/AAAA and non-QUERY bypass it; the tag is exactly five
zero-padded digits).

```bash
# Recursive+enforce instance (see the PQ section above for the config)
# We trust {19036, 20326, 38696} — expected pattern:
dig @127.0.0.1 -p 12745 root-key-sentinel-is-ta-20326.dnstest.dev A +dnssec   # NOERROR+ad  (trusted)
dig @127.0.0.1 -p 12745 root-key-sentinel-is-ta-38696.dnstest.dev A +dnssec   # NOERROR+ad  (trusted — rollover ready)
dig @127.0.0.1 -p 12745 root-key-sentinel-not-ta-20326.dnstest.dev A +dnssec  # SERVFAIL    (we DO trust it)
dig @127.0.0.1 -p 12745 root-key-sentinel-not-ta-38696.dnstest.dev A +dnssec  # SERVFAIL    (we DO trust it)
dig @127.0.0.1 -p 12745 root-key-sentinel-is-ta-00042.dnstest.dev A +dnssec   # SERVFAIL    (42 not trusted)

# The browser test on dnstest.dev showing "all three sentinel names
# resolved" is exactly the no-sentinel behavior — a pre-implementation
# ZJDNS answers every sentinel name with the ordinary answer.
```

Implementation: `server/handler/sentinel.go` (`ApplyRootKeySentinel`, wired in
the cache hit/miss/synthesized response builders — every validated answer
passes through one of them); trust check `CryptoValidator.IsTrustedRootKeyTag`
(anchor tracker state + embedded anchors).  Units: `sentinel_test.go`.
Verified 2026-12-26 (recursive mode): the reachable/SERVFAIL pattern above.

### DNSSEC Algorithms Matrix (dnstest.dev/dnssec-algorithms)

Live results 2026-12-26, recursive+enforce instance — all 37 queries matched
expectations exactly (valid → NOERROR+ad, everything else → SERVFAIL):

| Algorithm (IANA status) | valid | invalid | expired | invalid-dnskey | expired-dnskey |
|-------------------------|-------|---------|---------|----------------|----------------|
| 8 RSA/SHA-256 (required) | ad | SERVFAIL | SERVFAIL | SERVFAIL | SERVFAIL |
| 10 RSA/SHA-512 (required) | ad | SERVFAIL | SERVFAIL | SERVFAIL | SERVFAIL |
| 13 ECDSA P-256 (required, control) | ad | SERVFAIL | SERVFAIL | SERVFAIL | SERVFAIL |
| 14 ECDSA P-384 (recommended) | ad | SERVFAIL | SERVFAIL | SERVFAIL | SERVFAIL |
| 15 Ed25519 (recommended) | ad | SERVFAIL | SERVFAIL | SERVFAIL | SERVFAIL |
| 16 Ed448 (recommended) | ad | SERVFAIL | SERVFAIL | SERVFAIL | SERVFAIL |
| 18 ML-DSA-44 (optional, PQ) | ad | SERVFAIL | SERVFAIL | SERVFAIL | SERVFAIL |

The dnssec-algorithms page's verdict: green requires the three required
algorithms (8/10/13) — we validate all seven, required, recommended and
optional.  The expired/invalid-dnskey/expired-dnskey columns exercise the
validity-window enforcement paths (RRSIG expiry, zone-key chain break,
DNSKEY-signature expiry) that no unit test covers live; all 21 SERVFAIL
under dnssec_enforce.
