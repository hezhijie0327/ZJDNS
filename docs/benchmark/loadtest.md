# Load Test Guide

> **Scope**: all-protocol egress load testing with benchclient **direct-connect single-end**. For ZJDNS
> client → server **full-chain** E2E load testing see the [debug.md dual-end load test section](../debug/debug.md#dual-end-load-test--pprof-collection-zjdns--zjdns)
> (`pprof-dual.sh`); for Go benchmarks see [benchmark.md](benchmark.md). Boundaries between the three docs:
> see [docs/README.md](../README.md).

This guide describes how to run **all-protocol load tests** against ZJDNS and analyze bottlenecks / leaks.
The load-test tool `benchclient` reuses the production code path (`server/transport.Stack` — the same egress
as real forwarding/recursion traffic); the server and client each expose a pprof endpoint, so profiles from
both sides can be captured simultaneously for comparative analysis.

This methodology has found and fixed five real issues (see "Known issues" at the end) and can be reused as-is.

## Table of contents

- [1. Environment setup](#1-environment-setup)
- [2. Server config and startup](#2-server-config-and-startup)
- [3. Client build and usage](#3-client-build-and-usage)
- [4. pprof capture](#4-pprof-capture)
- [5. Analysis workflow](#5-analysis-workflow)
- [6. Known issues (reference)](#6-known-issues-reference)

## 1. Environment setup

```bash
# Build the ZJDNS server
go build -o /tmp/zjdns-server ./cmd/zjdns

# Build the load-test client
(cd docs && go build -o /tmp/benchclient ./benchmark/loadtest)

# Optional: UDP/TCP comparison load test (C program, high-concurrency friendly)
brew install dnsperf
```

## 2. Server config and startup

The load-test server needs: **all-protocol listeners + pprof + static zone rules**. Zone rules keep queries
entirely local (no external-network dependency), purely stressing the protocol stack and the server pipeline.

```bash
mkdir -p /tmp/zjdns-bench && cat > /tmp/zjdns-bench/server.json << 'EOF'
{
  "server": {
    "pprof": "6060",
    "log_level": "error",
    "listeners": [
      { "proto": "udp", "port": "10533" },
      { "proto": "tcp", "port": "10533" },
      { "proto": "tls", "port": "10853" },
      { "proto": "quic", "port": "10784" },
      { "proto": "https", "port": "10443", "path": "/dns-query",
        "riders": [ { "name": "json" } ] },
      { "proto": "http3", "port": "10444", "path": "/dns-query",
        "riders": [ { "name": "odoh", "mode": "dual" }, { "name": "json" } ] },
      { "proto": "odoh", "port": "10445", "path": "/dns-query" },
      { "proto": "json", "port": "10446", "path": "/dns-query" },
      { "proto": "dtls", "port": "10434" },
      { "proto": "dnscrypt", "port": "12443" },
      { "proto": "tlcp", "port": "10850" },
      { "proto": "http-tlcp", "port": "10440", "path": "/dns-query",
        "riders": [ { "name": "odoh", "mode": "dual" }, { "name": "json" } ] },
      { "proto": "dtlcp", "port": "8542" }
    ],
    "certificate": {
      "domain": "zjdns-test.local",
      "tls": { "self_signed": true },
      "tlcp": { "self_signed": true },
      "dnscrypt": {
        "private_key": "BC1F1237E602BAF1F302329495008EC8A662AC33444A191E3CC4A8B44583D3BE1498ACC39ABEA9A0102FA655DA6BE74084CEF4AFC9992E43FDAE364ED156DE53",
        "public_key": "1498ACC39ABEA9A0102FA655DA6BE74084CEF4AFC9992E43FDAE364ED156DE53"
      }
    },
    "features": { "cache": {} }
  },
  "upstreams": [{ "address": "223.5.5.5:53", "proto": "udp" }],
  "zone": [
    { "name": "www.bench.test", "answer": [ { "type": 1, "ttl": 3600, "content": "1.2.3.4" } ] }
  ]
}
EOF

# Start (note the PID for cleanup)
nohup /tmp/zjdns-server -config /tmp/zjdns-bench/server.json > /tmp/zjdns-bench/server.log 2>&1 &

# Smoke test
dig @127.0.0.1 -p 10533 www.bench.test A +short   # should print 1.2.3.4
```

The anonymized DNSCrypt relay is a SECOND instance (one listener entry per
protocol — the config validator rejects a second `dnscrypt` block), sharing
the same DNSCrypt identity keys so both mint the same provider certificate:

```bash
cat > /tmp/zjdns-bench/server-relay.json << 'EOF'
{
  "server": {
    "pprof": "",
    "listeners": [
      { "proto": "dnscrypt", "port": "12444",
        "riders": [ { "name": "anonymized", "mode": "dual",
          "relay": { "ports": { "allow": [ "1-65535" ] },
                     "addresses": { "allow": [ "127.0.0.0/8", "::1" ] } } } ] }
    ],
    "certificate": {
      "domain": "zjdns-test.local",
      "tls": { "self_signed": true },
      "tlcp": { "self_signed": true },
      "dnscrypt": {
        "private_key": "BC1F1237E602BAF1F302329495008EC8A662AC33444A191E3CC4A8B44583D3BE1498ACC39ABEA9A0102FA655DA6BE74084CEF4AFC9992E43FDAE364ED156DE53",
        "public_key": "1498ACC39ABEA9A0102FA655DA6BE74084CEF4AFC9992E43FDAE364ED156DE53"
      }
    }
  },
  "upstreams": [{ "address": "223.5.5.5:53", "proto": "udp" }],
  "zone": [
    { "name": "www.bench.test", "answer": [ { "type": 1, "ttl": 3600, "content": "1.2.3.4" } ] }
  ]
}
EOF
chmod 600 /tmp/zjdns-bench/server-relay.json
nohup /tmp/zjdns-server -config /tmp/zjdns-bench/server-relay.json > /tmp/zjdns-bench/server-relay.log 2>&1 &
```

The wide `ports.allow` + loopback `addresses.allow` posture is the
single-host loopback shape (`docs/debug/dnscrypt/relay-server.json` uses the
same policy): the relay targets `127.0.0.1:12443`, which the fail-closed
default posture (public unicast, 443 only) would refuse.

> **Note**: `log_level: "error"` minimizes logging overhead during load tests. Switch to `"debug"` when troubleshooting.

> **Port conflicts**: before starting, confirm the ports are not held by another instance (`lsof -i :10533`).
> When restarting repeatedly during testing, use `pkill -f zjdns-server` to clean up leftovers (stale instances
> hold ports and skew results).  On macOS the sample `pprof: "6060"` collides with the system AirPlay
> receiver (ports 6000-6065) — the bind silently fails and the listener never starts (2026-12 audit
> note; use e.g. `16060` there, and note the pprof listener requires the `initPprof`-before-assembly
> order pinned by `TestNewPprofAdapterWired`).  The DNSCrypt listener binds its own UDP port (10535 in
> the sample above) — plain UDP and DNSCrypt do not share a port (descriptor Shares topology).

## 3. Client build and usage

```bash
(cd docs && go build -o /tmp/benchclient ./benchmark/loadtest)
```

```text
Usage:
  -proto string      Protocol: udp tcp tls quic https json json3 http3 odoh odoh3 odoh-tlcp dtls tlcp http-tlcp json-tlcp dtlcp dnscrypt dnscrypt-tcp
  -addr string       Server address (full URL for https/json*/http3/odoh*/http-tlcp)
  -servername string TLS ServerName (provider name for DNSCrypt)
  -public-key string DNSCrypt provider public key (hex)
  -relay string      Relay hop: an ODoH relay URI template for the odoh protocols,
                     e.g. https://127.0.0.1:11446/proxy{?targethost,targetpath},
                     or the anonymized DNSCrypt relay address / sdns:// stamp for
                     dnscrypt & dnscrypt-tcp (empty = direct to target)
  -workers int       Concurrency (default 32)
  -seconds int       Duration in seconds (default 30)
  -qname string      Query name (default www.bench.test., must match a zone rule)
  -d string          qname file (one domain per line, rotated; overrides -qname)
  -o string          Append result lines to a file (same format as stdout)
  -pprof string      Client pprof address (default 127.0.0.1:6061)
```

Per-protocol address reference (matching the server config above):

| Protocol | `-proto` | `-addr` | Notes |
|------|----------|---------|------|
| UDP | `udp` | `127.0.0.1:10533` | |
| TCP | `tcp` | `127.0.0.1:10533` | |
| TLS | `tls` | `127.0.0.1:10853` | `-servername zjdns-test.local` |
| QUIC | `quic` | `127.0.0.1:10784` | |
| HTTPS | `https` | `https://127.0.0.1:10443/dns-query` | |
| JSON | `json` | `https://127.0.0.1:10446/dns-query` | The `/resolve` JSON API; the standalone `json` entry of the sample config (a `json` rider also rides the https/http3/http-tlcp listeners) |
| JSON/3 | `json3` | `https://127.0.0.1:10444/dns-query` | The `json` rider on the `http3` listener |
| HTTP3 | `http3` | `https://127.0.0.1:10444/dns-query` | |
| ODoH | `odoh` | `https://127.0.0.1:10445/dns-query` | RFC 9230; the standalone `odoh` entry of the sample config. `-relay` needs a relay instance — see [ODoH over TLCP / HTTP/3](#odoh-over-tlcp--http3-and-the-shared-web-port) |
| ODoH/3 | `odoh3` | `https://127.0.0.1:10444/dns-query` | The `odoh` rider on the `http3` listener |
| ODoH/TLCP | `odoh-tlcp` | `https://127.0.0.1:10440/dns-query` | The `odoh` rider on the `http-tlcp` listener |
| DTLS | `dtls` | `127.0.0.1:10434` | |
| TLCP | `tlcp` | `127.0.0.1:10850` | |
| HTTP-TLCP | `http-tlcp` | `https://127.0.0.1:10440/dns-query` | |
| JSON/TLCP | `json-tlcp` | `https://127.0.0.1:10440/dns-query` | The `json` rider on the `http-tlcp` listener |
| DTLCP | `dtlcp` | `127.0.0.1:8542` | |
| DNSCrypt | `dnscrypt` | `127.0.0.1:12443` | `-servername 2.dnscrypt-cert.zjdns-test.local` `-public-key 1498ACC3...` |
| DNSCrypt-TCP | `dnscrypt-tcp` | `127.0.0.1:12443` | Same as DNSCrypt |
| DNSCrypt relayed | `dnscrypt` | `127.0.0.1:12443` | Anonymized relay hop: add `-relay 127.0.0.1:12444` (the relay listener of the sample config; loopback targets allowed) — works for the TCP line too |

Example (single protocol, 10 seconds, 32 workers, results to file):

```bash
/tmp/benchclient -proto quic -addr 127.0.0.1:10784 -workers 32 -seconds 10 -o /tmp/results.txt
# proto=quic       ok=236487  fail=0      port=0      retried=0      qps=23648.7    avg=1.35    ms min=0.18    ms max=204.45  ms
```

One full-protocol round (5 seconds each, `-o` to file):

```bash
PK="1498ACC39ABEA9A0102FA655DA6BE74084CEF4AFC9992E43FDAE364ED156DE53"
SN="2.dnscrypt-cert.zjdns-test.local"

:> docs/benchmark/loadtest-baseline.txt  # truncate
# NOTE: explicit branches instead of `$args` variable expansion — zsh does not
# word-split unquoted variables by default; `$args` would be treated as a single
# argument, breaking flag parsing (usage output).
for proto in udp tcp tls quic https json json3 http3 odoh odoh3 odoh-tlcp dtls tlcp http-tlcp json-tlcp dtlcp dnscrypt dnscrypt-tcp dnscrypt-relay dnscrypt-tcp-relay; do
  case "$proto" in
    udp|tcp) addr="127.0.0.1:10533" ;;
    tls)     addr="127.0.0.1:10853" ;;
    quic)    addr="127.0.0.1:10784" ;;
    https)   addr="https://127.0.0.1:10443/dns-query" ;;
    json)    addr="https://127.0.0.1:10446/dns-query" ;;
    json3|http3) addr="https://127.0.0.1:10444/dns-query" ;;
    odoh)    addr="https://127.0.0.1:10445/dns-query" ;;
    odoh-tlcp|http-tlcp|json-tlcp) addr="https://127.0.0.1:10440/dns-query" ;;
    odoh3)   addr="https://127.0.0.1:10444/dns-query" ;;
    dtls)    addr="127.0.0.1:10434" ;;
    tlcp)    addr="127.0.0.1:10850" ;;
    dtlcp)   addr="127.0.0.1:8542" ;;
    dnscrypt*) addr="127.0.0.1:12443" ;;
  esac
  relay=""
  case "$proto" in
    dnscrypt-relay|dnscrypt-tcp-relay) relay="127.0.0.1:12444" ;;
  esac
  base_proto="${proto%-relay}"
  if [ "$base_proto" = "dnscrypt" ] || [ "$base_proto" = "dnscrypt-tcp" ]; then
    /tmp/benchclient -proto "$base_proto" -addr "$addr" -workers 32 -seconds 5 \
      -o docs/benchmark/loadtest-baseline.txt -public-key "$PK" -servername "$SN" \
      -relay "$relay"
  else
    /tmp/benchclient -proto "$proto" -addr "$addr" -workers 32 -seconds 5 \
      -o docs/benchmark/loadtest-baseline.txt
  fi
  # High-QPS machines: back-to-back TCP-family protocols exhaust the
  # ephemeral port range (TIME_WAIT 60s) — "can't assign requested
  # address" on tls/https.  Cooldown lets ports recycle (observed 2026-08
  # on a 100k+ qps host; the 38k-qps baseline machine did not need it).
  sleep 20
done
```

> Run the loopback server at **info** log level (drop `log_level`) for
> baselines: the debug config halves throughput (tcp 139k → 43k qps on the
> M4 Max). Every protocol is expected at **fail=0** with a `max` in the low
> milliseconds at 32 workers, on a freshly started server (cold pools). A
> non-zero fail count or a `max` equal to a timeout (9002 ms is the 9 s query
> budget) is a regression to chase, not environmental noise: the cold-start dial
> window has failed tcp/tls/quic/dtls/tlcp queries with
> `pool: no available socket`, every DTLCP handshake stalled 1 s inside
> gotlcp, and one DTLS/DTLCP query per cold start was dropped by the server
> and waited out its whole budget. Absolute QPS depends on the machine state
> and on whatever else runs beside it — compare binaries by an interleaved
> A/B on an otherwise idle machine, never two rounds against each other.
>
> One known exception on a fresh server: a QUIC cold start sometimes reports
> one query at **~203 ms**. The first burst from an unverified address owes a
> Retry per Initial packet, the ClientHello (1524 bytes with the post-quantum
> key share) spans two Initial packets, and quic-go's server drains Retries
> through an 8-slot queue that silently drops the overflow — a connection
> losing both its Retries waits one PTO (200 ms before any RTT sample), then
> proceeds. It is pre-existing — it shows with the old client binary as well,
> so it is a handshake property of the address validation, not a pool or
> pipeline regression. To attribute a latency outlier, cross the server and
> client binaries (four combinations) before reading the diff.
>
> Second known exception: **dnscrypt-tcp** overruns the client's ephemeral
> port range when its window runs long enough. Its single-transaction shape
> dials one TCP connection per query, and about 5% of them close
> simultaneously — the client is done with the response before the server's
> FIN lands — which leaves the 30s TIME_WAIT on the **client** side (~1.5K
> ports per second at ~30K connects/s on the M4 Max). The 16K-port range is
> exhausted after ~10-11s of sustained load; past that point dials fail with
> `can't assign requested address` (EADDRNOTAVAIL). Since the port-class
> fix the client handles this itself: `isPortExhaustion` recognises the
> error however deeply wrapped, retries once (a fresh dial picks another
> source port), and counts a second occurrence into **`port=`** —
> `fail=` carries only transport-real failures, so a row is valid at
> fail=0 whatever its `port=` says; `retried=` counts the port-class
> dials the retry was attempted for (recovered ones land in ok=). A `max` in the seconds still means the
> window overran the range hard (the retry paid the queue delay) —
> shorten the window (or widen `net.inet.ip.portrange`) for cleaner
> latency numbers. The server log stays error-free throughout; a
> server-side regression shows timeouts or resets there, never
> EADDRNOTAVAIL.
### ODoH over TLCP / HTTP/3 and the shared web port

`odoh-tlcp` and `odoh3` carry every client hop over TLCP (HTTP/1.1) and
QUIC respectively, so the target must mount an `odoh` rider on its
`http-tlcp` and `http3` listeners.  That is the shared web-port shape: one
port with `https` + `http-tlcp` on TCP, `http3` on UDP, and an odoh rider
on each of the three listeners (each independently disable-able).  The relay rows need a relay instance, because a
dual-mode target answers `508` to a relay request naming itself.

```bash
mkdir -p /tmp/zjdns-bench
cat > /tmp/zjdns-bench/server-odoh.json << 'EOF'
{
  "server": {
    "pprof": "6060",
    "log_level": "error",
    "listeners": [
      { "proto": "udp", "port": "11533" },
      { "proto": "https", "port": "11443", "path": "/dns-query",
        "riders": [ { "name": "odoh", "mode": "dual",
                      "paths": { "target": "/dns-query", "relay": "/proxy" } } ] },
      { "proto": "http-tlcp", "port": "11443", "path": "/dns-query",
        "riders": [ { "name": "odoh", "mode": "dual" } ] },
      { "proto": "http3", "port": "11443", "path": "/dns-query",
        "riders": [ { "name": "odoh", "mode": "dual" } ] }
    ],
    "certificate": {
      "domain": "zjdns-test.local",
      "tls": { "self_signed": true },
      "tlcp": { "self_signed": true }
    },
    "features": { "cache": {} }
  },
  "upstreams": [{ "address": "223.5.5.5:53", "proto": "udp" }],
  "zone": [
    { "name": "www.bench.test", "answer": [ { "type": 1, "ttl": 3600, "content": "1.2.3.4" } ] }
  ]
}
EOF
cat > /tmp/zjdns-bench/server-relay.json << 'EOF'
{
  "server": {
    "log_level": "error",
    "listeners": [
      { "proto": "https", "port": "11446", "path": "/dns-query",
        "riders": [ { "name": "odoh", "mode": "relay",
                      "relay": { "ports": { "allow": [11443] },
                                 "addresses": { "allow": ["127.0.0.0/8", "::1"] },
                                 "skip_tls_verify": true } } ] },
      { "proto": "http-tlcp", "port": "11446", "path": "/dns-query",
        "riders": [ { "name": "odoh", "mode": "relay",
                      "relay": { "ports": { "allow": [11443] },
                                 "addresses": { "allow": ["127.0.0.0/8", "::1"] },
                                 "skip_tls_verify": true } } ] }
    ],
    "certificate": {
      "domain": "zjdns-relay.local",
      "tls": { "self_signed": true },
      "tlcp": { "self_signed": true }
    }
  },
  "upstreams": [{ "address": "223.5.5.5:53", "proto": "udp" }]
}
EOF
chmod 600 /tmp/zjdns-bench/server-odoh.json /tmp/zjdns-bench/server-relay.json
/tmp/zjdns-server -config /tmp/zjdns-bench/server-odoh.json &
/tmp/zjdns-server -config /tmp/zjdns-bench/server-relay.json &

U=https://127.0.0.1:11443/dns-query
R="https://127.0.0.1:11446/proxy{?targethost,targetpath}"
for proto in https http-tlcp http3 odoh odoh-tlcp odoh3; do
  /tmp/benchclient -proto "$proto" -addr "$U" -workers 32 -seconds 5 \
    -o docs/benchmark/loadtest-baseline.txt
  sleep 20
done
for proto in odoh odoh-tlcp; do
  /tmp/benchclient -proto "$proto" -addr "$U" -relay "$R" -workers 32 -seconds 5 \
    -o docs/benchmark/loadtest-baseline.txt
  sleep 20
done
```

The relay rows land in the baseline as `odoh-relay` / `odoh-tlcp-relay` (the
tool's one relay flag is `-relay` for both the ODoH URI template and the
anonymized DNSCrypt address; the labels differ by suffix).  Run
this section only once the box is quiet: another load generator on the same
machine moves the ODoH rows far more than the DoH ones.

#### ODoH cost

ODoH sits at roughly 45% of DoH throughput in this single-box loop, and
that is the protocol, not the transport:

- **HPKE dominates the per-query CPU.**  A profile of an `odoh` run shows
  the handler work under `circl/hpke` almost entirely: one exchange is six
  X25519 operations (client: encap ×2, decap; target: decap, encap ×2) plus
  the HKDF and AES-GCM contexts, about 45 µs of CPU across both peers and
  27 KB / 336 allocations (`BenchmarkExchange` in `internal/odoh`).  circl has
  no arm64 assembly for X25519; the standard library's `crypto/ecdh` is only
  ~14% faster per operation, not worth a custom KEM.
- **The client is in the loop.**  benchclient is the sealing peer, so client
  and server compete for the same cores: ~9 cores burned for `odoh` against
  ~5.6 for `https`, most of it Go scheduler churn rather than handler work
  (the server's `serveODoHQuery` accounts for under half a core).
- **GOMAXPROCS matters more than any code change.**  With server and client
  both at `GOMAXPROCS=8` on a 16-core machine, `odoh` went from 27–34k to
  37–43k QPS while `https` stayed flat (66–73k).
- **Expect ±20% run-to-run variance on the ODoH rows** (25.3k on a dedicated
  port vs 30.3k on the shared port, same build); the DoH rows repeat within a
  few percent.

A server-side capacity estimate should therefore use the relay-free target
path with the load generator on another machine.

A 2026-12-30 profile round (M4 Max, 32 workers) re-confirmed the cost split
and closed the remaining theories:

- **The floor is the crypto, measured.** `BenchmarkSealQueryPrepared`
  47 µs / 133 allocs, `BenchmarkOpenQuery` 29.6 µs / 109 allocs, full
  exchange 80 µs / 337 allocs (three X25519 scalar mults per exchange;
  circl ships amd64 assembly only — arm64 runs the pure-Go ladder).
  `crypto/ecdh` measured 22.0 µs vs circl's 26.3 µs per DH (16%), and its
  GenerateKey is SLOWER (22.3 vs 16.1 µs) — a KEM swap stays not worth it.
  The alloc storm is ~10 HKDF operations per query (RFC-mandated fresh
  ephemeral); each `hmac.New` inside x/crypto/hkdf allocates ~4 objects —
  stdlib internals, not patchable cheaply.
- **The wall is not concurrency.** A 64-worker probe came out FLAT for udp
  (116.9K vs 115.4K at 32) and tls (142.7K vs 144.6K) at double the average
  latency, and +10% for odoh — the loop is bounded by the shared socket
  syscalls, not by worker count.
- **The fast rows sit at the same syscall wall.** The udp server profile is
  98.2% `rawsyscall`/`kevent`/scheduler (sendmsg+recvmsg ≈ 22.5 µs/query);
  the middleware chain is <1%. Doubling the fast protocols on macOS loopback
  is physically blocked (no sendmmsg/io_uring); the comparable cross-machine
  metrics are allocations and CPU/query (AUDIT.md §4.4).


dnsperf comparison (UDP/TCP high concurrency; the client cannot expose pprof — it is a C program):

```bash
echo "www.bench.test A" > /tmp/q.txt
dnsperf -s 127.0.0.1 -p 10533 -d /tmp/q.txt -c 1000 -l 60 -Q 5000000
```

## 4. pprof capture

Server pprof is on `6060`, client on `6061` (changeable via `-pprof`).

**Capture a CPU profile during the load test** (`seconds` covers the load-test window):

```bash
# Start the load test first (background), then capture a 30-second profile 3 seconds in
/tmp/benchclient -proto quic -addr 127.0.0.1:10784 -workers 32 -seconds 40 > /tmp/run.txt 2>&1 &
sleep 3
curl -s -o /tmp/quic-server.cpu 'http://127.0.0.1:6060/debug/pprof/profile?seconds=30'
curl -s -o /tmp/quic-client.cpu 'http://127.0.0.1:6061/debug/pprof/profile?seconds=30'
wait
```

**Heap snapshot** (capture after the load test ends and connections are reclaimed — avoids counting in-flight connections as leaks):

```bash
curl -s -o /tmp/server-heap.prof 'http://127.0.0.1:6060/debug/pprof/heap'
```

**Goroutine count** (leak detection: before the load test vs after, waiting for idle reclamation):

```bash
curl -s 'http://127.0.0.1:6060/debug/pprof/goroutine?debug=1' | grep 'goroutine profile: total'
# Before load test: goroutine profile: total 140
# After load test (wait 60s for reclamation): goroutine profile: total 140   ← no leak
```

**block profile** (where queries stall — locating waits/lock contention, especially useful on the client side):

```bash
curl -s -o /tmp/client.block 'http://127.0.0.1:6061/debug/pprof/block?seconds=20'
```

## 5. Analysis workflow

```bash
# CPU bottleneck (server) — top for hotspots, or generate a flame graph
go tool pprof -top -nodecount=20 /tmp/quic-server.cpu
go tool pprof -http=:8080 /tmp/quic-server.cpu        # browser flame graph

# Memory (inuse_space for real usage, alloc_objects for allocation hotspots)
go tool pprof -top -inuse_space /tmp/server-heap.prof
go tool pprof -top -alloc_objects /tmp/server-heap.prof

# Goroutine leaks (state distribution + time stuck)
curl -s 'http://127.0.0.1:6060/debug/pprof/goroutine?debug=2' > /tmp/goroutines.txt
grep -oE 'goroutine [0-9]+ \[[^]]+\]' /tmp/goroutines.txt | sort | uniq -c | sort -rn

# Blocking (block profile)
go tool pprof -top -nodecount=10 /tmp/client.block
```

**Interpretation guide**:

| Symptom | Meaning |
|------|------|
| `syscall.rawsyscalln` + `kevent`/`pthread_cond` dominate | I/O-bound (network polling), not an application-logic bottleneck |
| Application middleware (Zone/EDNS/Cache) low share | The pipeline itself is healthy |
| block profile shows heavy blocking in one library call (e.g. `OpenStreamSync`) | Protocol-stack quota/wait issue |
| Goroutine count does not fall back after the load test | Connection/goroutine leak (wait for idle reclamation before concluding) |
| One protocol's QPS an order of magnitude below the rest | That protocol path has a bottleneck (see Known issues) |

## 6. Known issues (reference)

Three issues this methodology previously found and fixed — usable as troubleshooting templates:

| Issue | Symptom | Root cause | Fix |
|------|------|------|------|
| **DoQ throughput collapse** | QUIC at 78 QPS (other protocols 20-27k); block profile 73% blocked in `OpenStreamSync` | Server `MaxIncomingStreams=256` exhausts the client's stream quota within seconds; quic-go only sends MAX_STREAMS after streams fully close (dragged down by the 25ms ACK delay) | Quota 256→65535 + client `OpenStreamSync` 100ms budget (fast connection switch on quota exhaustion) → 22,971 QPS |
| **TCP fallback ID mismatch** | 1.5% of TCP queries report `dns: ID mismatch` (5812/371069) | The pool rewrites msg.ID then fails; the fallback miekg path reuses msg.Data with a stale trackingID | Clear `msg.Data` when pool `Exchange` fails → 331,823 queries, 0 failures |
| **DTLCP total failure under concurrency** | All concurrent client handshakes time out (single connection fine at 9.3k QPS) | gotlcp shares one UDP socket across all connections; during synchronous accept, new clients' handshake packets are "stolen" by the current connection | Server-side per-client datagram demultiplexing (`demuxPacketConn`), independent queue + goroutine per connection → 25,442 QPS |
| **Cache query ORDER BY overhead** | `_sqlite3VdbeExec` at 31.8% of CPU (building temporary btrees); all-protocol QPS depressed | The `ORDER BY CASE ecs_prefix` expression in `StmtEntryFallback` makes SQLite build a temporary btree per query | Drop ORDER BY/LIMIT; pick the best candidate from ≤5 rows on the Go side → QPS +12~24% |
| **bogus cache + sticky EDE** | `dnssec_enforce` instances hit unvalidated cache entries, bypassing enforce; properly signed domains show EDE 6 (DNSSEC Bogus) with no caching | (a) bogus results written to the shared cache are then hit directly by enforce instances (b) `chain.lastEDECode` from a mid-chain validation failure sticks to the final validated response | (a) `dnssecCacheable` forbids caching unvalidated+bogus-EDE (b) reset `lastEDECode` on validation success → baseline 0 failures (2026-08-08 baseline: tls=15 fail is measurement noise, all other protocols 0) |