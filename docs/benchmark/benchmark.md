# Benchmark & E2E Test Guide

> **Scope**: Go unit/integration benchmarks + E2E with external clients (dnsperf / DNSCrypt-proxy).
> All-protocol egress load testing: see [loadtest.md](loadtest.md) (benchclient direct-connect single-end);
> ZJDNS client ↔ server full-chain load testing: see the [debug.md dual-end load test section](../debug/debug.md#dual-end-load-test--pprof-collection-zjdns--zjdns).
> Boundaries between the three docs: see [docs/README.md](../README.md).

## Prerequisites

```bash
# Build ZJDNS
go build -o /tmp/zjdns ./cmd/zjdns

# Build dnscrypt-proxy (must compile from source for PQ support)
cd /path/to/dnscrypt-proxy/dnscrypt-proxy && go build -o /tmp/dnscrypt-proxy .

# Install dnsperf (macOS)
brew install dnsperf
```

## Go Benchmarks

```bash
# All benchmarks (fast)
go test -bench=. -short ./...

# Integration QPS benchmark
go test -bench=BenchmarkServerProcessQuery -benchtime=3s -count=3 ./cmd/zjdns

# Update baseline
go test -bench=. -short -benchtime=500ms ./... \
  | grep '^Benchmark' | sort > docs/benchmark/benchmark-baseline.txt
```

## dnsperf QPS Benchmark (Zone Cache)

Load testing with a real external client (dnsperf ≥ 2.14 supports `-m udp|tcp|dot|doh`).
When dnsperf runs on the same host as ZJDNS, UDP results are bounded by client CPU saturation (see "Interpretation" below).

### 1. Zone-hit config (pure server-side QPS)

```bash
# Config: /tmp/zjdns-bench.json (UDP + TCP on the same port)
{
  "server": {
    "log_level": "error",
    "listeners": [{ "proto": "udp", "port": "10533" }, { "proto": "tcp", "port": "10533" }],
    "features": { "cache": { "entries": { "limit": { "mem": 100 } } } }
  },
  "zone": [
    { "name": "www.baidu.com",
      "answer": [{ "type": 1, "ttl": 3600, "content": "1.2.3.4" }] }
  ]
}

# Test data: /tmp/dnsperf-data.txt
echo "www.baidu.com A" > /tmp/dnsperf-data.txt

# Run (UDP)
chmod 600 /tmp/zjdns-bench.json
/tmp/zjdns -config /tmp/zjdns-bench.json > /dev/null 2>&1 &
sleep 2
dnsperf -s 127.0.0.1 -p 10533 -d /tmp/dnsperf-data.txt -c 100 -l 30 -Q 500000
pkill -f zjdns
```

For TCP, use the same port plus `-m tcp`.

### 2. DoT / DoH (requires a certificate chain dnsperf trusts)

dnsperf validates the server certificate; `self_signed: true` will not pass — generate a
CA + server certificate with openssl and point `SSL_CERT_FILE` at the CA:

```bash
# /tmp/zjdns-dnsperf-certs/
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem \
  -days 2 -subj "/CN=ZJDNS Test CA"
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
  -subj "/CN=localhost"
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\n' > san.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out server.pem -days 2 -extfile san.cnf

# Config: /tmp/zjdns-bench-dot.json
# Note: certificate must be nested under server (top level is ignored),
# and server.certificate.domain is required when a secure protocol is enabled.
{
  "server": {
    "log_level": "error",
    "listeners": [{ "proto": "tls", "port": "10554" }],
    "features": { "cache": { "entries": { "limit": { "mem": 100 } } } },
    "certificate": {
      "domain": "localhost",
      "tls": {
        "cert_file": "/tmp/zjdns-dnsperf-certs/server.pem",
        "key_file": "/tmp/zjdns-dnsperf-certs/server.key"
      }
    }
  },
  "zone": [
    { "name": "www.baidu.com",
      "answer": [{ "type": 1, "ttl": 3600, "content": "1.2.3.4" }] }
  ]
}

# Run (DoT)
chmod 600 /tmp/zjdns-bench-dot.json
/tmp/zjdns -config /tmp/zjdns-bench-dot.json > /dev/null 2>&1 &
sleep 2
SSL_CERT_FILE=/tmp/zjdns-dnsperf-certs/ca.pem \
  dnsperf -s 127.0.0.1 -p 10554 -d /tmp/dnsperf-data.txt \
    -c 100 -l 30 -Q 500000 -m dot -O tls-sni=localhost
pkill -f zjdns
```

DoH: replace protocol with `"https": {"port": "10555", "endpoint": "/dns-query"}` and
add `-m doh -O doh-uri=https://localhost/dns-query -O tls-sni=localhost`.

### 3. Reference numbers (v4.4.6, Apple M4 Max, same-host loopback)

| Protocol | c | QPS | Avg latency | Completion |
|------|---|-----|---------|------|
| UDP | 100 | 111,885 | 0.68 ms | 100% / 0 lost |
| UDP | 8 | 97,984 | 0.33 ms | 100% |
| TCP | 100 | 188,573 | 0.28 ms | 100% |
| TCP | 8 | 387,597 | 0.23 ms | 100% |
| DoT | 100 | 181,195 | 0.39 ms | 100% |
| DoH (H2) | 100 | 103,076 | 0.78 ms | 100% |

### 4. Interpretation

- **Same-host UDP ≈ client saturation value**: dnsperf and the server contend for the same host's CPU;
  an inversion between the c=100 and c=8 results signals a client-bound test — measuring the server's true UDP ceiling requires a separate host.
- **TCP c=8 >> c=100 does not mean slowdown**: dnsperf saturates the pipelining depth on each connection;
  fewer connections mean less lock contention. High QPS at low concurrency is direct evidence that RFC 7766 pipelining is working.
- DoT nearly matching plain TCP shows TLS encryption/decryption is not a bottleneck under the writer/worker model.
- Pass criteria: 100% completion, 0 lost, no SERVFAIL; for latency look at Avg and StdDev.

## DNSCrypt E2E Test (ZJDNS ↔ dnscrypt-proxy)

### Post-Quantum (X-Wing KEM)

```bash
# Start ZJDNS DNSCrypt server (dual-cert: classical + PQ)
/tmp/zjdns -config docs/debug/dnscrypt/zjdns-server.json > /tmp/zjdns.log 2>&1 &
sleep 2

# Start dnscrypt-proxy with PQ enabled (default)
/tmp/dnscrypt-proxy -config docs/debug/dnscrypt/proxy-pq.toml > /tmp/proxy-pq.log 2>&1 &
sleep 4

# Query through proxy
dig @127.0.0.1 -p 13053 www.baidu.com A +short
dig @127.0.0.1 -p 13053 www.example.com A +short

# Expected server logs:
#   DNSCRYPT: PQ initial query       ← first query, X-Wing KEM
#   DNSCRYPT: PQ ticket issued       ← resumption ticket
#   DNSCRYPT: PQ resumed query       ← second query, ticket reuse

pkill -f dnscrypt-proxy
```

### Classical (XChacha20-Poly1305)

```bash
/tmp/dnscrypt-proxy -config docs/debug/dnscrypt/proxy-classic.toml > /tmp/proxy-classic.log 2>&1 &
sleep 4

dig @127.0.0.1 -p 13153 www.baidu.com A +short
dig @127.0.0.1 -p 13153 www.example.com A +short

# Expected server logs:
#   DNSCRYPT: classical query        ← XChacha20-Poly1305

pkill -f dnscrypt-proxy
pkill -f zjdns
```

## Defense E2E Tests

### Poisonguard (recursive poison detection)

```bash
/tmp/zjdns -config docs/debug/defense/poisonguard.json > /tmp/poison.log 2>&1 &
sleep 3

dig @127.0.0.1 -p 10533 www.google.com A +short

# Expected log: poison probe detected … forcing TCP

pkill -f zjdns
```

### Spoofguard (upstream UDP anti-spoof)

```bash
/tmp/zjdns -config docs/debug/defense/spoofguard.json > /tmp/spoof.log 2>&1 &
sleep 3

dig @127.0.0.1 -p 10533 www.baidu.com A +short

pkill -f zjdns
```

### Hopguard (UDP IP TTL fingerprint)

```bash
/tmp/zjdns -config docs/debug/defense/hopguard.json > /tmp/hopguard.log 2>&1 &
sleep 3

dig @127.0.0.1 -p 10533 www.baidu.com A +short

# Expected log: hopguard IP_RECVTTL … enabled (Linux) / not available (Windows)
# TTL mismatch → packet dropped silently; TTL match → passed to content analysis

pkill -f zjdns
```

### Splitguard (TCP segmentation)

```bash
/tmp/zjdns -config docs/debug/defense/splitguard.json > /tmp/split.log 2>&1 &
sleep 3

dig @127.0.0.1 -p 10533 www.google.com A +short

pkill -f zjdns
```

## TLCP / DTLCP E2E Tests

```bash
# TLCP DoH loopback
/tmp/zjdns -config docs/debug/loopback/server.json > /dev/null 2>&1 &
sleep 4
/tmp/zjdns -config docs/debug/loopback/client-http-tlcp.json > /dev/null 2>&1 &
sleep 3
dig @127.0.0.1 -p 13553 www.baidu.com A +short
pkill -f zjdns

# DTLCP loopback
/tmp/zjdns -config docs/debug/loopback/server.json > /dev/null 2>&1 &
sleep 4
/tmp/zjdns -config docs/debug/loopback/client-dtlcp.json > /dev/null 2>&1 &
sleep 3
dig @127.0.0.1 -p 14653 www.baidu.com A +short
pkill -f zjdns
```
