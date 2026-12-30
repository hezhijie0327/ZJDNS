# ZJDNS Documentation Index

This directory holds all of the project's documentation and test assets. **Reading order**: start with
[AGENTS.md](../AGENTS.md) (the architecture reference, agent-facing), then consult the relevant doc in
the table below as needed.

## Navigation

| Doc/Directory | Purpose | When to read |
|-----------|------|--------|
| [flowcharts.md](flowcharts.md) | Core feature/protocol mermaid flowcharts | Understanding data flow and call chains |
| [deps-sync.md](deps-sync.md) | Dependency upstream sync inspection: weekly pin-vs-HEAD check procedure, four-tier change classification, inspection records | Before the weekly dependency inspection |
| [debug/debug.md](debug/debug.md) | Test configs and E2E guide: loopback all-protocol, defense scenarios, DNSSEC, external tool interop | Before running any manual test |
| [debug/routedns/](debug/routedns/README.md) | RouteDNS mutual-TLS DoT interop, both directions (ZJDNS client ↔ routedns client): PKI minter, configs, answer probe | Verifying mTLS against an external implementation |
| [debug/pprof-dual.sh](debug/pprof-dual.sh) | Dual-end load test & pprof capture script (ZJDNS client ↔ server full chain) | Post-audit-fix leak re-verification |
| [debug/guard-ab.sh](debug/guard-ab.sh) | Guard A/B walk: one Linux binary, defense pipeline vs no defense, over the domain list (native Linux or WSL) | Verifying the defense pipeline on an injected network |
| [debug/guard-ab-trace.sh](debug/guard-ab-trace.sh) | Per-domain event trace out of a guard instance's debug log | Root-causing a failure from a `guard-ab.sh` run |
| [benchmark/benchmark.md](benchmark/benchmark.md) | Go benchmark + external tool (dnsperf/DNSCrypt-proxy) E2E guide | Performance regression detection |
| [benchmark/loadtest.md](benchmark/loadtest.md) | benchclient direct-connect single-end all-protocol load test + pprof analysis | Protocol-stack egress load test |
| [benchmark/benchmark-baseline.txt](benchmark/benchmark-baseline.txt) | `go test -bench` unit/integration baseline (with `-benchmem`) | Refreshing/comparing baselines |
| [benchmark/loadtest-baseline.txt](benchmark/loadtest-baseline.txt) | benchclient all-protocol QPS/latency baseline (12 protocols) | Refreshing/comparing baselines |
| [benchmark/loadtest/](benchmark/loadtest/) | benchclient load-test tool source (reuses production `transport.Stack`) | Load testing |
| [poc/](poc/README.md) | Defense mechanism proof-of-concept programs (hopguard/spoofguard/splitguard/poisonguard/capsguard) | Demo/teaching |
| [rfc/](rfc/guideline.md) | Mirrored RFC/draft/national/industry-standard archive + digest guide | Looking up protocol specs |

## Load-test doc boundaries (three docs, no overlap)

| Doc | Scenario | Tools | Verification target |
|------|------|------|----------|
| benchmark.md | Go unit/integration benchmarks + external-client E2E | `go test -bench`, dnsperf, dnscrypt-proxy | Single function / single protocol stack |
| loadtest.md | benchclient direct-connect single-end, all-protocol egress load test | benchclient + pprof on both ends | `transport.Stack` egress + server pipeline |
| debug.md "Dual-end load test" | ZJDNS forwarding client → ZJDNS server full chain | `pprof-dual.sh` + benchclient | Protocol E2E, connection-pool reuse, leaks |

> Standard post-audit-fix re-verification flow: run `pprof-dual.sh` (pass criteria in the debug.md
> "Dual-end load test" section), refresh both baselines (commands in AGENTS.md), compare for no regression.

## Conventions

- **New RFCs**: `cp rfc{number}.txt docs/rfc/` first, then implement (see rfc/guideline.md)
- **New national/industry standards**: archive the PDF as Markdown under `docs/rfc/` (`gb-t-{number}.md` / `gm-t-{number}.md`) and index it in `rfc/README.md`
- **Dependency inspection**: weekly, check all direct dependencies per the deps-sync.md steps; conclusions are recorded in commits, not filed as documents
- **Audit**: the playbook lives at the repo root, [AUDIT.md](../AUDIT.md) (lessons consolidated in place, no per-round archives)
- **Baseline updates**: both the benchmark and loadtest baselines are refreshed after every performance-related change
- **POC**: the defense prototypes mirror the `server/defense/` implementations — check them in sync when changing an implementation; read poc/guideline.md (UI and code conventions) before adding/modifying a POC