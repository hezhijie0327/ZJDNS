# AGENTS.md

This file provides guidance to AI coding agents working with code in this repository.

## HANDOVER.md

When a multi-step task is interrupted, write progress to `HANDOVER.md` so the next session can pick up where you left off. Include: what was done, what remains, key decisions made, and the next concrete step. Delete the file when the task is complete.

## Behavioral Guidelines

**Tradeoff:** These guidelines bias toward caution over speed. For trivial tasks, use judgment.

### 1. Think Before Coding

**Don't assume. Don't hide confusion. Surface tradeoffs.**

Before implementing:
- State your assumptions explicitly. If uncertain, ask.
- If multiple interpretations exist, present them — don't pick silently.
- If a simpler approach exists, say so. Push back when warranted.
- If something is unclear, stop. Name what's confusing. Ask.

### 2. Simplicity First

**Minimum code that solves the problem. Nothing speculative.**

- No features beyond what was asked.
- No abstractions for single-use code.
- No "flexibility" or "configurability" that wasn't requested.
- No error handling for impossible scenarios.
- If you write 200 lines and it could be 50, rewrite it.

Ask yourself: "Would a senior engineer say this is overcomplicated?" If yes, simplify.

### 3. Surgical Changes

**Touch only what you must. Clean up only your own mess.**

When editing existing code:
- Don't "improve" adjacent code, comments, or formatting.
- Don't refactor things that aren't broken.
- Match existing style, even if you'd do it differently.
- If you notice unrelated dead code, mention it — don't delete it.

When your changes create orphans:
- Remove imports/variables/functions that YOUR changes made unused.
- Don't remove pre-existing dead code unless asked.

The test: Every changed line should trace directly to the user's request.

### 4. Goal-Driven Execution

**Define success criteria. Loop until verified.**

Transform tasks into verifiable goals:
- "Add validation" → "Write tests for invalid inputs, then make them pass"
- "Fix the bug" → "Write a test that reproduces it, then make it pass"
- "Refactor X" → "Ensure tests pass before and after"

For multi-step tasks, state a brief plan:
```text
1. [Step] → verify: [check]
2. [Step] → verify: [check]
3. [Step] → verify: [check]
```

Strong success criteria let you loop independently. Weak criteria ("make it work") require constant clarification.

**These guidelines are working if:** fewer unnecessary changes in diffs, fewer rewrites due to overcomplication, and clarifying questions come before implementation rather than after mistakes.

**Additional rules:**
- Be concise in output but thorough in reasoning.
- Do not re-read files you have already read.
- User instructions always override this file.
- Don't wrestle with indentation in the Edit tool — focus on logic, let the project's formatter fix formatting. Use `sed` or `python3` freely when the Edit tool struggles with whitespace.

## Git commit convention

Every commit subject starts with a type prefix — `feat` / `fix` / `chore` / `docs` / `revert` / `refactor` / `perf` / `test` / `build` — optionally scoped: `fix(toolbar): ...`. Subject: imperative, lowercase start, no trailing period, aim ≤ 72 chars; detail goes in the body after a blank line (why, not what); breaking changes take `!` before the colon or a `BREAKING CHANGE:` body footer. Never rewrite pushed history.

- Commit incrementally — one logical change per commit, after lint and tests pass. Present changes for review before committing.
- PRs: link the issue, summarize the change and verification (tests/benchmarks), and include config/log/pprof evidence for bug fixes.

### Co-Author Format

- Always add co-author information. If closing an issue in commit text, verify against `main` first: `gh issue view <issue-id>`.
- Only ONE co-author line is allowed. If multiple agents contributed, aggregate into ONE entry.

Format: `Co-authored-by: <HarnessName> (<ModelName>) <Email>`

Example:

```text
Co-authored-by: OpenCode (Kimi K3.2 Flash) <noreply@opencode.ai>
```

## Documentation format

Family-wide Markdown rules, shared verbatim across all ZJ projects:

- **Language**: AGENTS.md, AUDIT.md, DESIGN.md and other agent-facing docs are English; README.md is Chinese (human-facing). Keep literal UI strings and code identifiers verbatim.
- **AGENTS.md skeleton** — generic sections first, then project; omit sections that don't apply, keep the order:
  `# AGENTS.md` → 1–2 sentence intro (what the project is + key doc links) → Behavioral Guidelines → Git commit convention → Documentation format → Project → Commands → Architecture → Conventions (Gotchas as a subsection) → project-specific sections → Key Docs.
- **README.md skeleton**: `# <project>` → badge block → one-line positioning + stack + key links → 特性 → 快速开始 → 配置 / 用法 → 文档 → License (omit as needed).
- **README badges** (shields.io, after the title, in order): Version (only where a real version exists, linked to the repo's GitHub releases), License (Apache 2.0 with Commons Clause — every project), primary-language badge (Go / TypeScript / Bash / Python / Docker), Biome for TypeScript projects; pure data/config repos get License only. Version links use the real GitHub repo name.
- **Formatting**: ATX headings (`#`), never skip a level; code fences always carry a language tag (`bash`, `go`, `json`, `text` for trees); tables for structured reference; no decorative emoji in headings or bullets; bold for key terms only.

## Log format

**Every log line follows one format. Levels differ in what they reveal. Logging never costs QPS.**

Message format (all levels):

```text
<PREFIX>: <lowercase phrase>[: <err>] [— follow-up action] [| key=value, ...]
```

- **Prefix**: one of the canonical prefixes listed in the Logging section below. Filters and gating depend on it — never log without one.
- **Lowercase start** after the prefix (acronyms keep natural case: `DNSSEC`, `DoH`, `kTLS`). No trailing period.
- **Failures**: `<thing> failed: %v` — not `X error: %v`, not `failed to X`, not `cannot X`. Always append the error when one is in hand; never drop it.
- **key=value fields**: `snake_case`, comma-separated, Debug only — `RESULT: ... | rcode=nxdomain, ttl_remaining=30`.
- **Error chains**: `fmt.Errorf` uses a lowercase noun phrase + `%w` — never `%s`/`%v` (they break `errors.Is/As`). No component prefix inside an error string; the log layer owns the prefix (avoids `DNS64: dns64: ...` doubling).
- **RFC citations**: behaviors implementing or constrained by a specific RFC cite it inline as `(RFC NNNN §x)` in the log/error text.
- **Levels**: Error = component failure / data-loss risk. Warn = rare boundary or background-task failure — must be sampled (1/N) or once-per-key. Info = lifecycle + config summary, never per-query. Debug = hot-path detail.
- **Gating**: every `Debugf` on a per-query / per-connection / per-datagram loop is wrapped in `if log.IsDebug() { ... }`, with expensive argument evaluation (`.String()`, `ConnectionState()`, ...) moved inside the gate. Request-scoped panic recovery logs a sampled Warn, not an Error — a crafted packet must not produce an unbounded Error + stack-dump stream.

## Project

ZJDNS is a high-performance recursive DNS server — this file is the architecture reference (agent-facing).
Audit framework: [AUDIT.md](AUDIT.md) (single-file playbook at the repo root; lessons are backfilled in place, no per-round archives).

- **RFC references:** Check `docs/rfc/` first — the project mirrors all referenced RFCs, drafts and national/industry standards locally.
- Run `go fix ./... && golangci-lint run && golangci-lint fmt` before committing. **Zero warnings required.**
    - All suppressions are inline `//nolint:NAME // reason` — no global linter excludes
    - Declaration order (`decorder`): `type → const → var → func` in every file
    - Formatter: `gofumpt` — imports sorted alphabetically, no blank-line groups

## Commands

```bash
# One-time per clone (and after every version bump of a patched module):
# materialise the build-time replacement dirs (eTLS, gotlcp) — go commands
# fail with "replacement directory ./.patched/<name> does not exist" until this has run.
sh scripts/prepare-patches.sh         # POSIX (Docker/CI) — see third_party/patches/README.md
pwsh scripts/prepare-patches.ps1      # Windows twin

# Weekly dependency refresh (floats every direct dep to its active branch —
# main/master/develop — includes the replace dance for the patched modules;
# Docker build runs the same script)
sh scripts/update-deps.sh             # Windows twin: pwsh scripts/update-deps.ps1

# Build
go build -o zjdns ./cmd/zjdns

# Cross-compile (pure Go, no CGo)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o zjdns ./cmd/zjdns

# Tests
go test ./... -short                    # all tests
go test ./server/resolver/... -v        # single package
go test ./server/resolver/... -run TestIsZoneCut -v  # single test

# Unix-only files (`//go:build unix`) never compile on a Windows host — vet a
# cross target too before committing (CI ships linux/arm64); AUDIT.md §6 has
# the recipe for actually running those tests through WSL
GOOS=linux GOARCH=arm64 go vet ./...

# Fuzz (parser targets; `go test` replays testdata/fuzz/ as regression seeds)
go test -run '^$' -fuzz '^FuzzParse$' -fuzztime 60s ./internal/stamp/   # 9 targets: see Key Docs
```

### Benchmarks

Two-tier layout:

| Location | Purpose |
|----------|---------|
| Per-package `benchmark_test.go` | Unit-level: pure functions, zero external deps |
| `cmd/zjdns/benchmark_test.go` | Integration-level: needs `server.New()`, full pipeline |

```bash
go test -bench=. -short ./...                                  # all (fast)
go test -bench=. -short -benchtime=500ms ./...                 # stable numbers
go test -bench=BenchmarkServerProcessQuery -benchtime=3s ./cmd/zjdns  # integration QPS
```

**160 benchmarks** across 39 test files (162 baseline rows — sub-benchmarks count separately). Baseline: `docs/benchmark/benchmark-baseline.txt`.

```bash
# Update baseline
go test -bench=. -short -benchmem -benchtime=500ms ./... \
  | grep '^Benchmark' | sort > docs/benchmark/benchmark-baseline.txt
```

- Pure-function micro-benchmarks → the package that owns the function
- Anything needing `server.New()`, middleware chain, or DNS pipeline → `cmd/zjdns/`

### CLI Tools

```bash
# Startup banner (cmd/zjdns/banner.go): FIGlet ASCII art, font "ANSI Shadow"

# DNS Stamp
./zjdns --dnsstamp --decode "sdns://..."       # decode to upstream JSON
./zjdns --dnsstamp --encode --proto doh \      # encode to sdns:// stamp
    --stamp-addr 9.9.9.9 --provider-name dns.quad9.net:443 --path /dns-query

# Validate a configuration without starting (exit 1 on any error)
./zjdns --check --config zjdns.json

# Probe upstream
./zjdns --probe --pipeline    tcp://8.8.8.8:53    # RFC 7766 pipelining
./zjdns --probe --conn-reuse  tls://1.1.1.1:853  # RFC 1035 connection reuse
./zjdns --probe --idle-timeout tls://1.1.1.1:853 # server idle timeout
./zjdns --probe --keepalive   tcp://8.8.8.8:53    # RFC 7828 EDNS TCP keepalive

# Load test client (all 18 client lines — every registered upstream protocol, the json/odoh trios and the anonymized-relayed dnscrypt pair via -relay)
(cd docs && go build -o /tmp/benchclient ./benchmark/loadtest)
/tmp/benchclient -proto quic -addr 127.0.0.1:10784 -workers 32 -seconds 30

# Pre-commit hook
sh scripts/install-hook.sh                     # Linux / macOS
pwsh scripts/install-hook.ps1                  # Windows

# CJK audit: source code, scripts, configs and workflows are English-only
# (Markdown docs, docs/rfc/ and third_party/ patches are exempt)
go run scripts/audit-cjk.go
```

Module path: `zjdns` (Go 1.27.5, pure Go — `CGO_ENABLED=0` compatible).

Key dependencies: `codeberg.org/miekg/dns` (DNS), `github.com/quic-go/quic-go` (QUIC/DoQ/DoH3), `gitlab.com/go-extension/tls` (eTLS — crypto/tls fork with KTLS; build-time patched), `gitlab.com/go-extension/tlsfinger` (browser ClientHello presets — `upstreams[].tls_fingerprint`), `github.com/pion/dtls/v4` (DTLS 1.2+), `github.com/cloudflare/circl` (X-Wing PQ/T KEM for DNSCrypt, HPKE for ODoH), `gitee.com/Trisia/gotlcp` (TLCP + DTLCP — SM2/SM3/SM4, pure Go; build-time patched), `github.com/emmansun/gmsm` (SM2/SM3/SM4 behind TLCP, the RFC 8998 suites and the GB/T 35275 signed-data of `internal/cms`), `github.com/tarantool/go-gostcrypto` (GOST R 34.10-2012 signatures and the Streebog DS digest — ECC-GOST12 DNSSEC verification, RFC 9558), `golang.org/x/net/idna` (A-label conversion for IDN stamp hostnames).

## Version Bumping

Use `sh scripts/bump-version.sh <patch|minor|major>`.

| Component | Semantics |
|-----------|-----------|
| **Z (patch)** | Bug fixes, perf, refactors, lint, deps, small features |
| **Y (minor)** | Large features, new protocols, new config options, schema changes |
| **X (major)** | Breaking changes, removed features |

**Default to Z (patch).** Only bump Y for substantial features (new protocol, major config surface).

**Always amend the version bump into the feature commit:**
```bash
git reset --soft HEAD~2 && git commit  # or git commit --amend for single commit
```

## Architecture

### Project Structure

```text
zjdns/
├── cmd/zjdns/          ← binary + CLI
├── config/             ← ServerConfig, ListenerConfig, ProtocolDescriptor table, UpstreamServer, defaults
├── dnscert/            ← DNSCrypt resolver-key/cert/stamp minting (certProfiles registry) + config generation
├── edns/               ← EDNS handler (ECS, Cookie, EDE, Padding)
├── cache/              ← DNS response cache (Store interface, LRU-backed, two-tier spill)
├── ruleset/            ← CIDR + domain tag matching (binary radix trie)
├── zone/               ← DNS zone rules (Evaluator, zone-file import)
├── internal/           ← log, pool, ttl, dnsutil (incl. ProcessRecords), stats, ipdetect, hostresolve, latency, pending, spillfile, stamp, dnscryptcrypto, odoh, demux, statestore, cms, ...
└── server/
    ├── handler/        ← query pipeline adapter + QueryContext
    │   └── middleware/ ← 12 composable middleware + AssembleChain
    ├── defense/        ← pure primitives (Detector/Verdict/RandomizeCase/fingerprint histograms)
    ├── protocol/       ← Listener interface + Supervisor + rider registry; {plain,tls,tlcp,dnscrypt} listeners + shared/ (port demux, the RFC 7766/8094 connection loops)
    ├── transport/      ← Stack + line registry + middleware/ (caps/fallback/collect + the spoof state machine); {plain,tls,tlcp,dnscrypt,odoh} outbound lines + pool
    ├── proxy/          ← Dialer interface + socks5 implementation
    └── resolver/       ← recursive walk + forward + dnssec/ + probe/
```

### Import Layers (strict DAG, no cycles)

```text
Foundation (zero zjdns imports):
  internal/log, internal/pool, internal/ipdetect, internal/stamp, ...

Layer 1–2: internal/dnsutil, config, internal/latency

Layer 3 (domain packages — never import each other):
  edns, cache, ruleset, zone, dnscert

Layer 4 (server sub-packages — never import server/ parent):
  server/resolver, server/handler, server/transport/*, server/protocol/*, server/defense, server/proxy
  (transport/middleware → transport root; line packages → transport root + defense/proxy;
   the wiring blank-imports the line packages — the registry cycle runs one way only)

Top layer (wiring):
  server → all domain + all server sub-packages (consumes server.listeners[] through the
  port topology in port_topology.go: group key = socket+port, ≥2 members = the shared Mux
  owns the bind and every member's Skip flag is a constructor parameter)
  cmd/zjdns → config, log, server, dnscert (CLI config generation)
```

Key rules:
- Domain packages never import other domain packages (exception: `edns→config`).
- `internal/` packages never import domain packages (except `internal/latency→config`)
- Type aliases: `edns.ECSOption = config.ECSOption`, `handler.Question = resolver.Question` (intentional — avoids conversion at boundaries)

### Unified Exchange Architecture (v6 — 万物皆 Middleware)

Three-sided pattern — **exchange handler + middleware combinator + registry** — everywhere:

- **Config vocabulary** (`config/protocol.go`): `ProtocolDescriptor` is THE single protocol table (19 transports / 13 listeners: sockets, secure class, `Shares` demux groups with the HTTPS-anchored TCP 443 star, `Incompatible` QUIC↔HTTP3, `AcceptsRiders`, `CertID`, `DDRAlpn`, `Owner`).  Validation (port conflicts, rider legality, certificate sufficiency) and assembly (listener build, demux grouping) both consume it — no second table anywhere.
- **Declarative schema** (v6, breaking): `server.listeners[]` (`{proto, port, path, riders[], relay}`) replaces per-protocol blocks; riding is EXPLICIT (an odoh or json rider mounts on a configured HTTP-family listener; an anonymized rider mounts on the dnscrypt listener; a standalone odoh or json entry on another listener's port is a conflict).  The rider relay policy is ONE shared `config.RelayPolicy` with the ACL's allow/deny vocabulary in two grouped blocks — `ports: {allow, deny}` and `addresses: {allow, deny}` (entries CIDR/IP/int; the former `blacklisted_ips` is `addresses.deny`, the former `allow_private_targets` opt-in is a listed prefix) — plus ODoH-only `skip_tls_verify`; ONE compiled destination gate (`RelayPolicy.Compile()` → `CompiledRelayPolicy`) and ONE shared port default (`config.DefaultRelayAllowPorts` = 443 for BOTH roles).  Port entries are `RelayPort`: a JSON number or an inclusive range string (`443`, `"1000-2000"`, the widest legal `"1-65535"`).  There is no relaxation ladder and no experiment switch: the experiment posture is simply a wide allow entry (`addresses.allow: ["0.0.0.0/0", "::/0"]`, `ports.allow: ["1-65535"]`) — visible in the lists instead of hidden in a boolean.  Conflict semantics are the ACL's, **allow wins**: an explicit allow entry admits its addresses/ports outright — private, loopback, CGN and the other §10.3 special-use ranges included (an explicit allow entry IS the explicit risk acceptance; deny cannot veto it — carve exceptions inside allow).  The one deliberate divergence from the ACL: the DEFAULT posture (no allow entry matched) stays fail-closed — public global unicast only, §10.3 + private/loopback rejected, 443 only — an unconfigured relay must not become a public-internet port prober; compiled `portAllow` holds explicit entries only, the default 443 lives separately (`posture`) so `deny: [443]` still refuses it.  The dnscrypt listener's former `anonymized_relay` block and the odoh `relay_allow_*` fields are gone.  `upstreams[].proto` + ordered `defense: []string` pipeline (poisonguard/spoofguard/splitguard/hopguard/capsguard names — `UpstreamServer.HasDefense`).
- **Outbound** (`server/transport`): `Transport { Exchange(ctx, *Query) (*Response, error) }` implemented NATIVELY by the 18 network lines (plain/tls/tlcp/dnscrypt/odoh sub-packages, init-time `Register`, blank imports in `server/lines.go`) — the JSON API trio mirrors the odoh trio: `json` rides the tls sub-package's eTLS HTTPS client (`ExecuteJSONAPI`), `json3` its HTTP/3 stack (`ExecuteJSONAPIHTTP3`, the shared `doH3WithRetry` lifecycle), `json-tlcp` the tlcp client's HTTP stack (`ExecuteJSONTLCP`); the Cloudflare-style exchange/decoder itself is ONE implementation in `internal/dnsutil` (`ExecuteJSONAPIRequest` — same sharing shape as `ExecuteDoHRequest`, media type injected as `config.MimeTypeDNSJSON` because dnsutil cannot import config); `Stack` (NewStack) resolves every line through the registry — dispatch is a map lookup.  The 19th upstream protocol, `recursive`, is a RESOLUTION MODE not a network line: the resolver dispatches it directly (the walk's QueryResult carries DNSSEC-attribution and cache-uncertainty metadata the Transport boundary cannot), so it has no catalog entry.  Defense composes via `transport/middleware`: `ComposeStack` wraps each line `Fallback` (the four cross-line policies: udp→tcp on error/TC, dnscrypt→dnscrypt-tcp, dtls→tls, dtlcp→tlcp — per-line spec table, legacy error-join/labelling semantics; a `FreshCtx` rescue detaches the caller's DEADLINE only — caller cancellation still propagates through an `AfterFunc` bridge) inside `CapsGuard` (0x20, per-query flag-checked); the udp line additionally gets `CollectGuard` INSIDE the fallback (composed when the line type-asserts `transport.DatagramCollect` — the pooled-socket capability: acquire/evict/shared-HopGuard/capture warning).  Lifecycle fan-out (Close/Reap/ktls) and warm-up walk capabilities (Closer/Reaper/ktls/Warmer), not client fields; the ODoH hop builders ride `Deps` wiring slots published by the record-layer factories (line build order: record layers before odoh).  Boundary: spoof+hop are middleware — the collect state machine (`middleware/spoof_state.go`) and its driver (`middleware/collect.go`) run over the capability, ambiguous verdicts never reach the line's single-read path (they surface to Fallback = the TCP upgrade), pool failures fall through with verified=false.  split stays cooperative on the TCP write path: the pool conn is concrete, so the framer knob (`pool.Conn.SetSegmentation`, pool-key-separated) is a direct call, not an interface seam.  Per-upstream defense flags are read per query inside each guard (`q.Server.HasDefense`) — the composition is one pipeline per line, not per upstream.  Every line passes through one boundary check in `Stack.exchangeLine`: a response answering a different question than the one sent is discarded (`ErrQuestionMismatch`, Warn-once per upstream address, RFC 7766 §7) — the fallback and collect paths inherit it.  Stamped upstreams carry their certificate-hash pins (draft-denis-dns-stamps §6.2.1) through `transport.VerifyCertPins`, enforced in every TLS stack's `VerifyConnection` after the RFC 5280 chain check and still under `skip_tls_verify` (gated on the pinned name, so an ODoH relay hop never inherits the target's pins).  A proxy URL that fails to construct yields a fail-closed `proxy.UnavailableDialer` — never a nil dialer, which would silently dial direct.  The DTLS line sends bare records (RFC 8094 §3.3) and accepts both bare and 2-byte-framed responses (framing is decided by the unpack on both sides of the datagram loops, never by the length test alone — a bare message whose ID equals its own length minus the prefix passes that test, so a failed framed read is retried as bare: `UnpackDTLSRecord` client-side, `ServeDatagrams` server-side); the DoH base transport sets explicit budgets (handshake 10s, idle 90s, 8 conns per host, response header 10s).
- **Inbound** (`server/protocol`): `Listener { Name, Start(ctx), Shutdown(ctx) }` — the assembly layer (`server/protocol_adapters.go`) wraps each protocol server (dnscrypt demux state decided once at construction — four states: udp-shared→TCP-only bind, tcp-shared→UDP-only bind, both-shared→Mux-only, neither→full bind; pprof non-fatal) and `Supervisor` owns start order + the explicit shutdown priority table (plain → shared → tls → odoh → json → dnscrypt → pprof → tlcp; Mux-before-TLS is the historical deadlock).  Riders: `Rider func(http.Handler) http.Handler` mounted from listener entries; the ODoH Service and the JSON API Service inject as plain HTTP middleware.  `tls.StandaloneHTTPS` is the dedicated eTLS listener both standalone sites (`odoh`, `json`) are built from.
- **Relay gates** (`protocol/dnscrypt/anonymized_gates.go`): the anonymized relay's six validations are an ordered `[]relayGate` chain (the ACL rebuild folded the special-use floor and the deny list into the single target-address gate) (slice order = precedence, per-gate Debug reasons).

### Query Pipeline (Middleware Chain)

Execution order (outermost → innermost):

1. `Stats` — the single request-journal recording site; materialises the outcome classification (`qctx.Result`) set by the deciding middleware
2. `ResponseMiddleware` — EDNS / Cookie / EDE finalisation (a DO=1 client on a DNSSEC-bearing cached wire takes the same wire-level OPT-append fast path as a DNSSEC-free wire — the RR filtering exists only to hide proofs from DO=0 clients, RFC 4035 §4.3; DO=0 still takes the unpack+filter path)
3. `EDNSMiddleware` — ECS parsing, DNS Cookie validation (RFC 7873/9018; the RDATA legality set is 16-40 server-side — RFC 7873 §5.2.2 sets the 40-byte maximum and RFC 9018 amends no length; `certificate.cookie_secret` seeds the anycast-shared signing secret per RFC 9018 §4.4); parse-then-validate — every qctx EDNS field is populated before any short-circuit
4. `MQTYPE` — RFC 10029 multi-QTYPE merge (recursive mode) + FORMERR (§3.3); forwarding mode also merges locally; the merge and the QTx fan-out are IN-class only (the QTx lookups reach the resolver ahead of the terminal's class gate)
5. `CacheStoreMiddleware` — miss-path response building (via the shared `buildFreshResponse`, see below), cache write (via `resolver.StoreIfCacheable` — THE single cache-write funnel every writer shares: miss path, background refresh, MQTYPE warm, fallback fill; `handler.StoreIfCacheable` is its one-line delegate), latency probe (public unicast addresses only — `probe.probeableIP` gates this path and the NS probe alike: loopback, RFC 1918/ULA, link-local and the special-use ranges are never measured, and an answer needs two such addresses to be ranked)
6. `ValidationMiddleware` — domain / label / NXNAME-AXFR-IXFR rejection (RFC 9824 §3.5); admits the IN and CHAOS classes only (other classes REFUSED, RFC 6895 §3.2) — CHAOS closes at Resolution (step 13)
7. `ACL` — access control (`server.acl`): entries are CIDR / bare IP / client-name; allow-wins (exception model) / allowlist default-deny; REFUSED + EDE 18 Prohibited (RFC 8914 §4.19); wired only when configured
8. `ZoneMiddleware` — zone rule evaluation, synthetic response (runs before Special/Any so rules win)
9. `Special` — RFC 6761 §6 / 6303 / 7686 / 8375 special-use registry served locally; **always mounted** (RFC-mandated resolver behaviour, not operator configuration); sits inside Zone (an operator rule for a registry name outranks the registry default, §6.1.4/§6.2.4) and outside Any; a last-label index keeps non-special names at one map lookup; IN class only — the registries name IN-class data
10. `AnyMiddleware` — RFC 8482 minimal ANY response (HINFO "RFC8482"); IN class only
11. `CacheLookupMiddleware` — fresh→serve, stale→serve+refresh (delegates to the refreshCoordinator), miss→delegate
12. `DNS64Middleware` — AAAA synthesis from A records (RFC 6147); secondary A lookup via `handler.Secondary`
13. `ResolutionMiddleware` — terminal: a non-IN class that reached it was answered by no zone rule and is REFUSED + EDE 18 (CHAOS is served by zone rules alone, never forwarded — RFC 8914 §4.19); otherwise upstream (first-win) or recursive with singleflight dedup

All layers share a mutable `QueryContext`. Any layer may short-circuit by setting `qctx.Res`.

> **Note:** Names like `ResponseMiddleware`, `CacheStoreMiddleware`, etc. are descriptive labels for the pipeline. The actual Go types are simply `Stats`, `Response`, `CacheStore`, `MQType`, `Validation`, `ACL`, `Zone`, `Special`, `Any`, `EDNS`, `CacheLookup`, `DNS64`, and `Resolution`. `AssembleChain` builds an ordered `[]handler.Wrapper` and wraps tail-first — the slice IS the chain definition; adding a middleware is one slice entry (plus a Dependencies field when it carries state), and conditional features (ACL/Zone/DNS64) just extend the slice. The miss path and the stale-refresh fast path share ONE fresh-response builder (`buildFreshResponse` in `middleware/cache_store.go`: rcode/TC propagation, DNSSEC EDE, RFC 6840 §5.8 AD gate, RFC 7871 §7.3 ECS echo verification + §7.3.2 scope echo, cache population, latency probe, upstream EDE passthrough) — response-construction changes have exactly one site to touch. The CHAOS dynamic-content endpoints (`zjdns.stats`, `zjdns.stats.rcode`, `zjdns.whoami`, `zjdns.trustanchor`, the five `*.clear`) live in a canonical-name → content-function registry (`zoneDynamicContent` in `resolver_init.go`) — keys canonicalize the FULL rule name; adding an endpoint is one map entry.  Every store-backed `.clear` answers `cleared=<n>` with the count its `FlushDB` target dropped (cache entries, latency entries, journal counters, recorded queries); `dnscrypt.clear` (not store-backed) answers `reset=1`/`error=…`.  `zjdns.trustanchor` mirrors unbound's `trustanchor.unbound` CH TXT (daemon/worker.c chaos_trustanchor): one TXT per trust point, `"<zone> <keytag>…"`, ascending tags — our single root trust point reads `". 20326 38696"` from the RFC 5011 managed store.

### ECS (`server.features.ecs`)

- `ipv4` / `ipv6` name the egress subnets advertised for private or address-less clients; `auto` detects them (`auto_detect_url` is the HTTP trace fallback; the DNS whoami probe goes first).  Detection dials through the first proxied upstream's SOCKS5 dialer (`Stack.ProxyDial` → `ednsHandler.SetDetectDial`), so a proxied deployment advertises the egress its queries really leave from — the UDP probe is skipped while a dialer is set, and a broken proxy fails the probe instead of leaking it direct.
- `ipv4_prefix` / `ipv6_prefix` (0 = the RFC 7871 §11 defaults /24 and /56; validated 0–32 / 0–128) are the maximum source prefix a client's option is clamped to (§7.1.1 — the largest cacheable prefix is resolver configuration).  `config.SetECSScope` publishes the pair once; the edns handler, the outbound clamp (`edns.OutboundECS`) and the cache key all read it.
- A /0 option is never forwarded (§7.1.2: it asks for the client address to be included — `OutboundECS` drops it) and keys the cache as no-ECS.  A response whose ECS echo does not match the query actually sent is refused by the cache-write funnel (§7.3 — a mismatch is the poison signal; sampled Warn).
- A public client's own address derives its option; a response carries ECS only when the query did (§7.3), and a cache hit echoes the entry's stored scope (§7.3.2).

### RFC 10029 MQTYPE (`upstreams[*].mqtype`, numeric QTYPE list)
- Client: outbound queries attach `MQQUERY{config − primary}`; merged records (with RRSIGs) warm the cache; bundled types stripped from the client response **across the whole CNAME chain** (owner-independent, `stripMQBundled`); an upstream that fails/refuses the optioned query (observed: CN resolvers SERVFAILing the unknown EDNS option) is retried once optionless on BOTH the recursive and forwarding paths (§3.5)
- Server: `middleware/mqtype.go` merges per §3.4 (RCODE/AA/AD match, RR dedup, size budget that never self-triggers TC, empty-list support signal; QTx resolutions spawn AFTER the primary verdict — a REFUSED query drives no QTx lookup at all, so the policy gates (ACL/zone) precede the additional-type fan-out — and the whole batch holds one of `DefaultMQTypeQTxConcurrency` slots, degrading to the empty support signal at the cap); 8 FORMERR cases §3.3, class-agnostic; merge and fan-out IN-class only
- Never: zonecut DS+NS (RFC A.3 failure), NS-walk serialization

### Anonymized DNSCrypt Relay (the `anonymized` rider on the dnscrypt listener)
- Clients prepend `[0xff×8 0x00 0x00][16B IP][2B port]` to an encrypted query; ZJDNS validates the target (global gate incl. special-use table, blacklist, port policy, not-self, inner size, QUIC-confusion, nested relay) and forwards it opaquely — never decrypted, never cached (mirrors encrypted-dns-server `anonymized_dns.rs`)
- **TCP and UDP both accepted** (draft-denis-dprive-dnscrypt §10.3-1): a length-prefixed TCP frame with anon-magic flows through the same validation/forwarding core (`anonymized.go` `relayExchange`, shared with UDP); the upstream hop is always UDP even for TCP clients; the anti-amplification cap applies on both transports
- The global gate rejects special-use ranges outright — documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), benchmarking (198.18.0.0/15, 2001:2::/48), CGN shared (100.64.0.0/10), reserved (240.0.0.0/4), IETF protocol assignments (192.0.0.0/24), deprecated 6to4 (192.88.99.0/24, 2002::/16), AS112 (192.175.48.0/24) — in the DEFAULT posture (no allow entry matched; the compiled allow set holds explicit entries only, so a deny entry can still refuse the default 443).  An explicit `addresses.allow` prefix admits its addresses outright — RFC 1918/ULA lab nets, loopback (what makes the single-host interop loop dnscrypt-proxy → relay → local target testable; live-verified), and the CGN/WARP range included: an explicit allow entry is the operator's declared risk acceptance (draft §10.3 deviation, recorded in the guideline divergence table).  deny entries shape the default posture but cannot veto an allow entry; a wide allow entry (`0.0.0.0/0`) lifts the posture entirely — the operator's visible experiment posture.  The table lives in `config/relay_addr.go` (the `checkRelayFloor` half of `CompiledRelayPolicy.CheckAddress`) — the ODoH relay runs the SAME compiled gate, so the two destination policies cannot drift
- Responses only from the exact target source and **≤ the encapsulated query** (anti-amplification — covers PQ certificates); relayed certificate responses cached (1000 entries / 600s, tid re-stamp, TC never cached, cache-first)
- Target-port policy (fail-closed): the relay dials to the client-named port, so the default posture is 443 only (`config.DefaultRelayAllowPorts` — the empty `ports.allow` list compiles it into `posture`, never into the allow set, identical to the ODoH relay); opening every port is an explicit wide entry (`ports.allow: ["1-65535"]`) — an unrestricted relay doubles as a public-internet port prober, so the widest posture stays visible in the list rather than behind a switch; `ports.deny` refuses ports under the default posture (an explicit allow entry still wins — ACL allow-wins)
- Disabled by default; the worker-saturation path drops relay queries (a full upstream round trip is never inline "cheap work"); live interop: dnscrypt-proxy `routes` via ZJDNS relay → Quad9 (docs/debug/dnscrypt/)
- Hot-path mechanics: forwarding sockets recycle through a bounded free list (`relaySockets`, cap `DefaultDNSCryptRelaySocketPoolIdle`) — release drains the kernel queue via one non-blocking `RawConn.Read` Recvfrom pass (a past-deadline read NEVER runs the syscall — the poller rejects it first — so a stale datagram would otherwise ride into the next borrow); platforms without `syscall.Recvfrom` cannot prove the socket dry and fall back to create-per-exchange; the certificate question parses once per exchange (`relayCertQueryInfo`) and feeds the cache lookup, response match, and cache store; the `isSelf` gate reads an interface-address snapshot refreshed every 30s (an added address is missed for ≤30s — a documented single-hop-loop trade), and the three relay gates collapse into `Server.relayHandles`
- Stats: relayed traffic is opaque and never reaches the middleware chain, so the relay records itself — `dnscrypt-relay` (UDP) / `dnscrypt-tcp-relay` (TCP) labels via `SetRelayRecorder` (the wiring hands over the cache store's `RecordRequest`): `ResultRelayed` for an answered exchange (a relayed certificate cache hit included), `ResultBlocked` for a gate refusal, `ResultRejected` for a too-short frame, `ResultError` for a socket/target failure and for the worker-saturation drop; no qname, `Rcode` -1 (the journal's `other` rcode bucket, skipped in the top-N domain list)

### Unified State File (`features.state_file`)
- THE disk persistence knob (v5.0.0+): one spillfile-backed multi-namespace store (`internal/statestore`) for cache entries, latency samples, delegation snapshots, the DNSCrypt identity and the RFC 5011 trust anchor store (`trustanchor` namespace — `dnssec/anchor_tracker.go`, keep-all under compaction so a persisted revocation survives a rewrite) — one file handle, one async writer, one compaction pass per maintenance tick; unset = every module memory-only (cold restart)
- The legacy per-module `state_file` options and the one-shot import path were removed; on-disk formats are single-version — foreign/corrupt files are rejected, never migrated (open failure logs a warning and runs memory-only, leaving the file untouched)
- **Cache keys changed format** (length-prefixed qname ‖ qtype ‖ qclass ‖ ECS scope): entries an earlier version wrote are foreign to the new reader — skipped at warm-up and compacted away — so an upgrade empties the disk-tier response cache once (latency, delegation and DNSCrypt namespaces are unaffected).  The spillfile header is bounds-checked on open (`blockCount × recordHeaderLen` must fit the file)
- Compaction keep callbacks must keep-all every namespace they don't rewrite — a dropped dnscrypt identity re-mints on restart and breaks certificate stability

### Query Routing (`server/resolver`)
- Upstream servers raced via `errgroup` with first NOERROR wins — hedged launch: primaries beyond `DefaultUpstreamHedgeFirstWave` (2), latency-ranked via the per-IP probe cache (IP-literal addresses only; rotation is the tie-break), hold `DefaultUpstreamHedgeDelay` (50ms) and fire early when the first wave fully exits; fallback upstreams' results are gated behind `DefaultFallbackTimeout` (500ms, or immediately when every primary has exited without a result); the recursive walk races the latency-ranked first 6 authorities (the rank reaches the walk through `resolveNSAddressesConcurrent` — probed addresses sort fastest-first, unprobed-only lists keep the shuffle; `probe.ProbeUpstreamAddrs` measures the configured upstreams once at startup so the hedge's ranking input exists) and widens to all after 75ms without a winner
- NXDOMAIN stored as secondary fallback within each query group — the first primary vote arms the `DefaultNXDOMAINDeferralWindow` (150ms) NOERROR race; a corroborating vote (`DefaultNXDOMAINCorroborationVotes` = 2, including one upstream's optionless-retry repeat) serves immediately without burning the rest of the window
- Recursion is explicit-only: `proto: "recursive"` in `upstreams[]` — an empty
  upstream list resolves to SERVFAIL ("no upstream servers"), never implicit
  recursion
- **Failure latch** (`upstream_latch.go`): 3 consecutive failures arm a 10s cooldown per `protocol|address` (`DefaultUpstreamFailureThreshold` / `DefaultUpstreamFailureCooldown`); the fan-out skips a cooling server while a healthy primary remains, retries it after expiry, and one success clears the latch
- **Algorithm signals** (RFC 6975): a stub's DAU/DHU/N3U lists ride the Question; a resolution validated locally sends their union with `dnssec.SupportedAlgorithms` (§4.2.1 MUST — the list is derived from the verifier's own predicates, so it cannot drift), a non-validating one relays them verbatim (§4.2.2 MUST); the options are never added unprompted and never appear in the response to the client
- CNAME chain exceeded → return partial chain + warn (no SERVFAIL); FORMERR from auth → EDNS-free retry (RFC 6891 §6.2.2)

- **DNSSEC is validated locally on the forward path — never inherited**: `checkForwardDNSSEC` → `ValidateResponse` fetches DS/DNSKEY with CD=1 through the same upstream and verifies the chain against the embedded root anchors (an upstream's AD is never trusted).  Two prefetches keep the cold path off the client's critical path: `CryptoValidator.WarmRootKeys` (fired once at `ConfigureServers`) pulls the root DNSKEY in the background — the first signed query otherwise pays the UDP truncation plus the TCP fallback (~2s against a distant upstream) — and `CryptoValidator.WarmChain` (per query, pending-deduped by name) pre-runs `findZone` over the question's parent zone while the main query is in flight; its fetch set is a subset of the winning walk's own, merged through the same singleflight and caches.  A zone that proved signed but answered without RRSIGs fails closed under `dnssec_enforce` and is otherwise served unvalidated — either way the EDE carries the actionable hint naming a stripping upstream: a zone apex reads as EDE 10 (RRSIGs Missing), a host name under the zone as EDE 12 (NSEC Missing — the denial of DS for the name lost its NSEC too); at startup every `dnssec_enforce` forwarding upstream is probed once (root DNSKEY, CD=0) and a stripping upstream logs a Warn — the probe rides the normal transport dispatch, so DoH/DoH3/DoT/DoQ/DNSCrypt/TLCP upstreams are all covered (`dnssec_probe.go`).
- **IANA root-anchor CMS pinning** (`dnssec/cms_verify.go`, RFC 7958 §4): `root-anchors.xml` is accepted only after its detached `root-anchors.p7s` CMS signature verifies against `icannRootCAPEM` — the ICANN Root CA (serial 1, SHA-256 fingerprint `aee89906d7cc60c5e151f3bb923abf8a1b28dc855d5e2127cb524ead4aad603d`, valid until 2029-12-18) extracted from the live p7s's certificate set; only the self-signed root is pinned, so IANA signer rollover needs no code change.  **Refresh recipe** (refresh the `testdata/root-anchors.{xml,p7s}` fixtures in the same change — the p7s signer cert expires 2029-03-13): fetch `https://data.iana.org/root-anchors/root-anchors.p7s`, extract the self-signed root (`openssl pkcs7 -inform DER -in root-anchors.p7s -print_certs`, pick the cert whose Subject == Issuer), cross-check its fingerprint against IANA's `https://data.iana.org/root-anchors/icannbundle.pem` (first cert) — both must equal the one documented in the `icannRootCAPEM` comment before trusting it, replace PEM + fingerprint comment + fixtures, and `go test ./server/resolver/dnssec/ -run TestVerifyRootAnchorCMS` must pass.  A future ICANN CA rotation (a NEW root certificate, not just a re-signed signer) is the same recipe with the new fingerprint.  The p7s is parsed by `internal/cms` (`VerifyDetached`) — a verify-only CMS signed-data verifier (RFC 5652 §5) on the standard library plus circl; CMS is PKCS #7's successor on the same object identifiers.  DER only, into fixed Go types: the parse descends the type's shape, never the input's nesting, so there is no BER→DER conversion and no depth walk (the decoder rejects indefinite-length and non-minimal encodings itself).  Detached only — an absent eContent, the content is the caller's; every signer must verify and chain to the given pool (a nil pool is refused — `x509.VerifyOptions` would otherwise fall back to the system roots), the message's other certificates serving as intermediates and the chain validated at the authenticated signing time (a signature outlives its certificate), with `ExtKeyUsageAny`.  Structure: both `SignerIdentifier` forms a recipient MUST support (issuerAndSerialNumber under SignerInfo version 1, `subjectKeyIdentifier` under version 3), the §5.1 version rule (3 for a v1 attribute certificate, a version-3 signer or a non-`id-data` content type; 4 for a v2 attribute certificate; 5 for an "other" certificate or CRL), `CertificateChoices` and `RevocationInfoChoices`.  §11.1–§11.3: exactly one single-valued content-type (naming the eContentType) and message-digest (recomputed over the content), signing-time single-valued and never twice (UTCTime centuries split at 50).  The signature covers the DER encoding of the SET OF attributes (§5.4) and is verified before any attribute is trusted; the bytes as transmitted must equal the canonical encoding, so an unsorted or non-DER set is refused.  Algorithms: RSA PKCS #1 v1.5 (`rsaEncryption` with the digest in `digestAlgorithm`, RFC 3370 §3.2; `shaNNNWithRSAEncryption`, RFC 5754 §3.2), RSASSA-PSS (RFC 4056 — `hashAlgorithm` is `digestAlgorithm`'s digest, MGF1 over the same hash, trailerField 1; a declared salt length of 0 is honored exactly, since `rsa.VerifyPSS` reads 0 as any; an `id-RSASSA-PSS` subject public key takes the §3 comparisons — same hash, same MGF1, the signature's salt at least the key's, same trailer field), ECDSA (`ecdsa-with-SHANNN`, RFC 5753), Ed25519 and Ed448 (RFC 8419 — pure mode, no context, id-sha512 / id-shake256[-len] as the RFC names them for each case), ML-DSA-44/65/87 (RFC 9882, Table 1 digest strength) and the twelve SLH-DSA sets (RFC 9814, each with its paired digest) — the SLH-DSA, Ed448 and id-RSASSA-PSS keys are read straight out of the SubjectPublicKeyInfo, because the standard library's X.509 parser leaves them nil while still parsing and chain-validating the certificate itself.  A pure scheme without signed attributes signs the content itself; ML-DSA and SLH-DSA then ignore `digestAlgorithm`, as their RFCs say.  Anything else — SHA-1, DSA, the SHA-3 digests — is refused by name.  **The SM2 profile rides the same structure** (GB/T 35275-2026 §8 — the SM2 encryption-and-signature message format, in force since 2026-11-01 and replacing GB/T 35275-2017): the content type `1.2.156.10197.6.1.4.2.2` selects the GB/T rules — signedData version 1 (表 2), SignerInfo version 2 (表 3; 1 is the 2017 edition's value, still read), issuerAndSerialNumber alone, a certificate set and a crls field without the "other" choices, and the message-digest attribute as the only required one (a content-type there is verified when present, while RFC 5652 §5.3 keeps demanding both under `id-signedData`).  SM2-1 (`1.2.156.10197.1.301.1`) signs with SM3 (`1.2.156.10197.1.401`, or its output-length identifier `…1.401.1` that the Appendix A.1 example uses); the value is an `SM2Signature` — the DER SEQUENCE of R and S (GB/T 35276-2017 §7.3) — over Z_A‖M under the default user ID (§9.4, §10), and a bare R‖S is refused; the identifiers take absent or NULL parameters (GB/T 20518-2018 §5.2.3.3 leaves them to the algorithm, and both gmsm and the 2026 appendix example write NULL).  SM2 certificates carry a curve the standard library cannot read, so every certificate is parsed twice — the standard library's view validates every family but SM2, gmsm `smx509`'s view validates the SM2 chain against `Options.SM2Roots` exactly as the standard library path validates against `Options.Roots` — and a nil pool still trusts nobody.  SM2-1 and SM3 are plain algorithm identifiers too: under `id-signedData` the RFC 5652 rules apply and only the chain is the SM2 one.  `gmsm/pkcs7` stays off the trust path, test-only: the byte-for-byte cross-checks `TestVerifyRootAnchorCMSAgreesWithGMSM` and `TestVerifyDetachedSM2AgreesWithGMSM` (gmsm writes the 2017 edition — SignerInfo version 1).
- **DNSSEC caches**: verified zone keys are memoized in memory and in the response cache under the internal TYPE65534 namespace (never the client-visible `(zone, DNSKEY)` key — that entry is a key list, not an answer), TTL capped by min(key TTL, RRSIG remaining validity, parent DS TTL) (RFC 4035 §5.3.3 four-part cap; the parent DS TTL is a local tightening beyond that list) and persisted via the unified state file; DS lookups memoize in an LRU; later validations pay only signature CPU, no DS/DNSKEY network round trips.  The forward chain walk (`dnssec.ValidateResponse` → `findZone`) starts a signed RRset's DNSKEY lookup beside its DS lookup — the DS only selects the key (RFC 4035 §5.3.1), so one delegation level costs one upstream round trip instead of two; the prefetch runs for a signer name only (a zone cut at every level), never for a bare owner name or a denial, where a non-cut level would make it one wasted lookup per unique name
- **Validation verdicts are attributable**: `ValidateResponse` runs under `DefaultDNSSECValidationTimeout` (5s) — a deadline or a work-budget exhaustion surfaces as the ZJDNS private-use EDE 65281, never as Bogus (EDE 10 means failed cryptography only); an NSEC3 iteration count above the cap is EDE 27 (RFC 9276 §3.2), fail-closed; the denial matchers accept the RFC 9824 §5.1 NXNAME pseudo-type in BOTH shapes (NSEC and NSEC3 — `nsecProvesNXDOMAIN` / `chainNSEC3ProvesDenial`); a deleted root trust point (RFC 5011 §5 — the store is seeded with zero trusted anchors) is an INSECURE verdict in BOTH verdict paths (`TrustPointDeleted` is the one predicate: forward `ValidateResponse` returns `ChainInsecure`/`ErrTrustPointDeleted`, the walk clears its chain in `isValidWithDNSSEC`/`updateDNSSECChain`), never bogus/EDE 10; an RRset a cross-zone chain step cannot verify is stripped from a validated answer (with its RRSIGs) unless it is the question's own RRset, which fails the level outright (RFC 4035 §5.3/§5.5).  Trust anchors need a non-zero key tag AND a digest (RFC 7958 §2.1); RRSIG Labels must not exceed the owner's labels (§5.3.1).  Root-hint loading retries after a failure (Warn once per failure streak) instead of burning its once.
- **Stamps** (`internal/stamp`, draft-denis-dns-stamps): the hostname is validated (§5.3.2: UTF-8, no control characters or URL delimiters, and no colon — a DNS name carries none, so an unbracketed `::1` or `host:8533:1` is rejected before the port split can lose one) and stored in A-label form (§5.4); ports are canonical (decimal, no leading zeros) wherever they ride — address or provider name (`DNSStamp.UpstreamAddr` is the one derivation site for the config loader and the CLI decoder; a DoT/DoQ port on the provider name is honoured).  The stamp address is the server's own IP (§4.3.2): the provider name is pinned to it (plus the bootstrap list) in the shared resolution cache (`hostresolve.Cache.Pin`), so no upstream dial bootstraps through the system resolver.  Certificate-hash pins (§6.2.1, exactly 32 bytes) ride `UpstreamServer.CertHashes` into `transport.VerifyCertPins`.  `ParseConfigs` (RFC 9230 §5) requires exactly `2 + total_length` bytes; a DNSCrypt certificate with a non-zero `<protocol-minor-version>` is rejected (draft §10.2 defines only `0x00 0x00`, and the field precedes the signature).

### Recursive Resolution
- Root hints → TLD NS → authoritative NS walk with QNAME minimisation (RFC 9156 §2.3, max 10 iterations)
- **Delegation cache**: zone-cut delegations (zone → NS names + verified DS) in memory (LRU, lazy TTL expiry); subsequent queries for subdomains start from the deepest cached zone instead of root
- NS address latency-sorted cache; DNSSEC chain-of-trust at each delegation.  The cache lookup (`lookupNSAddrsFromCache`) returns only the families this host can reach, so on a single-family host an entry holding the other family alone reads as a miss and the name resolves its usable address instead of losing every address at the query-time filter; the NS fan-out's ≥2-names early exit counts a name only once a usable family answered (the exit cancels through its own real cancel — a no-op cancel from a derive-only-when-tighter helper disabled it once).  On a cancelled fan-out the workers prefer delivering a response already in hand (priority non-blocking send) and the wait loop waits bounded (`DefaultFanoutDrainWait`) for its errgroup before the final drain — a late NOERROR is never stranded in the buffer
- Zone cut detection, lame delegation detection, glue record validation

- **Referral scope**: a referral must delegate at-or-below the zone we asked.  An NS RRset whose owner is an ANCESTOR of the current zone is not a delegation — a broken authority answering a nonexistent name with the root NS set in its authority section must fall through to the NODATA terminal, not abort the walk as a "non-closer referral" (`collectBestNSMatch`; real-domain finding: cdnudns.com).
- **Bogus fails closed by default** (`UpstreamServer.EnforcesDNSSEC`): a recursive upstream answers a cryptographically bogus response with SERVFAIL + RFC 8914 EDE (RFC 4035 §5.5) unless the operator writes `"dnssec_enforce": false`; a forwarding upstream keeps the serving-unvalidated default and takes the key as opt-in.  The default lives on the type (nil → `IsRecursive()`), never in a config literal, so a hand-written `{"proto":"recursive"}` and `config.example.json` agree.  Enforcement refuses only what cryptography can prove wrong: a forged answer inside an unsigned zone is indistinguishable from the genuine one and is served as insecure data (AD=0) — the `defense` pipeline is the only defence there, and it is verified on Linux (hopguard's TTL capture is Unix-only)
- **The TCP posture rides the chain**: a poisonguard restart puts the whole walk on TCP and `dnssecChain.forceTCP` carries that into every validation sub-query (DS, DNSKEY in `dnssec_trust.go`) and survives a delegation-cache reset.  A sub-query that went back to UDP handed the injector the chain of trust — a 7ms forged DNSKEY turned every signed injected domain into EDE 6 under a walk that had already restarted on TCP

### Post-Quantum Cryptography (PQC) Support

Live-verified against [dnstest.dev/post-quantum](https://dnstest.dev/post-quantum/) (see `docs/debug/debug.md` "Post-Quantum DNSSEC Tests" for the five domains, expected results and the runbook).  Per-protocol matrix:

| Surface | PQC support | Where |
|---------|-------------|-------|
| **DNSSEC validation** | ML-DSA-44 (alg 18, native via the dns fork → stdlib `crypto/mldsa`); ML-DSA-MTL (alg 19, `algo_mtl.go` — Merkle tree ladder over cSHAKE128, delegated verifier); RFC 6975 DAU/DHU derived from the predicates so the signal cannot drift | `server/resolver/dnssec/algo.go`, `algo_mtl.go` |
| **DNSSEC downgrade protection** | draft §8.2: DS advertises alg 18 ⇒ a valid alg-18 RRSIG is mandatory; enforced in all three funnels (forward `verifyRRset` with a prefer-PQ upgrade attempt, walk zone-cut crossing, walk `verifyResponseOnce` via `IsResponseValidWithSigs`) | `downgrade.go`, `chain.go`, `zonecut.go`, `dnssec_chain.go` |
| **DNSCrypt** | X-Wing PQ/T hybrid (circl): PQ initial queries (1120-byte ct), 1320-byte PQ certs, PQ resumed tickets (XChaacha20 ticket ring, per-window derivation independent of the classical secret — GHSA-9fq2-m73w-c83w); server minting (`dnscert`, `pq-xwing` cert profile) and client wire (`transport/dnscrypt`) | `internal/dnscryptcrypto/pq*.go`, `dnscert/generate.go` |
| **DoT / DoH / ODoH-TLS** (eTLS) | PQ-first default curves: X25519MLKEM768 → SecP256r1MLKEM768 → SecP384r1MLKEM1024 → classical (`.patched/etls/defaults.go`); `tls_fingerprint` edge presets (140/158) carry X25519MLKEM768 matching real Edge; chrome-102/firefox/safari presets are faithful pre-PQ browser hellos — preset fidelity rules override PQ coverage there | `.patched/etls/defaults.go`, `server/transport/tls/fingerprint.go` |
| **DoQ / DoH3** (stdlib TLS) | `CurvePreferences` deliberately empty ⇒ stdlib defaults, which lead with the ML-KEM hybrid (disable only via `GODEBUG=tlsmlkem=0`); KTLS mode unaffected (record layer, not the handshake) | `server/transport/tls/client.go` |
| **RFC 8509 root-key sentinels** | `root-key-sentinel-is/not-ta-<tag>` labels flip a Secure-validated answer to SERVFAIL per the trust check (five zero-padded digits, CD/QTYPE/OPCODE preconditions) — the root-rollover readiness probe; anchors embedded: 19036/20326/38696 | `server/handler/sentinel.go`, `dnssec/trust_anchor.go` |
| **IANA root-anchor CMS** | ML-DSA-44/65/87 (RFC 9882) and the twelve SLH-DSA sets (RFC 9814) verifiable in the detached CMS over `root-anchors.xml` | `internal/cms/algorithms.go` |

Not PQ, by protocol: ODoH HPKE (X25519 per RFC 9230 §9 mandatory ciphers), TLCP/DTLCP (SM suites), AEGIS (RFC 10032 — symmetric AEAD, no quantum claim).  Deliberate gaps (no spec to implement against — see `docs/rfc/guideline.md`): ML-DSA-65/87 for DNSSEC (draft-westerbaan scopes to -44 deliberately), SLH-DSA for DNSSEC (only the MTL-mode draft `draft-fregly`, numbers unassigned), PQ HPKE for ODoH (no RFC).

PQC RFC/I-D landscape (mirrored where referenced): DNSSEC PQ is I-D stage — `draft-westerbaan-dnssec-mldsa` (alg 18, IANA-assigned), `draft-kaizer-dnsop-ml-dsa-mtl-dnssec` (alg 19, assigned 2026-12), `draft-fregly-dnsop-slh-dsa-mtl-dnssec` (unassigned), `draft-sheth-pqc-dnssec-strategy` (strategy taxonomy).  Published PKI/TLS RFCs relevant to the resolver's transports: RFC 9881 (ML-DSA X.509), RFC 9909 (SLH-DSA X.509), RFC 9935 (ML-KEM X.509), RFC 9954 + RFC 10024 (TLS 1.3 PQ/T hybrid groups — X25519MLKEM768 = 0x11EC is the recommended default, what the eTLS and stdlib defaults negotiate), RFC 9882/RFC 9814 (ML-DSA/SLH-DSA in CMS — the root-anchor signature algorithms), RFC 10032 (AEGIS AEAD — the eTLS record cipher, symmetric).

### Defense Mechanisms (per-upstream in `UpstreamServer`)

| Mechanism | Layer | Algorithm |
|-----------|-------|-----------|
| **Hopguard** | UDP upstream | IP TTL fingerprint: auto-learn baseline, reject responses with TTL outside ±2 range; learns from corroborated samples (armed baseline = Validate-gated traffic, identical-repeat, cross-round match) plus the remote-shaped arrival — a sole candidate that took the full round-trip window (>80ms) to arrive feeds the baseline, matching the trust the serving verdict already grants via the RemoteSingleWindow branch (a near-path forgery racing the real answer arrives inside the local window and never meets that branch); the silence-confirm gates and the hopguard-only single-read path stay Verify-gated out (the DNSKEY sub-query poisoning vector); hopguard-only mode runs the spoofguard collect discipline until armed; an armed baseline that rejects EVERY datagram of a round past the retransmit budget surfaces `ErrHopDrift` to the TCP fallback (the query answers over TCP immediately while the histogram re-learns — the TTL-drift anycast shape never burns the whole budget) |
| **Spoofguard** | UDP upstream | Multi-read loop (adaptive window: 150ms single packet, 500ms multi-packet; identical repeats confirm immediately): fast-accept `AN>=2`/`NS>0`/`AD=1`; EDNS responses are candidates (richness tie-break); bare single-answer A/AAAA → collect — a lone response serves directly, ambiguity triggers re-query confirm (≤3 rounds) |
| **Poisonguard** | Recursive | Zone-authority cross-validation on resolved answers; a positive verdict restarts the walk on TCP and `dnssecChain.forceTCP` carries that posture into the DNSSEC sub-queries |
| **Splitguard** | TCP upstream | Random [1,4] payload segmentation (no time jitter) |
| **Capsguard** | All upstream (per-upstream `capsguard`) | `defense.RandomizeCase` flips the case bit of each ASCII letter in the outbound question (draft-vixie-dnsext-dns0x20 §5.1); `ExecuteQuery` discards responses that don't echo the randomized case and retries once unrandomized (§6.4); after `DefaultCapsGuardDowngradeAfter` (8) mismatches an address skips randomisation outright for `DefaultCapsGuardRetryAfter` (10min) — no doubled query, no per-query timing signature. Upstream-echoed record case is folded to lowercase at the resolver exit (`resolver.Query` → `dnsutil.FoldCase`, §5.4); cache-hit responses patch the stored wire back to the client's case (`handler/response.go` `patchQuestionCase`) |

### Protocol Implementation Notes
- **ODoH (RFC 9230)** (`internal/odoh`, `server/protocol/odoh` — the self-contained server Service — config.go / service.go / router.go / query.go / relay.go, mounted by riding.go or bound by standalone.go, `server/transport/odoh`): the server side is **three independent per-transport-family sites** declared in `server.listeners[]` — an `odoh` entry (TLS: a rider mount on a configured DoH listener, or a dedicated standalone TLS listener — riding is EXPLICIT, no port-equality inference), an `odoh` rider on the `http3` listener, and an `odoh` rider on the `http-tlcp` listener — each site carries its own mode (target/relay/dual), endpoint paths, and relay policy, so any family can be enabled, disabled, or configured differently alone (there is no standalone QUIC or TLCP ODoH — those families exist only as riders). The HPKE key identity is **shared by all three families**: `certificate.odoh` (`key_seed`, `key_rotation_period`, `key_rotation_overlap`) mints one key pair / one Rotator, so every transport publishes the same ObliviousDoHConfigs — one logical target. The Service is **fully decoupled from the transports** (dnscrypt-style self-containment): `tls` and `tlcp` never import it — the wiring builds it once and hands each transport a plain `func(http.Handler) http.Handler` (`DOHMiddleware` wraps the DoH handler, `H3Middleware` the DoH3 handler, `TLCPMiddleware` the HTTP-over-TLCP handler); the TLS family without a DoH listener to ride is the odoh package's FIRST-CLASS `Standalone` Listener (`odoh.NewStandalone(port, StandaloneHandler(), tls.ETLSConfigForDOH())` — the `tls` package's `StandaloneHTTPS` mechanics, shared with the JSON API's standalone listener: its own eTLS/ktls/net-http stack, a `protocol.Listener` in the Supervisor's set with the shutdown priority), the key-rotation tick lives in `server/tasks.go`, and the per-family startup logs live in `protocols.go`.  Each family works alone: the TLS family without a DoH listener binds the standalone listener; the QUIC family requires only `http3`; a rider on a listener whose descriptor does not accept it is rejected at validation. key-config and relay endpoints by path, the target endpoint by media type (it may be the DoH path). The three paths are configurable per family through the grouped `paths: {target, relay, configs}` block (defaults `/dns-query`; `/proxy`, the folbricht/routedns `ODOH_PROXY_PATH` reference most self-hosted relays follow — relay stamps advertise the operator's path, so override to match; and `/.well-known/odohconfigs`, the de-facto odoh-go/routedns discovery path — RFC 9230 §5 leaves discovery out of scope).  `paths{}` and `relay{}` are the family's two policy groups — `relay` is the shared RelayPolicy (see the declarative-schema bullet) — and validated per family: relay and configs must differ from the target and from each other, and from the family's own shared-port DoH endpoint, since a shadowing path makes the shadowed endpoint unreachable (the target path is the media-type-dispatched exception and may equal a DoH path); families live on separate HTTP stacks (TLS/QUIC/TLCP record layers), so there are no cross-family path rules. Target: decrypt→`ServeDNS`→encrypt, tagged per family in `RequestMeta.Protocol` (`odoh` / `odoh3` / `odoh-tlcp`). The relay role records itself: an opaque exchange never reaches the middleware chain, so `serveRelay` writes the journal record under the family's own `odoh-relay` / `odoh3-relay` / `odoh-tlcp-relay` label — `ResultRelayed` for an exchange answered back (a forwarded target error status included), `ResultBlocked` for a policy denial (port / target / dial-time address / loop), `ResultRejected` for an envelope error, `ResultError` for a forwarding failure — with no qname and `Rcode` -1 (the journal's `other` rcode bucket; empty-qname records skip the top-N domain list); the recorder is the cache store's `RecordRequest`, installed at wiring (`SetRelayRecorder`). Relay (the `paths.relay` endpoint rebuilds the next hop from a validated `targethost`/`targetpath` — IP or host:port, no userinfo/delimiters — and forwards with a fresh header set, so no client header reaches the target (§4.5); a request naming this relay by its Host as its own target is 508 Loop Detected (authority = host + effective port; the string gate compares client-controlled values, so a self-target by alias name/IP is additionally caught on the RESOLVED dial address against the request's local address — `isRelaySelfTarget`, `TestServeODoHRelayRejectsSelfIP`; and a forwarded request carries no routing parameters, so no chain can close — `TestRelayForwardCannotCloseALoop`); the destination policy defaults to public targets only and is enforced after name resolution at dial time (403 + `Proxy-Status: error="http_request_denied"`; the shared compiled gate (`config.CompiledRelayPolicy`) the DNSCrypt relay also runs — `addresses.allow` opts into loopback/RFC1918 lab nets (and CGN/§10.3, if listed) by listing them, both deny lists shape the default posture but cannot veto an allow entry); target TLS is verified by default (`skip_tls_verify` for private/self-signed targets); the target's status is forwarded unmodified with `Proxy-Status: received-status=N` so a 401 reaches the client, error bodies are dropped, a 2xx without the ODoH media type is 502, forwarded responses carry `Cache-Control: no-cache, no-store`; the loopback demo runs the relay as a SEPARATE instance (`loopback/server-odoh-relay.json`) — a same-host relay→target hop stays possible for alias-form self-targets and is single-hop (the forwarded request drops the routing parameters), never a loop). Upstream client — a self-contained package (`server/transport/odoh`, mirror of the server-side split): `odoh.Client` owns the seal/open + discovery + endpoint/config caches and never imports a record layer; the hops are injected as `odoh.HopBuilder` values (`Config.HopFor` + `ETLSConfig`, built by the wiring from the tls client's exported `ODoHTLSHops`/`ODoHH3Hops` plus the unexported `eTLSClientConfig` method value the wiring reads at line build; `tls→odoh` is the only edge) — `Execute` dispatches eTLS/HTTP-3 by the upstream's protocol, `ExecuteWith` takes the TLCP hop (`tlcp.Client.ODoHClientFor`). The transport is built ONCE per upstream at endpoint build (the single constructor the query path and the warm-up prefetch share — per-query construction used to rebuild a tls.Config + verify closure every query) and rides an `odoh.Hop{NewClient, Invalidate, Retryable}` (aliased from the root `transport.Hop`); each retry attempt re-seals (fresh HPKE nonce per attempt, §6.2) and rebuilds the request — a consumed body cannot be resent — and both the original and final failure travel in the returned error via errors.Join. The target verifies as `server_name` (else its URL hostname), a relay as its own hostname — a relay hop must never inherit the target's `server_name`; a ZJDNS relay's own hop to the target is always TLS. `/.well-known/odohconfigs` discovery cached 24h (served as `application/octet-stream`; odoh-go's draft-era 0xff06 version byte parses as an alias), HTTP 401 → refetch configs and retry once with a fresh seal; key rotation on by default (`certificate.odoh.key_rotation_period` defaults to 24h per the RFC 9230 §5 daily-rotation recommendation, `"off"`/`"0"` disables; `key_rotation_overlap` defaults 24h — an internal/odoh Rotator publishes a fresh keypair per period and keeps each retired one decryptable for the overlap, so clients holding the old blob get answers instead of a 401); optional `relay` URI template `{?targethost,targetpath}` / `{targethost}/{targetpath}` — validated structurally at endpoint build (both variables exactly once, no others, path/query components only, RFC 9230 §4.1; non-conforming templates are rejected); port rides in targethost only when ≠443. The suite is pinned to the RFC 9230 §9 mandatory ciphers (X25519/HKDF-SHA256/AES-128-GCM via circl/hpke); `key_seed` derivation mirrors cloudflare/odoh-go so routedns `key-seed` hex works verbatim. HPKE `Export` is the RFC 9180 §5.3 `LabeledExpand` construction (I2OSP(L,2) length prefix) — circl, cisco/go-hpke and odoh-go all implement it identically (the earlier "no I2OSP suffix" divergence claim was wrong); pinned by `TestODoHGoInterop` and `TestCrossImplementationVectors` (the `testdata/test-vectors.json` odoh-go and odoh-rs ship byte-identically). Sealed client queries pad the plaintext to the next 128-byte boundary via the §6.1 padding field (RFC 8467 block guidance; responses are never plaintext-padded — the EDNS layer owns response padding). Fork `Msg.Data` carries the 2-byte length prefix — rebuild it around bare ODoH plaintexts before `Unpack`. Target answers 401 on unknown key_id, 400 on decrypt/parse, 415 on wrong media type, 405 on non-POST; DNS failures stay inside the encrypted 2xx body. Upstream `address` also takes an ODoH target stamp (0x05 → the target URL) or the relay form `sdns://<ODoH relay>/<ODoH target>` (→ the `relay` template), through `config.resolveStamp` — the same site that gives every stamped upstream its `server_name` without the port. Port sharing: a standalone odoh entry conflicts with any other listener on its port (it lists no demux partners); the riding forms are riders on https/http3/http-tlcp — a riderless HTTP-family port admits no odoh (the port-share matrix pins the star: without HTTPS, no 443 group). `docs/debug/port-share-matrix.sh` starts every subset of HTTPS/HTTPoverTLCP/DNSCrypt/ODoH (+DoH3) on one port and probes all seven paths (30/30 combinations pass; rejection rule: without HTTPS anchoring the group, any two TCP-side listeners conflict).
- **DNS-over-HTTPS JSON API (the `json` rider and the standalone `json` listener)** (`server/protocol/jsonapi` — config.go / service.go / riding.go / router.go / query.go / render.go / standalone.go): Google Public DNS's `/resolve` schema — GET parameters in, a JSON document out (`Status`/`TC`/`RD`/`RA`/`AD`/`CD`/`Question`/`Answer`/`Authority`/`Additional`/`Comment`/`edns_client_subnet`).  `type` is numeric everywhere on the response side (`dns.RRToType` — no type-name mapping is kept); the request parameter accepts a number in [1, 65535] or a case-insensitive mnemonic through the fork's own `StringToType`, both providers' clients send either.  The format has no RFC (RFC 8427 — the fork's `dnsjson` package — is a different, lossless RR encoding and not what `/resolve` clients parse); Cloudflare documents that it follows Google's schema, and the API follows Cloudflare's dispatch contract: `Accept: application/dns-json` is the ONE trigger — on a GET without a `dns` parameter, on the ridden listener's DoH path (default `/dns-query`) and on the rider's optional extra path (`JSONPolicy.Path`, e.g. `/resolve` for Google-style clients; unset by default — a `{ "name": "json" }` mount needs no settings) alike.  A request without the media type passes through to the DoH handler (the DoH path's wire handling; a 404 on an extra path, which is not the DoH handler's endpoint), a wildcard `Accept` is not the signal, `Vary: Accept` rides the endpoint responses both ways (RFC 9111 §4.1), and an RFC 8484 wire GET (a `dns` parameter) is never claimed.  Declared like ODoH: `{ "name": "json" }` (or with `"path": "/resolve"`) in `riders[]` on an `https` / `http3` / `http-tlcp` listener, or a standalone `{ "proto": "json", "port": "…" }` entry — a dedicated eTLS listener (`tls.StandaloneHTTPS`, the mechanics ODoH's `Standalone` shares) whose `path` is the API path (default `DefaultJSONPath` = `DefaultQueryPath`, `/dns-query`); the standalone site may serve beside the TLS-family rider mount (no shared identity, so none of ODoH's single-site exclusivity), and the QUIC and TLCP families exist only as riders.  Wired like the ODoH service: built once from the listeners table (`jsonAPIConfig`), registered in the rider registry, one middleware per family wrapping the DoH / DoH3 / HTTP-over-TLCP handler — the transports never see it (the TLCP family reads the SNI client-name credential through `tlcp.ServerName`, the exported reader of the conn `StashConn` parks; DoH, DoH3 and the standalone listener read `r.TLS`).  Parameters: `name` (required — the fork's `IsName` syntax check, 400 otherwise), `type` (default A; an unknown number rides an RFC 3597 question via `SetQuestionAny`), `cd` / `do` (empty / `0` / `false` / `1` / `true` — Cloudflare's vocabulary, anything else 400), `edns_client_subnet` (IP/prefix, or a bare address as the host route (/32, /128 — dns.google's live behaviour), → the ECS option the EDNS middleware validates and clamps; `0.0.0.0/0` is Google's privacy form), `ct` (`application/dns-message` → the bare wire with the DoH GET headers; `application/x-javascript` and everything else → JSON), `random_padding` (ignored — it sizes the request); duplicate parameters keep the first value.  The built query is one IN question with RD set, the AD-understanding bit set (RFC 6840 §5.7 — the document always reports the validation result, Google and Cloudflare do the same, while DNSSEC records still ride only with `do=1`), EDNS(0) at the standard buffer size, CD/DO per the parameters, and resolves through the normal chain (ACL, zone rules, cache, defense — the Special layer answers `localhost` without an upstream); the response is rendered with RD/CD from the request (the API's contract) and the rest from the response — a pre-packed cache hit (Data set, sections unparsed) is unpacked for rendering and keeps the AD bit the pre-packed builder gated (RFC 6840 §5.8).  `Comment` carries the EDE options (RFC 8914 — Cloudflare's "list of EDE messages"; a registered code with no per-query ExtraText falls back to the `internal/ede` registry Desc — the centrally managed explanation copy), `data` is the RR's presentation form (the fork's `String()` minus its `name\tTTL\tclass\ttype\t` header: a TXT keeps its quotes, an RFC 3597 generic renders `\# len hex`), empty sections are omitted, a DNS failure stays inside a 200 body (`Status` 2/3), and an API-level failure is Cloudflare's `{"error": …}` under `application/dns-json` (400 / 500; a wrong method or a missing Accept is not an API error — it passes through).  Headers: `Cache-Control` is RFC 8484 §5.1 via `dnsutil.DOHCacheControl`, `private,`-prefixed when the response's ECS scope is non-zero (RFC 7871 §7.3 — a shared cache may reuse the answer inside the scope only, and an HTTP cache cannot tell who asks); `Access-Control-Allow-Origin: *` on every API response (the format exists for browser `fetch`, which reads a cross-origin response only with it — the RFC 8484 endpoint sets no CORS headers).  Stats: the sites carry their own journal labels `json` / `json3` / `json-tlcp` (`config.ProtoJSON*` — the odoh trio's precedent; only `json` is a descriptor, the standalone listener's name), each its own protocol bucket in `zjdns.stats`.  Validation (`config/json_policy.go` + `config/validate_json.go`): an extra path must differ from the odoh rider's path-claimed endpoints (relay / configs) on the same listener — the odoh target path is media-type dispatched and an extra path equal to the ridden listener's own path is simply the same endpoint; a `json` mount or standalone `json` entry carrying `mode` / `paths` / `relay`, or another rider carrying `path`, is rejected instead of ignored.  Startup log per site: `TLS: JSON API served on the DoH listener (port 443, path /dns-query)`, `TLCP: JSON API served on the DoH-TLCP listener (…)`, `TLS: JSON API served on a standalone listener (…)`.  Upstream (`upstreams[].proto: "json"` / `"json3"` / `"json-tlcp"` — the odoh trio's mirror): the JSON API client — an https URL (e.g. `https://dns.google/resolve` or a Cloudflare-style `/dns-query`; the address URL's path is the endpoint).  `json` rides the same eTLS HTTPS stack as `https` (`dohEndpointFor` + pooled client + proxy + `tls_fingerprint` + pins + the shared retry/eviction helper `doHTTPSWithRetry`), `json3` the ExecuteHTTP3 cached-transport 0-RTT stack (the shared `doH3WithRetry` lifecycle), `json-tlcp` the tlcp client's cached HTTP stack (`ExecuteJSONTLCP`); the GET + envelope + document decode is ONE implementation in `internal/dnsutil` (`ExecuteJSONAPIRequest`, the media type injected from `config.MimeTypeDNSJSON`): GET with `Accept: application/dns-json`, parameters from the outbound query (`name`, the numeric `type`, `cd`/`do` when set, `edns_client_subnet` from the outbound ECS option), the document decoded back into a `*dns.Msg` (`Status` → Rcode, flags, the query's ID restored; each presentation-format record parsed by the fork's own `dns.New` — an RFC 3597 generic round-trips; an `Age` header reduces TTLs; a DNS failure is a response, not an error; non-200, a foreign media type or an unparsable record fail the exchange).  Provider quirks, pinned against the live services (Google + Cloudflare through a SOCKS proxy, DNSSEC AD=true end to end): Google renders RRSIG's TypeCovered lowercase (`a 13 2 …`) and TXT/SPF data as raw unquoted text (one character-string — the RR is built directly, never split on spaces); Cloudflare renders names without the trailing dot (question names are FQDN-normalized for the boundary check) and the root owner as `""`; every RFC 1035 escape (`\000` in an NSEC next-domain) is decoded to raw octets before `dns.New`, which keeps escapes literally and would otherwise sign a different wire.
- **TLS ClientHello profiles** (`upstreams[].tls_fingerprint`, `server/transport/tls/fingerprint.go`): the default `all` offers every secure suite, curve and extension eTLS implements — whatever an upstream speaks, the handshake reaches it — at the price of a ClientHello nothing else on the wire sends (SM4 and AEGIS in one hello).  `firefox`/`chrome`/`edge`/`safari` send that browser's current ClientHello as tlsfinger records it: cipher list, extension order, GREASE and the `Behaviour` behind them (Chrome and Edge shuffle extensions as the browsers do and pick their AES or ChaCha20 variant by the CPU) — the RFC 8998 and AEGIS suites stay off, certificate compression stays on; `go` is eTLS's default, the standard library's hello.  Identity, pins, the session cache and KTLS are stamped on top and must not move a byte of the profile (`TestFingerprintBrowserMatchesPreset`); the presets are package-level values, always cloned.  Only the eTLS lines (DoT, DoH, JSON, ODoH) — DoQ/DoH3 ride stdlib `crypto/tls`.  Server side, `ShuffleExtensions` randomises the ServerHello extension order per handshake (RFC 8446 §4.2).  The handshake log reads the peer: server side `ja3=` is the client's ClientHello in JA3 string form (`dnsutil.JA3` — GREASE dropped, version = greatest offered), verified against tlsfinger's own Firefox string (`TestClientHelloJA3MatchesPreset`); client side `profile=` is what this side sent under — eTLS does not expose the upstream's ServerHello extension list.  0-RTT lives on the QUIC lines only (`DialEarly`, both the direct and the proxied dial): `net/http` must see the ALPN before it writes a request, so DoH over HTTP/2 cannot send early data, and `http.Server` reads nothing before the handshake completes, so the TLS listeners gain nothing from `AllowEarlyData`.
- **Shared-port demux** (`internal/demux`): TCP TLS vs TLCP by record-header version byte (`0x03`/`0x01`, 10s sniff deadline per conn); UDP detection order is deliberately conservative — plain-DNS query shape first, then QUIC (first byte ≥ 0xC0 AND length ≥ 1200, RFC 9000 §14), then DTLS (`0x14–0x18` + version `0xFEFD`/`0xFEFC`/`0xFEFB`), DTLCP (`0x0101`), DNSCrypt fallback. Per-client protocol result cached (`peerProto`, 65536 cap); per-client conns reaped inline after 60s idle
- **DTLS idle timeout** (RFC 8094 §3.3): an idle DTLS session is torn down with a FATAL close_notify — `dtlsFatalIdleAlert` calls the build-time-patched `(*dtls.Conn).Notify(ctx, alert.Fatal, alert.CloseNotify)` (`third_party/patches/dtls/0001`, pinned by `TestDTLSPatchExportsNotify`) before `Close()` destroys the state; a session ended another way (peer gone, shutdown) merely sends one datagram nobody reads.
- **DTLCP gotlcp workarounds** (`gitee.com/Trisia/gotlcp`): the library's `Listen/Dial("udp",...)` routes through `net.Listen/net.Dial`, which cannot serve connected-UDP semantics — server uses `net.ListenUDP` + `acceptDTLCP()` feeding the pre-read ClientHello, client uses `net.ListenPacket` + `HandshakeContext`. Only one DTLCP connection at a time (shared `*net.UDPConn`). Listener `Close()` collects conns under the lock, unlocks, THEN closes (the conn wrapper takes the same mutex). Two upstream defects are build-time patches (`third_party/patches/gotlcp/`, pinned by `server/protocol/tlcp/dtlcp_patch_test.go`): the client's cookie-carrying ClientHello goes out at once after HelloVerifyRequest (upstream waits one retransmit interval, 1 s), and `Close` sends close_notify before closing its socket (upstream closed it first, so the alert never left)
- **DNSCrypt PQ wire formats**: classical query `<client-magic 8><client-pk 32><nonce/2 12><encrypted>`; PQ initial `<client-magic 8><xwing-ct 1120><nonce/2 12><encrypted>`; PQ resumed `<PQResumeMagic 8><ticket-len 2><ticket N><nonce/2 12><encrypted>`; response `<resolver-magic 8><nonce 24><encrypted>` (+ 2-byte control prefix after decryption for PQ). Classical cert 124 B, PQ cert 1320 B; PQ ClientMagic = first 8 B of SHA-256(pq_pk) flipped to avoid QUIC/PQResumeMagic collision. Certificates: `Serial` = cert `ts_start` (window start) so a higher serial signals rotation per §5.5 (the reference impl's constant 1 disabled that signal). The PQ X-Wing keypair derives from `SHA-256("DNSCrypt-PQ-seed-v2" || provider_signing_seed || ts_start)` — independent of the classical X25519 secret so a classical break does not collapse the hybrid (GHSA-9fq2-m73w-c83w finding 2; intentionally diverges from the reference server's `... || resolver_sk` convenience derivation — the draft mandates no seed source), deterministic per (identity, window) so restarts reproduce persisted certificates without state-format changes. Tickets: XChacha20-Poly1305 under an independent crypto-random ticket key (TK) — TK rotates on the cert-renewal cadence (8h), the ring holds current+previous only and superseded generations are dropped (§11.7 erase-at-rotation; restart rotates implicitly), ticket-key-id = first 4 bytes of SHA-256(TK) (no longer the constant 1); 86 B plaintext = resume-secret(32)+es-version(2)+client-magic(8)+serial(4)+ts-end(4)+expiry(4)+profile-ext-hash(32) A certificate whose `<protocol-minor-version>` is not `0x00 0x00` is rejected (`ErrCertMinorVersion`): the draft defines no other value and the field precedes the signature.
- **DNSCrypt TCP = one transaction per connection** (draft-denis-dprive-dnscrypt §5.4.4, draft-11 "prohibits multiple transactions"): server reads ONE length-prefixed frame (relay / cert handshake / decrypt), answers, then half-closes with a ≤2s drain (the shared-port demux path skips the half-close — `bufferedConn` — the drain deadline bounds it); client dials per query, no pooling; the relay branch shares the UDP validation/forwarding core
- **Mutual TLS** (`certificate.tls/tlcp.client_ca_file` inbound, `upstreams[].client_cert` outbound): a configured client CA bundle arms `RequireAndVerifyClientCert` on every TLS-family listener and the standalone JSON/ODoH sites (`ETLSConfigForDOH` clones carry it — arming happens BEFORE the per-listener `tlsConfig` clone so every config the server holds carries the gate, `TestMTLSArmedOnEveryServerConfig`); the verified identity maps onto the client-name credential (SAN `{name}.{domain}`, CN fallback) with precedence cert > path > SNI, and resumption re-verifies the chain carried in the ticket (eTLS fork) or restored from it (stdlib).  The armed QUIC listeners refuse 0-RTT outright (`Server.inboundQUICConfig`/`inboundH3QUICConfig` → `Allow0RTT = false`, RFC 9846/8446 §E.5: early data rides the ClientHello, ahead of the certificate flight, and a replayed ciphertext is indistinguishable from the owner's) and wait for `conn.HandshakeComplete()` before serving any stream, bounded by `DefaultTLSHandshakeTimeout` so replay floods cannot hold the admission slots.  Outbound, `client_cert` loads once per upstream (`clientCertPair`, failed-load warns once and continues without — the handshake fails closed when the upstream demands an identity) and rides every TLS-family line plus the JSON/ODoH clients.  GB/T 38636 §6.4.5.5/§6.4.5.7/§6.4.5.9 is the TLCP dual-certificate form; `validateClientCert` ties the field set to the protocol family (the other family's fields are a config error, never a silent drop).
- **Reverse proxies / client names**: `server.trusted_proxies` gates header extraction (CF-Connecting-IP > True-Client-IP > X-Real-IP > X-Forwarded-For right-to-left past trusted hops; peer outside the list = headers never trusted). Client names `[a-z0-9][a-z0-9-]{0,62}` via `{endpoint}/{name}` path or `{name}.{domain}` SNI; a non-IP ACL entry is a client name (allow-wins exemption model); self-signed certs carry a `*.{domain}` wildcard SAN
- **Connection pools** (`server/transport/pool`): `ConnPool` (TCP/DoT), `UDPPool` and `QUIC` embed one generic `poolCore` (DNSCrypt TCP is per-query since draft §5.4.4 — no raw-frame pool remains) — per-key sets, dial accounting, dead filtering, LRU/global-cap eviction, reap and shutdown live there once; a pool supplies only its dial wrapper, log identity and selection rule (first non-full / round-robin). `UDPConn` and `RawConn` demultiplex responses by a fixed-size `MatchKey` (`IDKey` — 2-byte message ID; `BytesKey` — DNSCrypt client-nonce prefix), never a string, so deriving a key from a datagram allocates nothing. Per-key `maxConns=8`, per-conn `maxPipe=16`, global `maxTotal=512`; dial-time eviction (dead → idle-LRU → any-LRU, closes outside the lock); a key with every dial slot in flight parks further acquires until a dial finishes — a success is reused, the last failure fails the parked queries with the dial error (never a per-query re-dial), a shutdown wakes them with `ErrPoolShutdown`; `ErrNoAvailableSocket` only means the caller's context ended while parked; idle recycle UDP 30 s / stream 60 s; pool key `addr|proxy` (SOCKS5 handshakes paid once per socket). **Every upstream transport dials through `server.proxy` SOCKS5**: plain UDP/TCP, DoT, QUIC/DoQ, DoH, DoH3, DTLS, TLCP, DTLCP, DNSCrypt (UDP/TCP — the anonymized-relay hop included: the dial address is the relay, so `relay` + `proxy` compose), and all three ODoH families (via the hop builders); pinned by `internal/testsocks5`-based tests (in-process SOCKS5 rig: TCP CONNECT + UDP ASSOCIATE with hit counters, one upstream socket per associate because QUIC requires a stable source address). Server-side caps derive from `DefaultServerGoroutineLimit` (256).  Plain TCP classifies each pool key's connection reuse (`plain.Client.tcpReuse`, RFC 7766 §6.1.1 leaves the policy to the server): an unclassified key gets a fresh connection per query and the connection that answered sends a neutral background probe (a second query, `. NS`) — answered means the pooled path from then on, ignored (the Cloudflare authoritative fleet keeps the connection open and never answers) means a fresh connection per query; the probe delays no client query.  Consecutive pooled-exchange failures (excluding caller cancellation) strike the key, and `DefaultTCPReuseDowngradeAfter` (3) strikes downgrade `reuseOK` back to `reuseUnknown` so the next fresh answer re-probes — a server whose behaviour changed stops costing every query a pooled stall

## Conventions

### Naming
- PascalCase exported, camelCase unexported. Acronyms all-caps (`DNS`, `TLS`, `QUIC`) except as first word (`dnssecStatus`). `ODoH` (the RFC 9230 spelling) in identifiers.
- `Default` prefix for value constants. `ErrXxx` for sentinel errors. Constructors: `New`/`NewXxx`. No `Get` prefix. Bool: `IsXxx`/`HasXxx` (or a predicate-shaped word such as `KeepsToOnFailure`).
- Avoid stutter: `cache.Entry` not `cache.CacheEntry`.
- Config JSON keys are `snake_case`, arrays are plural (`listeners`, `upstreams`, `rulesets`) and protocol fields are `proto` — with one exception carried verbatim from its RFC (`infourl`, RFC 9606).  A renamed key gets NO compatibility shim: strict decoding rejects it as an unknown field.

### Performance
- `log.NowUnix()` instead of `time.Now()` on hot paths (zero-alloc).
- `strings.Builder` over `fmt.Sprintf`; `strconv.Itoa` over `fmt.Sprint`; sub-slicing over `strings.TrimSuffix`.
- `slices.SortStableFunc` over `sort.SliceStable`; `strings.EqualFold` over `strings.ToLower`.
- Hoist allocations out of loops. Pre-parse strings to uint16 at load time.

### File Organization
- One file per concern, split at ~500 lines. Declaration order: `type → const → var → func`.
- `New*` constructors immediately follow their type. All magic numbers as named constants in `config/defaults*.go`.

### Constructors & Interfaces
- Return concrete types, accept interfaces. Group >5 params into config structs.
- Two-phase init for circular deps (`New()` then `SetXxx()`). `sync.Once` for singleton constructors.
- Define interfaces in the consumer package, not the producer.

### Concurrency
- Pointer receivers for structs with mutex/atomic fields.
- `sync.Pool.Put()` zeroes state — never read after Put.
- Every goroutine gets a context. Use `errgroup` for shared lifecycle.

### Anti-patterns
- No rate limiting or per-IP connection limits. No `Get`/`Mgr`/`Manager`/`Handler` prefixes.
- No Hungarian notation, no `snake_case`/`UPPER_SNAKE_CASE`. Use `any` not `interface{}`.
- No `server/` sub-package importing `server/` parent (except `handler/middleware → handler`).
- No domain↔domain imports (except `edns→config`).
- No `internal/`→domain imports (except `internal/latency→config`).

### Gotchas
- **EDE emission sites are registry-managed**: a new RFC 8914 EDE info code emitted anywhere (middleware `qctx.EDE`, resolver `QueryResult.DNSSECEDE`/`dnssec.ErrorToEDE`, listener OPTs) is registered by ONE act — an entry in `internal/ede`'s `Emissions` table (name, code, description). `config/resinfo.go` derives the RFC 9606 `exterr` advertisement from the registry, and `internal/ede/registry_test.go` AST-scans production sources so both drift directions fail tests (emitted-but-unregistered; registered-but-never-emitted). Private-use marks get their canonical constant in `internal/ede` (`edns.EDEZJDNSFallback`/`dnssec.EDEZJDNSValidationLimit` alias it). Codes routed through variable indirection (`InfoCode: someVar`) escape the scan — emit through an identifier.
- **A walk-side EDE verdict travels as a PAIR**: `chain.lastEDECode` set without `chain.lastSigner` never reaches the client — `handleRecursiveQuery`'s failure capture requires BOTH non-empty (the RFC 6840 §3.1 bad-cache identity). Every new `lastEDECode` site must set the signer (and key tag when a key exists) in the same branch, or the verdict degrades to the network-error EDE 23 default. Prefer `dnssec.ErrorToEDE(err)` over hand-written codes wherever an error is in hand (found 2026-12: five sites hardcoded DNSBogus/RRSIGsMissing with the precise error available; live cross-check against 1.1.1.1's EDE 9 for dnssec-failed.org).

## Key Types

| Type | Package | Notes |
|------|---------|-------|
| `ServerConfig` | `config` | Top-level config; owns `Listeners`, `CertificateSettings`, `Features` |
| `UpstreamServer` | `config` | Per-upstream: `Address`, `Protocol` (JSON key `proto`), `ServerName`, `SkipCache`, `DNSSECEnforce` (`*bool`, JSON `dnssec_enforce`; nil takes the protocol default — recursive fails closed, forwarding serves unvalidated; `EnforcesDNSSEC` is the one reader), `Match`, `Proxy`, `Relay` (the relay hop — ODoH URI template or the anonymized DNSCrypt relay address/stamp, one field both protocols), `Defense []string` (ordered middleware pipeline; `HasDefense`), `MQType` (RFC 10029 bundle list), `TLSFingerprint` (JSON `tls_fingerprint` — the upstream ClientHello profile: `all` default, `firefox`/`chrome`/`edge`/`safari` browser presets from tlsfinger, `go`; `TLSFingerprintPolicy`), `CertHashes` (stamp certificate pins, draft-denis-dns-stamps §6.2.1) |
| `RelayPolicy` / `RelayPort` | `config` | The ONE shared relay forwarding policy (`relay{}` block on both riders and standalone odoh entries), ACL vocabulary and ACL allow-wins semantics in two blocks: `ports: {allow, deny}` + `addresses: {allow, deny}`; port entries are `RelayPort` (JSON number or `"lo-hi"` inclusive range, 1-65535), address entries are CIDR/IP; an explicit allow entry admits its targets outright (CGN/§10.3 included), deny shapes the DEFAULT posture, and the default posture itself stays fail-closed (public unicast + §10.3/private rejections + 443 only — the compiled `portAllow` holds explicit entries only, the default 443 lives in `posture` so `deny: [443]` still refuses it); `RelayPolicy.Compile()` materialises the hot-path `CompiledRelayPolicy` (`CheckAddress`/`PortAllowed`) both relay roles consume — dnscrypt's `relayConfig.policy` and odoh's `familyState.relayTargets` hold it |
| `ListenerConfig` | `config` | One inbound listener: `Proto`/`Port`/`Path`/`Riders []RiderMount`/`Relay *RelayPolicy`; the standalone odoh entry flattens `ODoHPolicy` (mode + `Paths *ODoHPaths {target, relay, configs}` + `Relay *RelayPolicy`; the HPKE identity lives in `certificate.odoh`); the standalone `json` entry's `Path` is the JSON API path (default `/dns-query` — `DefaultJSONPath` = `DefaultQueryPath`) |
| `StandaloneHTTPS` | `server/protocol/tls` | A dedicated eTLS listener serving one injected `http.Handler` — the standalone form of a service that otherwise rides the DoH handler: `odoh.Standalone` aliases it (`odoh.NewStandalone`), the JSON API's standalone `json` listener is built from it (`NewStandaloneHTTPS(name, label, port, handler, tlsSrv.ETLSConfigForDOH())`) |
| `ProtocolDescriptor` | `config` | THE single protocol vocabulary (19 transports / 13 listeners): sockets, secure class, `Shares` demux groups (HTTPS-anchored TCP 443 star), `Incompatible`, `AcceptsRiders`, `CertID`, `DDRAlpn`, `Owner`; `IsSecureProtocol` reads it |
| `Store` | `cache` | Interface: Get/Set/RecordRequest (→ `internal/stats.Journal`)/FlushDB/Stats/Close; `FlushDB(target)` reports the count it dropped — the `.clear` answers |
| `Journal` / `RequestRecord` | `internal/stats` | Query statistics: pooled records, lock-free combo-indexed counters, sharded per-RCODE top-N journal; the Stats middleware derives a record's DNSSEC class (secure / bogus = validation-verdict EDE / insecure = no verdict); protocol buckets cover the transport labels and the rider labels (`odoh`/`odoh3`/`odoh-tlcp` target, `odoh-relay`/`odoh3-relay`/`odoh-tlcp-relay` relay, `dnscrypt-relay`/`dnscrypt-tcp-relay`, `json`/`json3`/`json-tlcp`), result classes include `relayed` for opaque relay exchanges (no qname, `Rcode` -1 → `other`) |
| `Entry` | `cache` | Cached DNS response: Answer/Authority/Additional ([]dns.RR), Timestamp, TTL |
| `Server` | `server` | Core lifecycle, wiring, background tasks |
| `QueryContext` | `server/handler` | Mutable struct carrying all request state through the middleware chain |
| `QueryHandler` | `server/handler` | Interface: `ServeDNS(ctx, qctx) error` |
| `Wrapper` | `server/handler` | Interface: `Wrap(next QueryHandler) QueryHandler` |
| `Resolver` | `server/resolver` | Upstream + recursive resolution; constructed via `New(Config)` |
| `Recursive` | `server/resolver` | Built-in recursive walk with DNSSEC validation; in-memory delegation cache (LRU) for zone-cut skipping |
| `Stack` | `server/transport` | Outbound facade: registry-built line map, SOCKS5 dialer cache, middleware-composed lines (`NewStack` + `middleware.ComposeStack`); `Line`/`WrapLine` composition hooks |
| `Transport` | `server/transport` | Interface: `Exchange(ctx, *Query) (*Response, error)` — the 16 network line impls registered in `registry.go` (`recursive` upstreams are resolver-dispatched, no line) |
| `CapsGuard` / `Fallback` | `server/transport/middleware` | 0x20 defense middleware; cross-line fallback middleware (per-line `FallbackSpec` table) |
| `Dialer` | `server/proxy` | Outbound dial interface (`DialContext`/`DialUDP`/`ListenPacket`/`Closer`); `socks5.Dialer` is the implementation |
| `Conn` / `ConnPool` | `server/transport/pool` | RFC 7766 pipelined TCP/DoT connection pool |
| `Listener` | `server/protocol` | Interface: `Name`/`Start(ctx)`/`Shutdown(ctx)`; `Supervisor` owns start order + explicit shutdown priority |
| `Detector` | `server/defense` | DNS poison detection; `Verdict` type (Clean/Poisoned/Uncertain) |
| `Engine` | `ruleset` | CIDR + domain tag matching; CIDR uses binary radix trie O(128) |
| `Map[K, V]` | `internal/lrumap` | Generic concurrent-safe bounded LRU map — replaces all manual map+mutex+eviction patterns |
| `Store` / `Namespace` | `internal/statestore` | Unified multi-namespace state file: one spillfile + one async writer shared by all modules; `Namespace` prefixes/strips keys, per-ns Warm/Entries/Clear |
| `DTLSSessionStore` | `internal/lrumap` | DTLS session store backed by LRU map |
| `Message` / `Buffer` | `internal/pool` | sync.Pool allocators for DNS messages (alias `msgpool` where it would collide with the transport pool) |
| `Emissions` | `internal/ede` | Registry of every RFC 8914 EDE info code ZJDNS emits (name, code, description); the RFC 9606 `exterr` advertisement derives from it, and `registry_test.go` AST-scans production sources to pin the set |
| `DNSStamp` | `internal/stamp` | sdns:// stamp parser/encoder (8 protocol types); `ParseRelayTarget` decodes the relay form `sdns://<relay>/<target>`; `Hostname()` is the provider name minus its port — the only form a certificate verifies as; `UpstreamAddr()` derives the dial address / URL for every protocol (the one site the config loader and the CLI decoder share); `Addresses()` lists the IPs the provider name is pinned to |
| `Cache` | `internal/hostresolve` | Upstream-dial resolution cache (TTL LRU + singleflight); `Pin(host, ips)` binds a name permanently — stamped upstreams' provider names never reach the system resolver; stamps sharing a provider name pool their addresses (a later `Pin` merges, first-pinned order kept) |
| `AcceptStreak` | `internal/dnsutil` | Every accept loop's log discipline: temporary error → Debug, other error → Warn once per failure streak (`Failure`), `Success` re-arms; the receive loops use the same package's `ReadRetry` (transient: Debug + bounded pause) and `ReadStop` (the error that ends a loop Warns, a closed socket stays Debug) |
| `StoreIfCacheable` | `server/resolver` | THE cache-write funnel (`cache_store.go`): cacheability gates, RFC 7871 §7.3 echo MUST, RFC 4035 §5.3.3 TTL cap, RFC 8198 negative / wildcard indexes |
| `SupportedAlgorithms` | `server/resolver/dnssec` | The validator's own RFC 6975 lists (DAU/DHU/N3U), derived from its verification predicates |
| `ValidationEDE` | `server/resolver/dnssec` | The closed set of DNSSEC-verdict EDE codes (`ErrorToEDE`'s output minus the validation-limit code); the stats journal calls bogus only these — a lame delegation's EDE 22 or an upstream's own EDE is a reachability failure |
| `AnchorTracker` | `server/resolver/dnssec` | RFC 5011 managed trust anchor store (§4 state machine, §2.2 add hold-down, §2.1 self-signature revocation, §2.3 refresh cadence); fed by `ObserveRootDNSKEY` at the three validated-root-DNSKEY sites; persists through the `trustanchor` state file namespace; `CryptoValidator.trustedRootKeys` reads it for `MatchingRootKeys`/`HasTrustAnchors` |
| `VerifyCertPins` | `server/transport` | Stamp certificate-hash pin check shared by every TLS stack's `VerifyConnection` |
| `VerifyDetached` / `Options` | `internal/cms` | Verify-only CMS signed-data (RFC 5652 §5) and its SM2 profile (GB/T 35275-2026 §8) over externally supplied content: DER only, every SignerInfo's signature verified before its attributes are trusted, the signer chained to `Options.Roots` — or, for an SM2 signer, to `Options.SM2Roots` through gmsm `smx509` — at its authenticated signing time; the algorithm tables and each family's identifier rules live in `algorithms.go`, the SM2 side in `sm2.go` |

Protocol implementation notes (wire formats, library workarounds) live in the sections above.

## Logging

All logs use `zjdns/internal/log` (package-level `Default` logger). Default level: `info`.

**Call-site performance contract:** bare `log.Debugf` is worry-free anywhere (~20ns / 3 small allocs when filtered — cheaper than stdlib slog; pinned by `BenchmarkDebugfFiltered`). ONLY per-query hot loops (middleware chain, protocol listeners) wrap with `if log.IsDebug()` — 1.6ns / 0 allocs (`BenchmarkDebugfGated`).

**Component filtering:** `log_level` supports `"level:comp1,comp2"` syntax (e.g. `"debug:UPSTREAM,RECURSION"`).  A line belongs to a component only when its leading token is a canonical prefix; every other line — no prefix, or a first word that merely ends in a colon (`config file loaded: ...`) — passes any filter.  The prefix is read from the RENDERED message, so dynamic-prefix calls (`log.Debugf("%s: stream read ...", prefix, ...)`) filter by their argument's value.

**canonical prefixes:** `TLS`, `CACHE`, `UPSTREAM`, `SERVER`, `EDNS`, `RECURSION`, `SECURITY`, `TCPPOOL`, `LATENCY`, `CONFIG`, `ZONE`, `PLAIN`, `PPROF`, `QUERY`, `RESULT`, `SIGNAL`, `PANIC`, `DNSCRYPT`, `TLCP`, `RULESET`, `DNS64`, `RESPONSE`, `ANY`, `IPDETECT`, `UDPPOOL`, `DOH`, `RESOLVER`, `MQTYPE`, `SHARED`, `STATE` (30 total — the set lives in `log.CanonicalPrefixes`; `STATE` is the unified state file's own writer, which serves every namespace and so belongs to none of them).

Prefix matches logical component, not Go package. `HIJACK:`/`DNSSEC:` → `SECURITY:`. `DOT:`/`DOQ:`/`DTLS:`/`ODoH:` → `TLS:`. `DTLCP:` → `TLCP:`. `UDP:`/`TCP:` → `PLAIN:`. Hot-path logs are `Debug` only.

**One line per record:** the sanitizer flattens embedded newlines, so no format promises a multi-line layout — a stack or a message dump travels `%q`-escaped on the same line.

**Retrying loops:** a loop that keeps retrying must not print a Warn per retry.  Every accept loop goes through `zdnsutil.AcceptStreak` (temporary error → Debug, any other → Warn once per failure streak, `Success` re-arms), and every datagram receive loop through `zdnsutil.ReadRetry` (a transient error is Debug plus a bounded pause — it can neither spin the shard silently nor end it) and `zdnsutil.ReadStop` (once, because the loop returns); a per-item failure inside one batch aggregates into one line with a count.  A Warn that can recur per key is sampled (`n%DefaultECSMismatchWarnEvery`) or once-per-key (`sync.Map` LoadOrStore).

**Color:** ANSI colors are emitted only when the output is a character device and `NO_COLOR` is unset; a redirected stdout (service manager, log file) gets plain text.

## Key Docs

| Doc | Content |
|-----|---------|
| [docs/README.md](docs/README.md) | **Doc index** — navigation tree, load-test doc boundaries, conventions (read this first for new files) |
| [docs/flowcharts.md](docs/flowcharts.md) | Mermaid flowcharts of core features/protocols |
| [AUDIT.md](AUDIT.md) | Audit playbook — dimensions, gates, root-cause patterns (lessons from every round backfilled in place) |
| [docs/debug/debug.md](docs/debug/debug.md) | Debug config, test domains, TLCP/DTLCP E2E tests, dual-end load-test acceptance criteria |
| [docs/debug/pprof-dual.sh](docs/debug/pprof-dual.sh) | Dual-end load-test & pprof capture script (leak re-check after audit fixes) |
| [docs/benchmark/benchmark.md](docs/benchmark/benchmark.md) | Benchmark & E2E test guide (dnsperf, DNSCrypt, defense) |
| [docs/benchmark/loadtest.md](docs/benchmark/loadtest.md) | All-protocol load-test methodology (benchclient direct single-end, pprof dual-end capture, bottleneck analysis) |
| [docs/benchmark/benchmark-baseline.txt](docs/benchmark/benchmark-baseline.txt) | `go test -bench` baseline (`-benchmem`, refreshed via the AGENTS.md command) |
| [docs/benchmark/loadtest-baseline.txt](docs/benchmark/loadtest-baseline.txt) | benchclient all-protocol QPS/latency baseline (12 protocols, updated each round) |
| Fuzz targets | 8 parser targets: `FuzzParse` (`internal/stamp`), `FuzzCertificateUnmarshal` (`internal/dnscryptcrypto`), `FuzzOpen` (`internal/spillfile`), `FuzzParseMessage` / `FuzzParsePlaintext` / `FuzzParseConfigs` (`internal/odoh`), `FuzzSkipWireName` / `FuzzDecompress` (`internal/dnsutil`) — a recorded failing input stays under `testdata/fuzz/<Name>/` as a regression seed that plain `go test` replays (`FuzzParse`, `FuzzCertificateUnmarshal` and `FuzzParseConfigs` do today); live run: `go test -run '^$' -fuzz '^<Name>$' -fuzztime 60s ./<pkg>/`. Plus one defense property target, `FuzzRandomizeCase` (`server/defense`, no seed corpus) |
| [docs/poc/README.md](docs/poc/README.md) | Defense-mechanism proof-of-concept programs (hopguard/spoofguard/splitguard/poisonguard/capsguard) |
| [docs/rfc/](docs/rfc/) | Mirrored RFCs/drafts and national/industry standards |
| [docs/rfc/guideline.md](docs/rfc/guideline.md) | RFC digest — key constants, protocol flows, compliance status per RFC |
