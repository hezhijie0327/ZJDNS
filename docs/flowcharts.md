# Flowcharts

> This file was checked line-by-line against the code (2026-08); every implementation detail described in the flowcharts (constants, branches, gate conditions) is traceable to source.
> Convention: the `Zone`/`DNS64` middleware are conditionally mounted (on the chain only when rules/config exist).

## Table of Contents

- [Overall Architecture](#overall-architecture)
- [Service Lifecycle](#service-lifecycle)
- [Cache Persistence](#cache-persistence)
- [Middleware Pipeline](#middleware-pipeline)
- [MQTYPE (RFC 10029)](#mqtype-rfc-10029)
- [Cache Lookup Flow](#cache-lookup-flow)
- [Recursive Resolution Flow](#recursive-resolution-flow)
- [Fallback Upstream Deferred Adoption](#fallback-upstream-deferred-adoption)
- [DNSSEC Validation Chain](#dnssec-validation-chain)
- [EDNS Processing Flow](#edns-processing-flow)
- [DNS Poison Detection (Defense Mechanisms)](#dns-poison-detection-defense-mechanisms)
- [TC→TCP Automatic Fallback](#tctcp-automatic-fallback)
- [Zone Rule Evaluation](#zone-rule-evaluation)
- [ACL Access Control](#acl-access-control)
- [Singleflight Query Deduplication](#singleflight-query-deduplication)
- [DNS64 Synthesis](#dns64-synthesis)
- [Ruleset Engine](#ruleset-engine)
- [Latency Probing](#latency-probing)
- [Connection Pooling and Protocol Negotiation](#connection-pooling-and-protocol-negotiation)
- [SOCKS5 Proxy Path](#socks5-proxy-path)
- [Shared-Port Protocol Multiplexing (demux)](#shared-port-protocol-multiplexing-demux)
- [Protocol Comparison: Standard Crypto vs GM](#protocol-comparison-standard-crypto-vs-gm)
- [DNSCrypt Key Management](#dnscrypt-key-management)
- [DNSCrypt Encryption Flow](#dnscrypt-encryption-flow)
- [Anonymized DNSCrypt Relay (RelayPolicy)](#anonymized-dnscrypt-relay-relaypolicy)
- [ODoH (RFC 9230) — Target and Relay](#odoh-rfc-9230--target-and-relay)
- [JSON API (Google /resolve schema)](#json-api-google-resolve-schema)
- [Synchronous Statistics Recording](#synchronous-statistics-recording)

## Overall Architecture

```mermaid
graph LR
    C[Clients] --> L
    subgraph ZJDNS
        L[Listeners<br/>UDP · TCP · DoT · DoH · DoH3<br/>DoQ · DTLS · TLCP · DTLCP<br/>DNSCrypt] --> MW[Middleware Chain<br/>Stats · Response · EDNS · MQTYPE<br/>CacheStore · Validation · ACL · Zone<br/>Special · Any · CacheLookup · DNS64 · Resolution]
        MW --> RES[Resolver<br/>Forwarding · Recursive<br/>QNAME Minimisation · DNSSEC<br/>Delegation Cache]
        RES --> UP[Upstream Pool<br/>TCP Pipeline · QUIC Pool<br/>SOCKS5 Proxy]
    end
    UP --> U[Upstream DNS]
    classDef ext fill:#e2e8f0,stroke:#64748b,color:#1e293b
    classDef listen fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef resolve fill:#d1fae5,stroke:#10b981,color:#064e3b
    class C,U ext
    class L listen
    class MW proc
    class RES,UP resolve
```

## Service Lifecycle

```mermaid
graph TD
    START[New Server] --> LOADCONF[Load Config<br/>+ Validate]
    LOADCONF --> INIT[In-memory Init<br/>cache.New → open spill + warm top limit.mem<br/>→ zone.New → EDNS<br/>→ Zone/Ruleset → QueryClient<br/>→ Resolver → open delegation spill]
    INIT --> WARM[warmUpConnections]
    WARM --> INITMW[Assemble Middleware Chain<br/>10 Layers<br/>Zone/DNS64 conditionally mounted]
    INITMW --> STARTPROTO[Start Protocol Listeners<br/>UDP TCP DoT DoH DoH3<br/>DoQ DTLS TLCP DTLCP<br/>DNSCrypt + pprof]
    STARTPROTO --> BG[Start Background Tasks<br/>Cookie Rotate · ECS Refresh<br/>Prefetch Cleanup<br/>UDP Pool Reap · Spill Compact<br/>Signal Handling]
    BG --> RUNNING[Running<br/>accept queries]
    RUNNING --> SIG{Signal?}
    SIG -->|SIGINT/SIGTERM| SHUTDOWN[Mark Closed<br/>Cancel Context<br/>Stop Protocol Listeners + pprof]
    SHUTDOWN --> WAITBG[Wait Background Groups<br/>Flush memory tiers to spill]
    WAITBG --> EXIT[Exit]
    classDef start fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef running fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef exit fill:#fee2e2,stroke:#ef4444,color:#991b1b
    class START start
    class LOADCONF,INIT,WARM,INITMW,STARTPROTO,BG,SHUTDOWN,WAITBG proc
    class RUNNING running
    class EXIT exit
```

> Six background tasks (`server/tasks.go`): Cookie secret rotation (24h), ECS public-IP refresh (15min),
> prefetch throttle cleanup, UDP pool dead-connection reaping, spill compaction (5min), signal handling.
> Statistics are **not** a background task — synchronous in-memory counters (see "Synchronous Statistics Recording").

## Cache Persistence

The three stores (cache / latency / delegation) enable a second, on-disk tier
(`internal/spillfile` append-log) when `state_file` is configured: unexpired entries evicted from memory are spilled to disk,
memory misses are promoted by reading from disk, shutdown flushes all of memory, and a 5-minute periodic compaction
drops expired entries and those beyond `limit.disk` (atomic temp+rename rewrite). At startup the hottest `limit.mem`
entries are loaded into memory and the rest stay on disk. An empty default path = no persistence (cold start after restart).
DNSCrypt certificate state is persisted separately (`dnscryptstate`).

```mermaid
graph TD
    STARTUP[Startup] --> GATE{Any state_file configured?}
    GATE -->|Yes| LOAD[Open spill store + scan index<br/>load top limit.mem into memory<br/>rest stays on disk]
    GATE -->|No| COLD[Cold start<br/>single memory tier]
    RUNNING[Running] --> EVICT[Memory LRU eviction]
    EVICT -->|Unexpired| SPILL[Append to spill log]
    RUNNING --> MISS[Memory miss]
    MISS -->|spill hit| PROMOTE[Read from disk + promote to memory]
    RUNNING --> TICKER{5min ticker}
    TICKER -->|Expired >50% or over limit.disk| COMPACT[temp+rename compaction]
    SHUTDOWN[Shutdown] --> FLUSH[Flush all memory to spill]
    classDef start fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef ok fill:#d1fae5,stroke:#10b981,color:#064e3b
    class STARTUP,RUNNING,SHUTDOWN start
    class LOAD,COLD,SPILL,PROMOTE,COMPACT,FLUSH proc
    class DONE ok
```

## Middleware Pipeline

```mermaid
graph LR
    Q[Query] --> ST[Stats<br/>qctx.Result classification<br/>single journal recording site]
    ST --> R[Response<br/>EDNS · Cookie · EDE<br/>Pre-packed fast path]
    R --> E[EDNS<br/>Parse-then-Validate · ECS<br/>Cookie · Padding]
    E --> MQ[MQTYPE<br/>RFC 10029 merge · FORMERR<br/>all modes]
    MQ --> CS[CacheStore<br/>Miss response building · cache write<br/>latency probe]
    CS --> V[Validation<br/>Domain · Label · Type<br/>Opcode · QCLASS · NXNAME/XFR]
    V --> AC[ACL<br/>IP deny/allow<br/>REFUSED + EDE 18 · not mounted when unconfigured]
    AC --> Z[Zone<br/>Rules · Wildcard<br/>Bypass · Loopback Gate]
    Z --> SP[Special<br/>RFC 6761/6303/7686/8375<br/>always mounted · last-label index]
    SP --> A[Any<br/>RFC 8482 HINFO]
    A --> CL[CacheLookup<br/>Fresh → Serve<br/>Stale → Refresh]
    CL --> D64[DNS64<br/>AAAA Synthesis]
    D64 --> RE[Resolution<br/>Upstream · Recursive<br/>Singleflight]
    classDef mw fill:#fef3c7,stroke:#f59e0b,color:#78350f
    class Q mw
    class ST,R,E,MQ,CS,V,AC,Z,SP,A,CL,D64,RE mw
```

> Execution order (outermost → innermost): `Stats → Response → EDNS → MQTYPE → CacheStore → Validation →
> ACL → Zone → Special → Any → CacheLookup → DNS64 → Resolution` (`middleware/chain.go`). `ACL` is mounted only when server.acl is configured,
> `Zone` only when zone rules are configured, `DNS64` only when DNS64 is configured. `Special` is always mounted (RFC-mandated
> registry handling, not operator configuration): it sits inside Zone (an operator rule for a registry name outranks the registry default,
> §6.1.4/§6.2.4) and outside Any. `AssembleChain` builds an ordered `[]handler.Wrapper` and wraps tail-first — the slice is the chain definition;
> conditional features extend it. `MQTYPE` sits outside CacheStore (its post phase
> merges after CacheStore builds the primary response) and inside EDNS (its pre phase sees the already-parsed Pseudo options). Each layer
> classifies the outcome by setting `qctx.Result`; the outermost `Stats` records the request journal uniformly (`internal/stats.Journal`).
> The miss path and the stale-refresh fast path share one fresh-response builder (`buildFreshResponse`: rcode/TC propagation, DNSSEC EDE,
> RFC 6840 §5.8 AD gate, RFC 7871 §7.3 ECS echo verification + §7.3.2 scope echo, cache population, latency probe).

### MQTYPE (RFC 10029)

**Outbound (ZJDNS as MQTYPE client)**:

```mermaid
graph TD
    A1["Query QTYPE=Q<br/>upstream config mqtype=[T1 T2]"] --> A2{Attach MQQUERY<br/>config − Q non-empty?}
    A2 -->|No| A3[Plain query]
    A2 -->|Yes| A4[Attach MQQUERY Tx]
    A4 --> A5{Response contains MQRESPONSE?}
    A5 -->|No| A6[Authority unsupported<br/>fallback individual queries §3.5]
    A5 -->|Yes| A7{§3.5 validation<br/>duplicates / primary-type duplicate?}
    A7 -->|Invalid| A8[Ignore bundled data]
    A7 -->|Valid| A9[warm cache<br/>Tx records + RRSIG]
    A9 --> A10[Strip Tx from client response<br/>keep only primary-type answers]
    classDef cl fill:#d1fae5,stroke:#10b981,color:#064e3b
    class A1,A2,A3,A4,A5,A6,A7,A8,A9,A10 cl
```

**Inbound (ZJDNS as MQTYPE server)**:

```mermaid
graph TD
    S1[Client query carries MQQUERY] --> S2{§3.3 eight validation checks}
    S2 -->|Invalid| S3[FORMERR]
    S2 -->|Valid| S4[Primary response first<br/>RCODE/AA/AD set the tone]
    S4 --> S5B{"Primary RCODE ∈<br/>NOERROR / NXDOMAIN?"}
    S5B -->|"No (local refusal / upstream failure)"| S5X[Skip merge · no MQRESPONSE attached<br/>QTx goroutines exit on their own]
    S5B -->|Yes| S5{Primary response TC?}
    S5 -->|Yes| S6[Return empty MQTYPE-Response<br/>QTx results drain in background into cache<br/>detached · client TCP retry hits it]
    S5 -->|No| S7[Resolve each QTx<br/>singleflight · 5s timeout]
    S7 --> S8{RCODE/flags match primary response?}
    S8 -->|No| S9[Exclude this QTx<br/>not merged or listed]
    S8 -->|Yes| S10{Size budget sufficient?}
    S10 -->|No| S11[Exclude QTx<br/>merge never triggers TC]
    S10 -->|Yes| S12[Merge + dedup<br/>into MQTYPE-Response list]
    S12 --> S13[Return merged response<br/>empty list still returned]
    classDef sv fill:#fef3c7,stroke:#f59e0b,color:#78350f
    class S1,S2,S3,S4,S5,S5B,S5X,S6,S7,S8,S9,S10,S11,S12,S13 sv
```

> Config: `upstream[*].mqtype` (numeric QTYPE list, e.g. `[1, 28]`; load-time validation: data type,
> non-meta types, dedup, ≤4 §4 QTx cap). Applies to both forwarding and `protocol: recursive`.
> Not implemented: zonecut DS+NS merging (the failure scenario recorded in RFC A.3), NS-walk serialization short-circuit.

**Outbound failure optionless retry (§3.5, both forward.go / nameserver.go paths)**:

```mermaid
graph TD
    OUT["Outbound query attaches MQQUERY<br/>Tx = config list − primary QTYPE"] --> EXEC["ExecuteQuery<br/>forwarding / recursive walk"]
    EXEC --> CHK{"Failed or refused?<br/>error / non-success RCODE<br/>(except context.Canceled)"}
    CHK -->|No| PROC["Process response normally"]
    CHK -->|"Yes (e.g. CN public resolvers<br/>SERVFAIL on unknown EDNS option)"| STRIP["Strip MQQUERY option"]
    STRIP --> RETRY["Retry once optionless<br/>independent timeout DefaultMQTypeResolveTimeout"]
    RETRY --> PROC2["Continue with retry result"]
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef ok fill:#d1fae5,stroke:#10b981,color:#064e3b
    class OUT,EXEC,CHK,STRIP,RETRY proc
    class PROC,PROC2 ok
```

### Cache-Hit Direct Send (pre-packed)

```mermaid
graph TD
    HIT[CacheLookup hit<br/>entry.ResponseWire + TTLOffsets] --> BP[buildFromPrePacked<br/>rewrite TTLs in place via offset table]
    BP --> GATE{Response fast-path gate<br/>Data non-empty · no EDNS needed<br/>not debug · no DNSSEC evidence}
    GATE -->|yes| PATCH[Patch ID + RD only<br/>send Data directly · zero alloc ≈14ns]
    GATE -->|no| UNP[Unpack → apply EDNS → Pack]
    UNP --> SEND[bridge / protocol-layer send]
    PATCH --> SEND
    classDef hit fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    class HIT hit
    class BP,GATE,PATCH,UNP,SEND proc
```

> Gate conditions (`middleware/response.go`): `!shouldAddEDNS && !IsDebug && !qctx.ResHasDNSSEC`
> (`ResHasDNSSEC` mirrors `Entry.HasDNSSEC`, set at buildCacheResponse time — avoids scanning the wire every time).
> Zone-synthesized responses have `Data == nil` and naturally never take this path; no explicit gate check is needed.

### TCP Write Sharding (16-shard registry)

```mermaid
graph TD
    TCP[TCP request] --> SHARD[FNV-1a picks shard]
    SHARD --> LOCK[shard.mu<br/>lookup-or-create + refs.Add]
    LOCK --> CAP[capacity semaphore<br/>RFC 7766 pipeline cap 16]
    CAP -->|saturated| SF[SERVFAIL<br/>writeMu serialization]
    CAP -->|ok| GORO[goroutine: handler → pack → writeMu → write]
    GORO --> DONE["refs.Add(-1)"]
    SF --> DONE
    SWEEP["Sweep every 5min<br/>refs==0 and lastAccess > 2min<br/>→ delete entry"]
    DONE --> SWEEP
    classDef tcp fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef fail fill:#fee2e2,stroke:#ef4444,color:#991b1b
    class TCP tcp
    class SHARD,LOCK,CAP,GORO,DONE,SWEEP proc
    class SF fail
```

### UDP Response Truncation (RFC 9715 R3)

```mermaid
graph TD
    RESP[Response] --> SIZE{"len > min(max(client EDNS, 512), 1400)?"}
    SIZE -->|Yes| TRUNC[truncateWire in-place truncation<br/>TC=1 · zero alloc<br/>keeps header/question/trailing OPT]
    SIZE -->|No| SEND[Send]
    TRUNC --> SEND
    classDef io fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    class RESP io
    class SIZE,TRUNC,SEND proc
```

## Cache Lookup Flow

```mermaid
graph TD
    Q[Query] --> ECS[ECS candidates<br/>fixed order: most specific → least specific<br/>≤5 candidates · first hit returns]
    ECS --> SQL[lrumap lookup<br/>key = qname qtype qclass<br/>ecs_addr ecs_prefix]
    SQL -->|not found| MISS[Cache Miss<br/>→ Resolution]
    SQL -->|found| WIRE[Extract pre-packed wire<br/>read offset table · bounds check]
    WIRE --> ZSTD{"> 256B?<br/>zstd compressed"}
    ZSTD -->|yes| DECOMP[Pooled decompression<br/>owned copy]
    ZSTD -->|no| CLONE[Clone wire<br/>avoid shared-slice TTL clobbering]
    DECOMP --> LAT{hasLatencyData?}
    CLONE --> LAT
    LAT -->|yes| UNPACK[Unpack → sort by latency<br/>→ rebuildResponseWire]
    LAT -->|no| FRESH{TTL Expired?}
    UNPACK --> FRESH
    FRESH -->|No| HIT[Fresh Hit → Return<br/>TTLOffsets returned to pool idempotently<br/>entry.ReleaseOffsets]
    FRESH -->|Yes| STALE[Stale Hit<br/>EDE 3]
    HIT --> PF{Should Prefetch?<br/>remaining TTL ≤ 10%<br/>+ 3s throttle}
    PF -->|Yes| BG[Background refresh<br/>Serve Fresh + Update]
    PF -->|No| RETURN[Return]
    STALE --> PREFER{preferStale?}
    PREFER -->|Yes| STALEBG[Serve Stale immediately<br/>+ background refresh]
    PREFER -->|No| FGBG[Foreground refresh 600ms budget<br/>timeout falls back to Serve Stale]
    classDef start fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef hit fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef miss fill:#fee2e2,stroke:#ef4444,color:#991b1b
    class Q start
    class ECS,SQL,WIRE,ZSTD,DECOMP,CLONE,LAT,UNPACK,FRESH,PF,BG,PREFER,STALEBG,FGBG proc
    class HIT,STALE,RETURN hit
    class MISS miss
```

> ECS candidates = exact prefix + fixed fallback chain (IPv4 /24→/16→/8→/0, IPv6 /56→/48→/32→/0);
> the first hit returns (equivalent to the old SQL `max(ecs_prefix)`). The hit path has no Unpack/Pack round-trip.
> The key-side ECS prefix is capped at the outbound scope (config.ECSScope: `ecs.ipv4_prefix`/`ipv6_prefix`, default v4 /24, v6 /56 — RFC 7871 §7.1.1; a /0 option is the no-ECS key, §7.1.2) and the address is masked by that prefix —
> client /32//128 variants share one cache entry (variant proliferation no longer evicts the whole table). A single Set >16KiB
> bypasses the cache (the two-tier caps are counted in entries, not bytes; an anomalous 64KB upstream must not inflate the envelope).

## Recursive Resolution Flow

```mermaid
graph TD
    Q[Query] --> CACHE{Cache Hit?}
    CACHE -->|Fresh| SERVE[Serve from Cache]
    CACHE -->|Stale| STALE[Serve Stale + Refresh]
    CACHE -->|Miss| DELCACHE{Delegation Cache Hit?}
    DELCACHE -->|Hit| SKIPROOT[Skip to Zone NS<br/>DNSKEY still fetched fresh]
    DELCACHE -->|Miss| ROOT[Root Hints → TLD → Auth]
    ROOT --> QMIN[QNAME Minimisation<br/>RFC 9156 §2.3 · max 10 iterations<br/>1-4 one label at a time · 5-10 proportional]
    QMIN --> NXDOMAIN{NXDOMAIN?}
    NXDOMAIN -->|Yes| JUMP[Skip remaining minimisation<br/>full-name query]
    NXDOMAIN -->|No| NS[Query NS Records]
    JUMP --> NS
    NS --> ADDR[Resolve NS Addresses<br/>Latency-Sorted]
    ADDR --> PROBE[Concurrent Query<br/>First-NOERROR Wins]
    PROBE -->|Success| VALIDATE[DNSSEC Validation<br/>+ Poisonguard per-hop detection]
    PROBE -->|NXDOMAIN| FALLBACK[Secondary Fallback]
    PROBE -->|FORMERR| RETRY[EDNS-Free Retry<br/>RFC 6891 Sec 6.2.2]
    PROBE -->|Poisoned| TCPRESTART[Restart whole walk<br/>over TCP]
    VALIDATE --> CNAME{CNAME?}
    CNAME -->|Yes| FOLLOW[Follow CNAME Chain<br/>max 16 hops]
    FOLLOW --> QMIN
    CNAME -->|No| STORE[Cache + Return]
    classDef start fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef result fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef fallback fill:#fef3c7,stroke:#f59e0b,color:#78350f
    class Q start
    class CACHE,ROOT,QMIN,NXDOMAIN,JUMP,NS,ADDR,PROBE,VALIDATE,CNAME,FOLLOW,RETRY,FALLBACK,SKIPROOT,DELCACHE proc
    class SERVE,STALE,STORE result
    class TCPRESTART fallback
```

> When a CNAME chain exceeds 16 hops, the partially collected chain is returned with a warning (not SERVFAIL). A delegation-cache
> hit only replaces the starting NS set; every subsequent hop still goes through the full Poisonguard probing.

### Authoritative Concurrent Fan-out (first-6 + 75ms widening)

```mermaid
graph TD
    HOP["Authoritative NS walk<br/>queryNameserversConcurrent"] --> SORT["NS addresses sorted by latency"]
    SORT --> FIRST["t=0 concurrent first batch<br/>6 lowest-latency<br/>DefaultFanoutFirstBatch"]
    FIRST --> WIN{"Winner within 75ms?<br/>DefaultFanoutWidenDelay"}
    WIN -->|"Yes · first-win"| DONE["Cancel remaining workers<br/>widen timer cancelled too"]
    WIN -->|No| WIDEN["Widen to all remaining authorities<br/>widen workers inside errgroup"]
    WIDEN --> ALL["All concurrent · first success wins"]
    ALL --> DONE
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef ok fill:#d1fae5,stroke:#10b981,color:#064e3b
    class HOP,SORT,FIRST,WIN,WIDEN,ALL proc
    class DONE ok
```

## Fallback Upstream Deferred Adoption

```mermaid
graph TD
    Q["queryUpstream (fallback upstreams configured)"] --> LAUNCH["t=0 launch together<br/>primary + fallback upstreams"]
    LAUNCH --> WAIT{"select wait loop<br/>primary result always preferred"}
    WAIT -->|"Primary result arrives first"| SERVEP["Serve primary result directly<br/>NXDOMAIN stashed as secondary"]
    WAIT -->|"Fallback result arrives first<br/>(stash only until adoption gate opens)"| STASH["Stash first NOERROR/NXDOMAIN<br/>SERVFAIL dropped as usual"]
    WAIT -->|"500ms DefaultFallbackTimeout elapses<br/>or all primaries exited with no result"| ADOPT["Adoption gate opens · tryAdopt<br/>drain primary results before taking stash"]
    STASH --> ADOPT
    ADOPT --> MARK["Attach EDE 65280<br/>EDEZJDNSFallback<br/>downstream ZJDNS refuses to cache"]
    MARK --> SERVE["Serve fallback result"]
    SERVE -.->|"Primary result arrives late<br/>adopted already set"| FILL["Background backfill cache.Set<br/>filled CAS single writer<br/>cancelPrimary when done"]
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef ok fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef fb fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    class Q,LAUNCH,WAIT,SERVEP proc
    class STASH,ADOPT,MARK,SERVE fb
    class FILL ok
```

> Adoption gate for fallback results (`server/resolver/forward_fallback.go`): within the 500ms
> `DefaultFallbackTimeout` the primary result always wins; the gate opens early when all primary upstreams have exited
> with no result (`primariesDoneCh`). Adopted responses carry EDE 65280 and downstream ZJDNS instances refuse to cache them;
> a late primary result is written to the cache in the background via `maybeBackfill`, mirroring the CacheStore gate conditions.

## DNSSEC Validation Chain

```mermaid
graph TD
    Q[Recursive Query] --> HINT[Root Hints]
    HINT --> ROOT[Query Root NS]
    ROOT --> ROOTKSK[Root KSK<br/>Trust Anchor · self-signature cross-check]
    ROOTKSK --> DS{Parent zone has DS?}
    DS -->|Yes| TLD[DS matches DNSKEY<br/>SEP bit not required]
    DS -->|No| NODS[Authenticated no-DS denial<br/>NSEC/NSEC3 validation]
    NODS -->|Pass| INSEC[Insecure delegation<br/>continue walk]
    NODS -->|Fail| BOGUS[Bogus]
    TLD --> KEYFAIL{Matched key signs the whole RRset?<br/>RFC 4035 §5.2}
    KEYFAIL -->|Yes| AUTH[Authoritative DNSKEY]
    KEYFAIL -->|No| BOGUS
    AUTH --> RRSIG{RRSIG Valid?}
    RRSIG -->|Yes| SUPP{Opt-out / cross-zone proof?<br/>RFC 5155 §9.2 / RFC 4035 §3.2.3}
    SUPP -->|No| VALID[AD=1 · NOERROR]
    SUPP -->|Yes| VALIDNS[Validated · AD withheld · NOERROR]
    RRSIG -->|No| BOGUS
    BOGUS --> ENFORCE{dnssec_enforce?<br/>recursive default: on}
    ENFORCE -->|Yes| SERVFAIL[SERVFAIL + EDE 6]
    ENFORCE -->|No| PASSIVE[Treat as insecure<br/>no AD]
    classDef start fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef chain fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef ok fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef fail fill:#fee2e2,stroke:#ef4444,color:#991b1b
    classDef insecure fill:#e2e8f0,stroke:#64748b,color:#1e293b
    class Q start
    class HINT,ROOT,ROOTKSK,DS,NODS,TLD,KEYFAIL,AUTH,RRSIG,ENFORCE chain
    class VALID ok
    class BOGUS,SERVFAIL fail
    class INSEC,PASSIVE insecure
```

> When a delegation has no DS, a **validated no-DS denial** (NSEC/NSEC3) marks it insecure rather than outright bogus;
> An offline-KSK deployment — the KSK kept offline but published in the DNSKEY RRset, under a long-lived RRSIG — validates through the same DS match; a KSK absent from the RRset is not trusted, because nothing from the parent then authenticates the keys that are published (RFC 7344 addresses the parental agent, not the validator).
> Bogus → SERVFAIL when `dnssec_enforce` is on — the default for a recursive upstream (RFC 4035 §5.5); `"dnssec_enforce": false` serves the bogus data unvalidated (AD=0).
> The forwarding path validates locally too: `checkForwardDNSSEC` fetches DS/DNSKEY with CD=1 and verifies against the embedded anchors (the upstream's AD is never trusted).  A signed zone whose answer arrives without RRSIGs carries an EDE with a "it likely strips DNSSEC records" hint — EDE 10 at a zone apex, EDE 12 for a host name under it — whether served unvalidated or failed closed, and a startup probe warns about such `dnssec_enforce` upstreams on every transport line.  Referral scope: an NS owner above the current zone is not a referral — the response falls through to the NODATA terminal.

## RFC 5011 Managed Trust Anchors

```mermaid
graph TD
    subgraph Feed["ObserveRootDNSKEY — the three validated root-DNSKEY sites"]
        WALK[Walk root branch] --> OBS
        CHAIN[Chain-of-trust build] --> OBS
        FWD[Forward rootZoneKeys] --> OBS
    end
    OBS["AnchorTracker.Observe<br/>§4 state table (RRset validated against the trusted set)"]
    OBS -->|"new SEP+ZONE key,<br/>no REVOKE bit"| AP["AddPend<br/>hold-down = max(30d, RRset TTL) §2.4.1"]
    OBS -->|"re-sighted while Start"| AP
    OBS -->|"present, hold-down expired,<br/>validator alive"| V["Valid §2.2"]
    OBS -->|"absent"| M["Missing (stays trusted §4.2)"]
    OBS -->|"REVOKE bit + self-signature<br/>§2.1"| R["Revoked (immediate)"]
    AP -->|"left the RRset /<br/>validators gone"| S["Start (reset)"]
    R -->|"absent 30d §2.4.2"| RM["Removed"]
    M -->|"present"| V
    V --> TRUSTED["Trusted() → validation, AD, trustanchor.zjdns"]
    M --> TRUSTED
    V -.->|"all revoked/removed"| DEL["§5 deleted trust point:<br/>zone reads INSECURE (Seeded guard — never the configured set)"]
    M -.->|"all revoked/removed"| DEL
    TRUSTED --> PERSIST["trustanchor namespace<br/>(unified state file, keep-all under compaction)"]
    TASK["Hourly task: RefreshRootAnchors<br/>§2.3 query interval = max(1h, min(15d, ½TTL, ½exp))<br/>failure retry = max(1h, min(1d, 10%TTL, 10%exp))"] -->|"rides the normal pipeline"| OBS
    classDef feed fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef state fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef ok fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef fail fill:#fee2e2,stroke:#ef4444,color:#991b1b
    class WALK,CHAIN,FWD,TASK feed
    class OBS,AP,S,M,R,RM feed
    class V,TRUSTED ok
    class DEL fail
```

> The tracker is fed ONLY by validated root-DNSKEY observations (`validators` names the trusted keys whose
> signatures verified), so the tracked key set is attacker-bounded — no LRU is needed.  State persists through
> the unified state file (`Restore` before `Bootstrap`, so a persisted revocation survives a restart); a revoked
> key never resurrects, and the RFC 7958 §4 CMS pinning guards the configured `root-anchors.xml` itself.
> A REVOKE-bit presentation never enters the store as a candidate (§2.1), and a candidate reset to Start
> restarts acceptance on its next validated sighting (§4.2/§2.2).  Both verdict paths consult the same
> `TrustPointDeleted` predicate: the forward `ValidateResponse` returns `ChainInsecure`, and the recursive
> walk clears its chain (`isValidWithDNSSEC`/`updateDNSSECChain`) — a deleted trust point reads insecure
> everywhere, never bogus.

## EDNS Processing Flow

```mermaid
graph TD
    Q[Incoming Query] --> PARSE[Parse EDNS Options<br/>from OPT Pseudo-Section]
    PARSE --> ECS[ECS<br/>Client Subnet Extraction<br/>RFC 7871]
    PARSE --> COOKIE[COOKIE<br/>Client + Server Cookie<br/>RFC 9018]
    PARSE --> PADDING[PADDING<br/>Block-based Padding<br/>RFC 8467]
    ECS --> ECSDB{ECS Config?}
    ECSDB -->|Static| USESTATIC[Use Configured Subnet]
    ECSDB -->|Auto| USEAUTO[Auto-Detect Public IP<br/>Background Refresh 15min]
    ECSDB -->|None| NOECS[No ECS]
    COOKIE --> CKVALID{Server Cookie Valid?}
    CKVALID -->|Yes| CKSERVE[Return Cookie]
    CKVALID -->|No| CKGEN[Generate New Cookie<br/>SipHash-2-4 + Timestamp<br/>24h Secret Rotation<br/>BADCOOKIE 23]
    PADDING --> PADREQ[Pad Request 128B]
    PADDING --> PADRESP[Pad Response 468B<br/>Secure Transports Only]
    ECS --> ECSVER[Response-side echo validation<br/>family/prefix/address mismatch<br/>→ SERVFAIL (anti-poisoning)]
    classDef start fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    class Q,PARSE start
    class ECS,COOKIE,PADDING,ECSDB,CKVALID,CKGEN,CKSERVE,PADREQ,PADRESP,USESTATIC,USEAUTO,NOECS,ECSVER proc
```

> Cookie lifecycle (RFC 9018 §4.3): Server Cookie lifetime 1h, renewal threshold 30min, future tolerance 5min;
> MAC computation uses IPv4 4 bytes / IPv6 16 bytes, and the Reserved byte is included in the hash (prevents address-family substitution attacks).

## DNS Poison Detection (Defense Mechanisms)

All defense mechanisms are configured on `UpstreamServer` and support both forwarding and recursive modes
(in recursive mode the guard flags propagate from the `protocol: "recursive"` upstream).

### Outbound Query Path (shared by forwarding + recursive)

```mermaid
graph TD
    Q[Outbound Query] --> Z20[CapsGuard<br/>randomize question-name case<br/>per-upstream config]
    Z20 --> UDP{Transport}
    Z20 --> TCP
    UDP -->|UDP| HG[HopGuard<br/>IP TTL Fingerprint]
    HG -->|TTL in +-2| SG[Spoofguard<br/>Multi-Read Loop]
    HG -->|TTL mismatch| REJECT[Reject<br/>Silent Drop]
    SG -->|Fast signal<br/>AN>=2 / NS>0 / AD=1| ACCEPT[Immediate Accept]
    SG -->|EDNS candidates| ACCEPT2[Collect<br/>richness tie-break]
    SG -->|Bare single-answer A/AAAA| CONFIRM[Re-query confirm<br/>≤3 rounds same answer → serve]
    CONFIRM -->|Cannot confirm| FAIL[Query Failed]
    TCP -->|TCP| SPG[Splitguard<br/>random 1-4B segments<br/>TCP_NODELAY immediate send]
    ACCEPT --> UP[Upstream Response]
    ACCEPT2 --> UP
    CONFIRM --> UP
    SPG --> UP
    UP --> ECHO{0x20 echo validation<br/>question name byte-for-byte match?}
    ECHO -->|Match| RESP[Valid Response]
    ECHO -->|Mismatch| RETRY[Drop response<br/>retry once without 0x20]
    RETRY --> Q
    classDef query fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef defense fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef result fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef reject fill:#fee2e2,stroke:#ef4444,color:#991b1b
    class Q query
    class HG,SG,SPG,CONFIRM,Z20,ECHO defense
    class ACCEPT,ACCEPT2,UP,RESP result
    class REJECT,FAIL,RETRY reject
```

### Recursive Per-Hop Detection (Poisonguard only)

```mermaid
graph TD
    REC[Recursive Resolution] -->|Root| RPG[Poisonguard<br/>Root: root-servers.net any type<br/>`.` apex · TLD NS/DS/proofs]
    REC -->|TLD| TPG[Poisonguard<br/>TLD: self-referential A/AAAA<br/>subdomain NS/DS/proofs]
    REC -->|Auth| APG[Poisonguard<br/>Auth: VerdictUncertain]
    RPG -->|Out-of-bailiwick A/AAAA| POISON[Poison → TCP Fallback]
    TPG -->|Out-of-bailiwick A/AAAA| POISON
    RPG -->|Legit NS/DS| CLEAN[Clean → Continue]
    TPG -->|Legit NS/DS| CLEAN
    classDef rec fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef defense fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef ok fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef poison fill:#fce7f3,stroke:#ec4899,color:#831843
    class REC rec
    class RPG,TPG,APG defense
    class CLEAN ok
    class POISON poison
```

### Defense Mechanisms

| Layer | Mechanism | Modes | Operating layer | Detection principle |
|---|------|----------|--------|----------|
| 1 | **HopGuard** | Forwarding + recursive | IP layer | UDP upstream TTL fingerprint learning, armed after 32 samples, rejects responses deviating by ±2 |
| 2 | **SpoofGuard** | Forwarding + recursive | DNS message layer | UDP multi-read loop (adaptive window: 150ms single packet / 500ms multi-packet, identical repeats confirm immediately), fast-signal accept, EDNS candidate tie-break, bare single-answer re-query confirm |
| 3 | **SplitGuard** | Forwarding + recursive | TCP stream layer | Segmented TCP writes (random [1,4] bytes), defeats DPI first-packet fingerprinting |
| 4 | **Poisonguard** | Recursive only | DNS content layer | Per-hop zone-authority cross-validation, detects out-of-bailiwick A/AAAA injection |
| 5 | **CapsGuard** | Forwarding + recursive (per upstream) | Transaction ID layer | Randomizes the case of ASCII letters in outbound question names (+1 bit entropy per letter); responses must echo byte-for-byte; mismatch → drop + one retry without 0x20; 8 cumulative mismatches on the same upstream → skip randomization for 10 minutes (avoids doubled outbound traffic per query) (draft-vixie-dnsext-dns0x20 §5.5/§6.4) |

### Defense Mechanism Details

#### CapsGuard (DNS 0x20, per-upstream config)

Outbound queries randomize the 0x20 bit of every ASCII letter in the question name inside `ExecuteQuery`
(`server/defense/capsguard.go` `RandomizeCase`); responses must echo the question name byte-for-byte
(RFC 4343 §3 case-insensitivity applies to ASCII only). An echo mismatch is treated as forgery or a broken
middlebox: the response is dropped and retried once with the original case (security = the baseline without
CapsGuard enabled); mismatch Warn logs are sampled at `config.DefaultCapsGuardWarnEvery`. After
`DefaultCapsGuardDowngradeAfter` (8) cumulative mismatches on the same upstream address, that address skips
randomization outright for `DefaultCapsGuardRetryAfter` (10 minutes) — otherwise an echo forger could make
every query pay double outbound traffic; echo validation, spoofguard collect, and question
matching all remain in force. On the inbound side
(`server/handler/response.go` `patchQuestionCase`), cache-hit responses restore the stored canonical question name
in place to the client's original case (0x20 flips do not change wire length,
so TTL offsets are unaffected).

#### HopGuard (IP TTL fingerprint)

```mermaid
graph TD
    Q[UDP Response Arrives] --> CAP{Capture TTL?}
    CAP -->|No| PASS[Accept]
    CAP -->|Yes| VS{State Exists?}
    VS -->|No| PASS
    VS -->|Yes| ARMED{Armed?}
    ARMED -->|No| LEARN[Accept<br/>Learning Phase<br/>hopguard-only → spoofguard<br/>collect discipline]
    ARMED -->|Yes| CHECK{TTL within +-2<br/>of trusted baseline?}
    CHECK -->|Yes| PASS2[Accept<br/>TTL-gated first-datagram]
    CHECK -->|No| REJECT[Reject<br/>Silent Drop]
    REJECT -.->|"1/16 sampling"| RJHIST["Separate rejection histogram<br/>merged at rebuild capped at verified mode/4<br/>never drives the rebuild cadence"]
    LEARN --> GATE
    PASS2 --> GATE{"Armed OR corroborated?<br/>identical repeat /<br/>single-datagram silence"}
    GATE -->|Yes| FEED[Feed TTL into histogram<br/>verified feed only]
    GATE -->|No| DONE[Done — not fed to baseline]
    FEED --> TIMER{"Samples >= 32<br/>or >= 5min?"}
    TIMER -->|Yes| REBUILD["Rebuild trusted set<br/>×3/4 decay · adaptive threshold<br/>max(4, modeCount/4)<br/>one-shot copy merge of rejection samples"]
    REBUILD --> ARM{Trusted set non-empty?}
    ARM -->|Yes| ARMED
    ARM -->|No| DISARM[Disarm<br/>relearn]
    TIMER -->|No| DONE[Done]
    REBUILD --> ARM{Trusted set non-empty?}
    ARM -->|Yes| ARMED
    ARM -->|No| DISARM[Disarm<br/>relearn]
    TIMER -->|No| DONE[Done]
    classDef ok fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef reject fill:#fee2e2,stroke:#ef4444,color:#991b1b
    classDef learn fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef pass fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    class PASS,PASS2,FEED,DONE,ARM ok
    class REJECT,RJHIST reject
    class TIMER,REBUILD,DISARM,LEARN learn
    class Q,CAP,VS,ARMED,CHECK,GATE pass
```

> State lives in a 256-entry LRU (keyed per upstream). Windows / platforms without IP TTL degrade automatically (pass + warning);
> the SOCKS5 proxy path has no TTL metadata, so HopGuard disables itself.

#### SpoofGuard (UDP multi-read + gating)

```mermaid
graph TD
    Q[Send UDP Query] --> WAIT[Set Read Deadline<br/>Collect Window <=500ms · 100ms polling]
    WAIT --> READ[Read Response]
    READ --> TIMEOUT{Timeout?}
    TIMEOUT -->|Yes| CAND{Any Candidates?}
    CAND -->|No| ERR[Return Error]
    CAND -->|Yes| BEST[Pick Best Candidate]
    READ -->|Packet| HEADER{Min 12 bytes<br/>+ ID Match?}
    HEADER -->|No| READ
    HEADER -->|Yes| FAST{"Fast signal<br/>AN>=2 / NS>0 / AD=1?"}
    FAST -->|Yes| ACCEPT[Immediate Accept<br/>Stop Reading]
    FAST -->|No| EDNS{Has EDNS OPT?}
    EDNS -->|Yes| COLLECT[EDNS candidates<br/>TTL confident → fast accept<br/>otherwise keep collecting]
    EDNS -->|No| CNAME{CNAME chain?}
    CNAME -->|Yes| SAFE[Safe fallback]
    CNAME -->|No| AMBIG[Bare single-answer A/AAAA<br/>ambiguous candidate]
    AMBIG --> TIMEOUT
    TIMEOUT -->|Only 1 response| SERVE[Serve directly<br/>no injection signal]
    TIMEOUT -->|>=2 responses| REQUERY[Re-query confirm<br/>same answer → serve<br/>3 rounds no match → fail]
    COLLECT --> READ
    ACCEPT --> DONE[Return Response]
    BEST --> DONE
    SAFE --> DONE
    SERVE --> DONE
    REQUERY --> DONE
    classDef ok fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef reject fill:#fee2e2,stroke:#ef4444,color:#991b1b
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef io fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    class ACCEPT,DONE,SERVE ok
    class ERR,REQUERY reject
    class FAST,EDNS,CNAME,AMBIG,COLLECT,BEST,REQUERY proc
    class Q,WAIT,READ,UNPACK io
```

> Bare single-answer A/AAAA without EDNS is no longer rejected outright — collected as an ambiguous candidate, served directly
> when there is only 1 response, and re-query confirmed on ≥2 responses (injection signal) (`DefaultSpoofguardConfirmRounds = 3`).
> EDNS responses are legitimate candidates (GFW bare responses carry no EDNS). Tie-break: EDNS first → more answers wins → random tie-break.
>
> **Divergence fail-closed**: when EDNS candidates diverge (answers contradict each other), the only legitimate exit is
> **cross-round signature matching** — only an answer whose signature appears in both re-query rounds is served; divergent,
> unconfirmed candidates fail to TCP fallback at every abnormal exit (connection death, query budget exhausted), never
> coin-flipping on "last packet/first packet" (an injector that sees the real answer and sends its packet last would pick the
> winner; a drip-feed attack feeding variant forgeries at <500ms intervals could hold the window open forever, and the deadline
> branch likewise rejects divergent trailing packets). Silent rounds (zero candidates) retransmit at `DefaultUDPRetransmitInterval` (1s), consistent with the single-read path.
>
> **Per-packet verification and the mark chain**: a winning packet under the collect discipline counts as "this packet verified"
> only if its captured TTL passes the armed hopguard window (or a capsguard 0x20 echo hit); responses that fail verification
> carry the private EDE 65281 and are served as usual but bypass the cache (recursive CNAME chains and MQTYPE merges propagate
> the mark with AND semantics). An armed baseline alone never verifies any single-read datagram, and neither does a TTL=0 winning packet.

#### SplitGuard (TCP segmented writes)

```mermaid
graph LR
    Q[DNS over TCP Query] --> PACK[Pack DNS Message<br/>2-byte Length Prefix + Body]
    PACK --> RAND[Random segment size 1-4B]
    RAND --> LOOP{Loop until<br/>all bytes sent}
    LOOP -->|remaining > seg| SEND[Write random-length segment]
    SEND --> LOOP
    LOOP -->|last chunk| LAST[Write remaining bytes]
    LAST --> WAIT[Await Response]
    classDef io fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    class Q,WAIT io
    class PACK,RAND,LOOP,SEND,LAST proc
```

> The first segment contains the 2-byte length prefix; `TCP_NODELAY` disables Nagle so small segments go out immediately. No time jitter —
> DPI resistance relies on segment-size randomness (each segment independently [1, segSize=4]); TCP reassembly is transparent to the server.

#### Poisonguard (recursive zone-authority cross-validation)

```mermaid
graph TD
    Q[Recursive Response<br/>from Delegation Hop] --> EXTRACT[Extract Answer RRs<br/>matching query name]
    EXTRACT --> SIG{Matching RRSIG present?}
    SIG -->|Yes| CLEAN[VerdictClean<br/>DNSSEC signatures unforgeable]
    SIG -->|No| CLASSIFY[classify zone name rrtype]
    CLASSIFY --> ROOT{zone == .?}
    ROOT -->|Yes| CR[classifyRoot]
    CR --> ISROOT{name is<br/>root-servers.net?<br/>or apex .}
    ISROOT -->|Yes| CLEAN
    ISROOT -->|No| ISTLD{NS/DS/proofs<br/>and name is TLD?}
    ISTLD -->|Yes| CLEAN
    ISTLD -->|No| POISON[VerdictPoisoned]
    ROOT -->|No| TLD{isTLD zone?}
    TLD -->|Yes| CT[classifyTLD]
    CT --> SAME{name == zone?<br/>self-referential}
    SAME -->|Yes| CLEAN
    SAME -->|No| SUBDEL{Subdomain NS/DS/proofs?}
    SUBDEL -->|Yes| CLEAN
    SUBDEL -->|No| POISON
    TLD -->|No| UNCERTAIN[VerdictUncertain<br/>Authoritative: cannot<br/>distinguish by content alone]
    POISON --> TCPFALL[TLD probe or detection<br/>→ TCP at current hop<br/>poisonSeen → subsequent CNAME also TCP]
    CLEAN --> CONTINUE[Continue Resolution]
    UNCERTAIN --> CONTINUE
    classDef clean fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef poison fill:#fce7f3,stroke:#ec4899,color:#831843
    classDef uncertain fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef proc fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    class CLEAN,CONTINUE clean
    class POISON,TCPFALL poison
    class UNCERTAIN uncertain
    class Q,EXTRACT,SIG,CLASSIFY,ROOT,CR,ISROOT,ISTLD,TLD,CT,SAME,SUBDEL proc
```

> TLD probe: the full qname (RD=0, UDP) is sent to the TLD server (1s timeout); an A/AAAA in the reply means poisoned.
> A delegation-cache hit on a non-TLD zone skips the probe (no tldServers); a hit on a TLD zone still runs it.
> proofs = RRSIG/NSEC/NSEC3.

## TC→TCP Automatic Fallback

```mermaid
graph TD
    Q[Outbound Query] --> TYPE{Protocol}
    TYPE -->|Plain UDP| UDPEXEC[UDP Exchange]
    UDPEXEC --> UDPCHECK{TC=1 or Error?}
    UDPCHECK -->|No| DONEP[Return]
    UDPCHECK -->|Yes| PLAINTCP[Plain TCP Retry<br/>same server + proxy]
    TYPE -->|DTLS| DTLS[DTLS Exchange<br/>incl. SOCKS5 proxy]
    DTLS --> DTLSCK{Failed?}
    DTLSCK -->|No| DONED[Return]
    DTLSCK -->|Yes| DOTFALL[DoT Fallback<br/>same server + proxy]
    TYPE -->|DTLCP| DTLCPEX[DTLCP Exchange<br/>incl. SOCKS5 proxy]
    DTLCPEX --> DTLCPCK{Failed?}
    DTLCPCK -->|No| DONEL[Return]
    DTLCPCK -->|Yes| TLCPFALL[TLCP Fallback<br/>same server + proxy]
    TYPE -->|DNSCrypt UDP| DCRYPT[DNSCrypt UDP<br/>incl. SOCKS5 proxy]
    DCRYPT --> DCCK{TC=1 or Error?}
    DCCK -->|No| DONEC[Return]
    DCCK -->|Yes| DCTCP[DNSCrypt TCP Retry<br/>same server + proxy]
    TYPE -->|Recursive<br/>Poisonguard| POISON[Poisonguard detects<br/>Injected A/AAAA]
    POISON --> RECTCP[TCP Fallback<br/>bypass GFW via encrypted TCP]
    classDef start fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef ok fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef fallback fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef poison fill:#fce7f3,stroke:#ec4899,color:#831843
    class Q start
    class DONEP,DONED,DONEL,DONEC ok
    class PLAINTCP,DOTFALL,TLCPFALL,DCTCP fallback
    class RECTCP poison
```

## Zone Rule Evaluation

```mermaid
graph TD
    Q[Query] --> BYPASS{Bypass Rules<br/>Match?}
    BYPASS -->|Yes| NEXT[Skip Zone -> Next]
    BYPASS -->|No| EVAL[Evaluate<br/>qname + qtype + qclass<br/>+ client tags + client IP]
    EVAL -->|No Match| NOMATCH[No Match -> Next]
    EVAL -->|Match| DESTRUCT{Destructive CHAOS endpoint?<br/>zjdns.*.clear}
    DESTRUCT -->|Yes and non-loopback| REFUSE[REFUSED<br/>SECURITY log]
    DESTRUCT -->|No/loopback| RCODE{Rcode == 0?}
    RCODE -->|Non-zero| BLOCK[Build RCODE response<br/>NXDOMAIN/SERVFAIL/REFUSED…<br/>+ EDE 4]
    RCODE -->|0| RECORDS{Contains Answer/Authority<br/>/Additional records?}
    RECORDS -->|No| PASSTHROUGH[Pure pass-through<br/>no QNAME rewrite]
    RECORDS -->|Yes| SYNTH[Build synthetic response<br/>AA=1 · TTL deduction<br/>wildcard owner rewrite<br/>RFC 1034 §4.3.3]
    BLOCK --> SHORTCUT[Short-circuit Pipeline<br/>qctx.Res = synthetic]
    SYNTH --> SHORTCUT
    classDef start fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef match fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef nomatch fill:#e2e8f0,stroke:#64748b,color:#1e293b
    class Q start
    class BYPASS,EVAL,DESTRUCT,REFUSE,RCODE,BLOCK,RECORDS,SYNTH proc
    class SHORTCUT match
    class NOMATCH,NEXT,PASSTHROUGH nomatch
```

> Record-less rules (Rcode=0 with no RRs) are **pure pass-through** — the old QNAME-rewrite branch was dead code and has been removed.
> Destructive CHAOS endpoints (`zjdns.cache.clear` etc.) are loopback-only.

## ACL Access Control

`middleware.ACL` (`server.acl`) — decision inputs are `qctx.ClientIP` + `qctx.ClientName` (real client IP: the socket peer, or extracted from the proxy header when the peer matches `trusted_proxies`; name: path segment or SNI).

```mermaid
graph TD
    Q[Query enters ACL<br/>qctx.ClientIP + ClientName] --> ALLOWED{allow hit?<br/>name or IP either}
    ALLOWED -->|Yes · explicit grant exempts deny| NEXT[Pass → Zone / rest of chain]
    ALLOWED -->|No| DENY{deny hit?<br/>name or IP either}
    DENY -->|Yes| REFUSE[REFUSED<br/>+ EDE 18 Prohibited<br/>RFC 8914 §4.19<br/>qctx.Result = acl]
    DENY -->|No| DEFAULT{allow list non-empty?}
    DEFAULT -->|Empty · default allow| NEXT
    DEFAULT -->|Non-empty · allowlist default deny| REFUSE
    classDef start fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef refuse fill:#fee2e2,stroke:#ef4444,color:#7f1d1d
    classDef pass fill:#d1fae5,stroke:#10b981,color:#064e3b
    class Q start
    class ALLOWED,DENY,DEFAULT proc
    class REFUSE refuse
    class NEXT pass
```

> Semantics (allow-wins exemption model, Pi-hole/AdGuard convention): an allow hit (name or IP either) passes — an explicit grant
> exempts deny (e.g. alice is in allow while her subnet is in deny: alice still passes, and the subnet ban applies to the remaining anonymous traffic);
> otherwise a deny hit refuses; otherwise a non-empty allow list means allowlist default-deny. Entries are CIDR / bare IP / client name
> (anything not an IP is a name; names come from path segments or SNI); overlapping entries warn at startup. A nil IP passes only when there is no allowlist.
> Chain position is between Validation and Zone — policy refusal overrides zone rules and never touches the cache layers (no lookup, no stale
> refresh). When `server.acl` is unconfigured the middleware is not mounted at all (zero overhead). Stats records it as `Result=acl`,
> distinguishable from upstream-returned REFUSED.

## Singleflight Query Deduplication

```mermaid
graph TD
    Q[Concurrent Identical Queries] --> JOIN[Build PendingKey<br/>qname+qtype+qclass<br/>+ecs_addr+ecs_prefix<br/>+dnssec_ok]
    JOIN --> LRU[LRU Map 10000 entries<br/>LoadOrStore key->pendingCall]
    LRU -->|First Caller<br/>Leader| EXEC[Execute Upstream Query]
    LRU -->|Subsequent<br/>Follower| WAIT[Wait on done channel<br/>with 60s timeout]
    EXEC --> RESULT[Get Result]
    RESULT --> CLONE[Deep Clone RRs<br/>Answer+Authority+Additional]
    CLONE --> DONE[Store result<br/>Close done channel]
    DONE --> RETL[Return to Leader]
    WAIT -->|Leader finishes| SHARED[Receive Shared Result]
    WAIT -->|Timeout 60s| TIMEOUT[Return Timeout Error<br/>→ SERVFAIL]
    SHARED --> RETF[Return to Follower]
    LRU -->|Eviction| EVICT[OnEvict: ErrEvicted<br/>+ close done channel<br/>→ SERVFAIL for waiters]
    classDef start fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef leader fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef follower fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef err fill:#fee2e2,stroke:#ef4444,color:#991b1b
    class Q,JOIN start
    class EXEC,RESULT,CLONE,DONE,RETL leader
    class LRU,WAIT,SHARED,RETF follower
    class TIMEOUT,EVICT err
```

## DNS64 Synthesis

```mermaid
graph TD
    Q[AAAA Query] --> RESOLVE[Resolve AAAA]
    RESOLVE --> HASAAAA{Has AAAA?}
    HASAAAA -->|Yes| RETAAAA[Return AAAA]
    HASAAAA -->|No| RESA[Secondary A query<br/>response cache first<br/>+ singleflight dedup]
    RESA --> HASA{Has A?}
    HASA -->|No| RETNO[Return Empty]
    HASA -->|Yes| SYNTH[Embed IPv4 into<br/>NAT64 Prefix<br/>RFC 6052 Sec 2.2]
    SYNTH --> TTL["TTL capped at min(A, SOA, 600s)<br/>synthetic AAAA carries no AD"]
    TTL --> RETSYNTH[Return Synthetic AAAA]
    classDef start fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef out fill:#d1fae5,stroke:#10b981,color:#064e3b
    class Q start
    class RESOLVE,RESA,SYNTH,TTL proc
    class RETAAAA,RETSYNTH,RETNO out
```

> Prefix `64:ff9b::/96` (well-known); supports /32,/40,/48,/56,/64,/96 embedding layouts (RFC 6052 Figure 1).

## Ruleset Engine

```mermaid
graph LR
    subgraph Load
        CFG[Config Rules] --> DOM[Domain Rules<br/>TLD+1 Suffix]
        CFG --> IP[IP CIDR Rules<br/>Binary Radix Trie]
    end
    subgraph Match
        Q[Query] --> DOMQ[Domain Lookup<br/>in-memory suffix map]
        Q --> IPQ[IP Lookup<br/>O-128 Trie Walk]
        DOMQ --> TAGS[Collect Tags]
        IPQ --> TAGS
    end
    TAGS --> USE{Usage}
    USE -->|Upstream| ROUTE[Route to Matching Server]
    USE -->|Zone| FILTER[Filter Zone Rules<br/>by Client Tags]
    classDef start fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef out fill:#d1fae5,stroke:#10b981,color:#064e3b
    class CFG,Q start
    class DOM,IP,DOMQ,IPQ,TAGS,USE proc
    class ROUTE,FILTER out
```

## Latency Probing

```mermaid
graph TD
    QUERY[Cache Hit<br/>with A/AAAA Records] --> EXTRACT[Extract All IPs<br/>from Answer Section<br/>skip loopback/private/link-local]
    EXTRACT --> BATCH[Batch lookup<br/>in-memory latency map]
    BATCH -->|All Cached| SORT[Sort Records<br/>by Latency ASC]
    BATCH -->|Some Missing| PROBE[Background Probe<br/>per-IP concurrent]

    PROBE --> STEPS[Run probe steps in config order<br/>first success returns<br/>elapsed from start]
    STEPS --> ICMP[ICMP Ping<br/>privileged raw socket]
    STEPS --> TCP[TCP Connect<br/>configurable port]
    STEPS --> UDP[UDP Send + Read<br/>single-byte datagram]
    STEPS --> HTTP[HTTP HEAD<br/>port 80]
    STEPS --> HTTPS[HTTPS HEAD<br/>port 443 · TLS]
    STEPS --> HTTP3[HTTP3 HEAD<br/>port 443 · QUIC]
    STEPS --> DNS[DNS Query<br/>UDP:53 · ID match]
    STEPS --> DNSTCP[DNS Query<br/>TCP:53 · length-prefixed]

    ICMP --> SUCC{Any success?}
    TCP --> SUCC
    UDP --> SUCC
    HTTP --> SUCC
    HTTPS --> SUCC
    HTTP3 --> SUCC
    DNS --> SUCC
    DNSTCP --> SUCC
    SUCC -->|Yes| LAT[Take first successful step's elapsed]
    SUCC -->|No| MAX[MaxInt64<br/>treated as unreachable]
    LAT --> SMOOTH[EWMA smoothing<br/>unbiased integer EWMA · α=1/2<br/>first probe stored directly]
    SMOOTH --> STORE[Store latency map<br/>Per-IP, shared across domains]
    MAX --> STORE
    STORE --> SORT
    SMOOTH -.->|Next probe round<br/>after ≥60s (min interval)| PROBE

    SORT --> RETURN[Return Sorted Answer<br/>Fastest IP First]
    classDef start fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef proto fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef out fill:#e2e8f0,stroke:#64748b,color:#1e293b
    class QUERY start
    class EXTRACT,BATCH,PROBE,STEPS,SUCC,LAT,MAX,SMOOTH,STORE,SORT proc
    class ICMP,TCP,UDP,DNS,DNSTCP,HTTP,HTTPS,HTTP3 proto
    class RETURN out
```

> Aggregation semantics: probe steps run in config order, and the **cumulative elapsed time of the first successful step** is that IP's latency
> (not the minimum across steps). On a cache hit, `sortAnswerByLatency` reorders A/AAAA by ascending latency.
>
> **NS/Root probing** (`ProbeNSAddrs`): fixed two steps `dns:53 → dns-tcp:53`, config not read.
> Sends a real DNS query (root A); any response (NOERROR/NXDOMAIN/REFUSED/SERVFAIL) counts as success,
> validating the QR bit and message ID per RFC 5452 §4.2. **No ping step** — under chained first-win, most public NS servers'
> ICMP replies would short-circuit the real DNS measurement.
>
> **SRTT smoothing** (`UpdateLatency`): before writing, history is merged with an unbiased integer EWMA
> `srtt = ((N-1)·srtt + rtt) / N`, `DefaultLatencyProbeSmoothFactor = 2` (α=1/2) —
> resists single-sample jitter; the instantaneous RTT of a chained first-win no longer directly pollutes the ordering. First probes / expired entries (3 days)
> are stored directly; failed probes write nothing, keeping the old smoothed value.

## Connection Pooling and Protocol Negotiation

```mermaid
graph LR
    subgraph Client
        Q[Query] --> ROUTE{Route}
        ROUTE -->|UDP| SPOOF{SpoofGuard /<br/>HopGuard?}
        SPOOF -->|Yes| MULTI["Multi-Read<br/>key=addr|proxy|ttl (hopguard)<br/>hopguard-only: collect discipline while learning<br/>armed → TTL-gated first datagram"]
        SPOOF -->|No| UDP[UDP Exchange]
        ROUTE -->|TCP| POOL[TCP Connection Pool<br/>RFC 7766 Pipelining]
        POOL -->|SplitGuard| SEG[Segmented Write<br/>1-4 byte chunks]
        POOL -->|Normal| TCP[TCP Exchange]
        ROUTE -->|TLS| DOT[DoT Pool<br/>TLS 1.3 · Session Resume]
        ROUTE -->|QUIC| DOQ[DoQ Pool<br/>0-RTT · Address Validation<br/>mTLS armed: no 0-RTT · Retry mark post-handshake]
        ROUTE -->|HTTPS| DOH[DoH<br/>HTTP/2 · TLS 1.3]
        ROUTE -->|HTTP3| DOH3[DoH3<br/>HTTP/3 · QUIC · 0-RTT<br/>mTLS armed: serve post-handshake only]
        ROUTE -->|DTLS| DTLS[DTLS<br/>DTLS 1.3 · PMTU Truncate]
        ROUTE -->|DNSCrypt| DCRYPT[DNSCrypt<br/>X-Wing PQ · XChaCha20]
        ROUTE -->|TLCP| TLCP[TLCP DoT<br/>SM2/SM3/SM4 · Session Cache]
        ROUTE -->|HTTP-TLCP| TLCPDOH[TLCP DoH<br/>SM2/SM3/SM4 · HTTP/2]
        ROUTE -->|DTLCP| DTLCP[DTLCP<br/>SM2/SM3/SM4 · PMTU Truncate]
    end
    MULTI --> UP[Upstream]
    UDP --> UP
    SEG --> UP
    TCP --> UP
    DOT --> UP
    DOQ --> UP
    DOH --> UP
    DOH3 --> UP
    DTLS --> UP
    DCRYPT --> UP
    TLCP --> UP
    TLCPDOH --> UP
    DTLCP --> UP
    classDef query fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef route fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef proto fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef gm fill:#f3e8ff,stroke:#a855f7,color:#4c1d95
    classDef ext fill:#e2e8f0,stroke:#64748b,color:#1e293b
    class Q query
    class ROUTE,SPOOF route
    class MULTI,UDP,POOL,SEG,TCP,DOT,DOQ,DOH,DOH3,DTLS,DCRYPT proto
    class TLCP,TLCPDOH,DTLCP gm
    class UP ext
```

> Three pool types (`server/transport/pool/`): TCP/DoT/DTLS/TLCP/DTLCP use
> **ConnPool**, UDP/DNSCrypt-UDP use **UDPPool** (nonce-prefix MatchKey routing),
> DoQ uses the **QUIC connection pool** — DNSCrypt TCP is per-query
> (draft §5.4.4), so no raw-frame pool remains; DoH/DoH3/HTTP-TLCP use the
> HTTP transport cache.
>
> **Unified three-tier caps** (per pool instance): per-key 8 connections × per-conn 16 in-flight × **global 512
> live connections** (`DefaultMaxPoolTotalConns`). When exceeded, `dialAndAdd` triggers
> `evictOne` eviction: dead connections → idle LRU → any LRU (`lastUsed` timestamps, close
> outside the lock). Idle reaping UDP 30s / TCP 60s. Server-side concurrency caps all derive from
> `DefaultServerGoroutineLimit` (256); QUIC connection admission 128.

> **Saturation semantics**: pool saturation errors (capacity / connection count / shutdown sentinel) fail fast immediately, never
> falling back to per-query dialing + full handshake that would bypass the caps (plain and the four secure transports share this discipline;
> the DNSCrypt exception is justified in a comment — the pool must not become a new failure mode). Outbound connected UDP sets
> IP_RECVERR on Linux: ICMP from an unreachable upstream wakes the read immediately instead of burning the whole query timeout.

## SOCKS5 Proxy Path

```mermaid
graph LR
    Q[Query] --> PROXY{Proxy?}
    PROXY -->|No| POOL["Pooled Direct<br/>key=addr (+|ttl hopguard)"]
    PROXY -->|Yes| POOLP["Pooled Proxied<br/>key=addr|proxy (+|ttl hopguard)"]
    POOLP -->|TCP family| TCPR[Relay TCP<br/>Socks Handshake<br/>once per connection]
    POOLP -->|UDP family| UDPR[UDP ASSOCIATE<br/>relay binding<br/>once per socket]
    POOL --> UP[Upstream]
    TCPR --> UP
    UDPR --> UP
    classDef query fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef ext fill:#e2e8f0,stroke:#64748b,color:#1e293b
    class Q query
    class PROXY,POOL,POOLP,TCPR,UDPR proc
    class UP ext
```

> All 12 protocol clients support SOCKS5: proxied and direct connections share the pool machinery, with the proxy
> identity in the key (`addr|proxy`); hopguard's TTL-capturing sockets append a
> `|ttl` suffix to the key. dialFunc establishes the SOCKS5 ASSOCIATE/TCP relay — the handshake
> happens once per socket, not per query. Certificate fetching (UDP+TCP) is likewise proxied and pooled. Bare dialing
> is kept only as a fallback when the pool is unavailable. **Guard compatibility**: spoofguard/splitguard/
> poisonguard are fully supported (content/TCP-layer mechanisms are transport-agnostic; poisonguard goes through
> the recursive proxy chain via `recursiveProxyURL`); hopguard degrades (SOCKS5 relays carry no IP
> TTL metadata — warning + no-TTL mode, with spoofguard providing content-level protection as the backstop).

## Shared-Port Protocol Multiplexing (demux)

```mermaid
graph TD
    subgraph TCPSHARE["Shared TCP port (e.g. 20853 DoT+TLCP-DoT / 20443 DoH+TLCP-DoH+DNSCrypt)"]
        TC["TCP accept"] --> SNIFF["internal/demux DetectTCPProtocol<br/>read 5-byte record header · 10s read timeout<br/>bufferedConn replays read bytes"]
        SNIFF -->|"Version byte 0x03"| TLS["TLS server<br/>DoT / DoH"]
        SNIFF -->|"Version byte 0x01"| TLCP["TLCP server<br/>TLCP-DoT / TLCP-DoH"]
        SNIFF -->|"Other first byte"| DCT["DNSCrypt TCP"]
    end
    subgraph UDPSHARE["Shared UDP port (e.g. 20853 DoQ+DTLS+DTLCP / 20443 DoH3+DNSCrypt)"]
        DG["UDP first datagram"] --> PLAIN{"Plaintext DNS query shape?<br/>QR=0 · QD=1 · AN=NS=0"}
        PLAIN -->|"Yes (plaintext cert fetch etc.)"| FALL["DNSCrypt fallback"]
        PLAIN -->|No| QUIC{"First byte >= 0xC0<br/>and length >= 1200?"}
        QUIC -->|"Yes"| Q["QUIC<br/>DoQ / DoH3"]
        QUIC -->|No| DTLS{"First byte 0x14-0x18<br/>version 0xFEFF/0xFEFD/0xFEFC?"}
        DTLS -->|"Yes"| D["DTLS"]
        DTLS -->|No| DTLCP{"Version 0x0101?"}
        DTLCP -->|"Yes"| DL["DTLCP"]
        DTLCP -->|No| FALL
    end
    TLS --> DISPATCH
    TLCP --> DISPATCH
    DCT --> DISPATCH
    Q --> DISPATCH
    D --> DISPATCH
    DL --> DISPATCH
    FALL --> DISPATCH["server/protocol/shared dispatch<br/>UDP: addrKey zero-alloc key · PacketBufPool pooled buffers<br/>peerProto cached per client (≤65536)<br/>60s idle reaping"]
    classDef io fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef proto fill:#d1fae5,stroke:#10b981,color:#064e3b
    class TC,DG io
    class SNIFF,PLAIN,QUIC,DTLS,DTLCP,DISPATCH proc
    class TLS,TLCP,DCT,Q,D,DL,FALL proto
```

> Detection is deliberately conservative (a false positive would steal datagrams from the DNSCrypt fallback — its plaintext certificate fetch has a nearly random first byte):
> the plaintext DNS query shape is checked first and falls through to the underlying fallback; QUIC Initial is always ≥1200 bytes (RFC 9000 §14),
> and the length floor rules out collisions with plaintext DNS random IDs. Detection results are cached per client address (`peerProto`).
>
> **QUIC Retry allowlist is per-shard**: each shard's DoQ/DoH3 handler holds its own transport's
> address-validation cache as a parameter (not relayed through a server field) — under multiple shards a last-wins overwrite would make
> clients on the other shards pay one Retry round-trip per connection (RFC 9000 §8.1.1). The TCP demux
> accept loop Warns + backs off and retries on non-temporary errors (no longer silently exiting the whole shared port); temporary errors
> (EMFILE etc.) also back off.
>
> Per-client queues and saturation semantics (after the 2026-09 fix): DNSCrypt/DTLCP queues hold 256 packets (replacing the kernel socket buffer
> the dedicated listener had), worker semaphore 64; on saturation, processing happens **inline** in the client's own drain goroutine
> (aligned with dedicated's handleSaturated — never drop packets, never block the dispatch loop); drops
> carry atomic counters + sampled Warn. Measured QPS/latency/tail match dedicated ports.

## Protocol Comparison: Standard Crypto vs GM

```mermaid
graph TD
    subgraph Standard[Standard crypto stack]
        TLS[TLS 1.3<br/>ECDSA + AES-GCM + SHA-256] -->|TCP encrypted| DOT[DoT RFC 7858]
        TLS -->|TCP + HTTP| DOH[DoH RFC 8484]
        TLS -->|UDP adaptation| DTLS[DTLS 1.2/1.3 RFC 8094]
        DTLS -->|UDP encrypted| DOD[DoD DNS over DTLS]
    end
    subgraph GM[GM crypto stack GB/T 38636 · GM/T 0128]
        TLCP[TLCP<br/>SM2 + SM4-GCM + SM3] -->|TCP encrypted| TLCPDOT[TLCP DoT]
        TLCP -->|TCP + HTTP| TLCPDOH[TLCP DoH]
        TLCP -->|UDP adaptation| DTLCP[DTLCP GM/T 0128]
        DTLCP -->|UDP encrypted| DTLCPDOD[DTLCP DoD]
    end

    TLS -.->|Crypto primitive substitution<br/>ECDSA→SM2<br/>AES-GCM→SM4-GCM<br/>SHA-256→SM3| TLCP
    DTLS -.->|Crypto primitive substitution<br/>DTLS→DTLCP| DTLCP

    classDef std fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef gm fill:#f3e8ff,stroke:#a855f7,color:#4c1d95
    classDef proto fill:#d1fae5,stroke:#10b981,color:#064e3b
    class TLS,DTLS std
    class TLCP,DTLCP gm
    class DOT,DOH,DOD,TLCPDOT,TLCPDOH,DTLCPDOD proto
```

## DNSCrypt Key Management

```mermaid
graph TD
    START[Server Start] --> GEN[Generate Initial Cert Pair<br/>Classical + PQ<br/>Ed25519 Signing Key]
    GEN --> TICKET["Derive Ticket Key<br/>random per run (memory-only)<br/>ring: current + previous<br/>ticket-key-id = SHA-256(TK)[0:4]"]
    TICKET --> SERVE[Begin Serving]
    SERVE --> RENEW{8h Ticker}
    RENEW -->|fire| UPDATE[updateKeys<br/>mint new cert pair<br/>prepend newest first]
    UPDATE --> ROTTK[rotateTicketKey<br/>fresh ticket key per renewal tick<br/>superseded generation dropped]
    ROTTK --> PURGE[Purge Expired Keys<br/>30s ticker<br/>NotAfter only<br/>no overlap grace]
    PURGE --> RESETCACHE[Reset Shared Key Cache<br/>old X25519 keys invalidated]
    RESETCACHE --> SERVE
    SERVE --> PERSIST[State persistence<br/>dnscryptstate · re-mint after restart<br/>config key change → discard state]
    classDef start fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef ok fill:#d1fae5,stroke:#10b981,color:#064e3b
    class START start
    class GEN,TICKET,RENEW,UPDATE,PURGE,RESETCACHE,PERSIST proc
    class SERVE ok
```

> Certificate TTL 24h, rotation ticker 8h (8h < 24h naturally forms an overlap window of current + previous). The ticket key
> is **not rotated with certificates** (tickets are cached by clients; key drift would break resumption).

## DNSCrypt Encryption Flow

A single flowchart covers all three session modes (Classical / PQ initial / PQ resumption), sharing the padding, encryption/decryption, and response paths:

```mermaid
graph TD
    C[Client] --> MODE{Session mode}
    MODE -->|Classical| GENKEY[Generate Ephemeral<br/>X25519 Key Pair<br/>or reuse cached key pair]
    MODE -->|PQ initial| CERT[Fetch PQ Cert<br/>1320B via TXT query<br/>Ed25519 signature verify]
    MODE -->|PQ resumption| RESUME[Build Resumed Query<br/>PQResumeMagic 8B<br/>Ticket + ClientNonce 12B]
    GENKEY --> CLQUERY[Build Query<br/>ClientMagic 8B<br/>ClientPk 32B<br/>ClientNonce 12B]
    GENKEY --> CLKEY[SharedKey = X25519<br/>ClientSk x ResolverPk]
    CERT --> ENCAP[X-Wing Encapsulate<br/>ResolverPk 1216B<br/>→ Ciphertext 1120B<br/>→ SharedSecret 32B]
    ENCAP --> HKDF[HKDF-SHA256 Derive<br/>cert-context + ciphertext]
    HKDF --> PQQUERY[Build PQ Query<br/>ClientMagic 8B<br/>Ciphertext 1120B<br/>ClientNonce 12B]
    CLQUERY --> PAD
    CLKEY --> PAD
    RESUME --> PAD
    PQQUERY --> PAD
    PAD["ISO/IEC 7816-4 Padding<br/>Classical: target minQueryLen<br/>initial 512 · TC doubles ≤4096<br/>EWMA shrink ≥512 (halve when mean below half the budget)<br/>PQ: initial ≥64B · resumption max(minQueryLen, 256)<br/>TCP fallback after 7 retries"]
    PAD --> ENCRYPT[XChaCha20-Poly1305 Encrypt<br/>Nonce = ClientNonce + Zeroes 12B]
    ENCRYPT --> SEND[Send to Resolver]

    SEND --> SRECV[Resolver Receives]
    SRECV --> SMAGIC{ClientMagic<br/>Match Cert?}
    SMAGIC -->|No| REJECT[Silent Drop]
    SMAGIC -->|Yes| SDECRYPT{Query type}
    SDECRYPT -->|Classical| SDH[Compute SharedKey<br/>X25519 ClientPk x ResolverSk<br/>SharedKeyCache 2048 LRU]
    SDECRYPT -->|PQ initial| SDECAP[X-Wing Decapsulate<br/>Ciphertext x ResolverSk<br/>→ SharedSecret 32B]
    SDECRYPT -->|PQ resumption| SOPEN[Open Ticket<br/>verify cert-context<br/>Derive SharedKey]
    SDH --> SUNPAD[Decrypt + Verify<br/>+ Unpad]
    SDECAP --> SKDF[HKDF-SHA256 Derive<br/>SharedKey]
    SKDF --> SUNPAD
    SOPEN --> SUNPAD
    SUNPAD --> SPROCESS[Process DNS Query]

    SPROCESS --> SRESP[Build DNS Response]
    SRESP --> SPAD[Deterministic Padding<br/>SHA-256 SharedKey+ClientNonce<br/>Multiple of 64 bytes]
    SPAD --> SENCRYPT[Encrypt Response<br/>ResolverMagic 8B<br/>Nonce 24B + Poly1305 Tag]
    SENCRYPT --> SBUDGET{UDP Budget?}
    SBUDGET -->|OK| TICKET{Include<br/>Resumption Ticket?}
    SBUDGET -->|Response over budget| STRUNCATE[Truncate + Set TC]
    TICKET -->|Yes · PQ only| BUILDCTL[Build Control Block<br/>PQDR Magic 4B + Version 1B<br/>TicketLifetime 4B + TicketLen 2B<br/>+ Sealed Ticket]
    BUILDCTL --> CTLBUDGET{Ticket fits<br/>budget?}
    CTLBUDGET -->|Yes| SSEND[Send to Client]
    CTLBUDGET -->|No| WITHHOLD[Withhold Ticket<br/>Send Response without TC]
    TICKET -->|No| SSEND

    SSEND --> CLIENT[PQ: Client Stores Ticket<br/>for Resumption · valid 600s]
    CLIENT --> RESUME

    classDef client fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef server fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef ticket fill:#f3e8ff,stroke:#a855f7,color:#4c1d95
    classDef reject fill:#fee2e2,stroke:#ef4444,color:#991b1b
    class C,MODE,GENKEY,CLQUERY,CLKEY,CERT,ENCAP,HKDF,PQQUERY,RESUME,PAD,ENCRYPT,SEND,CLIENT client
    class SRECV,SMAGIC,SDECRYPT,SDH,SDECAP,SOPEN,SKDF,SUNPAD,SPROCESS,SRESP,SPAD,SENCRYPT,SBUDGET,SSEND server
    class TICKET,BUILDCTL,CTLBUDGET,WITHHOLD ticket
    class REJECT,STRUNCATE reject
```

> PQ ClientMagic = first 8 bytes of SHA-256(pq_public_key) (if the first 7 bytes are all zero or equal PQResumeMagic,
> flip the first byte to stay out of the QUIC first-byte range). The ticket is sealed by `ticketKey` with XChaCha20-Poly1305;
> plaintext 86B: resume-secret(32) + es-version(2) + client-magic(8) + serial(4) + ts-end(4) +
> expiry(4) + profile-ext-hash(32).

### DNSCrypt Replay Protection (server side)

```mermaid
graph TD
    RECV["DNSCrypt UDP query arrives"] --> RKEY["replayCache count lookup<br/>key = client-magic + client-nonce/2<br/>+ client-pk prefix"]
    RKEY --> RCNT{"Occurrences <= 3<br/>within 10s window?"}
    RCNT -->|"Yes (UDP retransmit legitimate)"| DEC["Enter normal decryption flow"]
    RCNT -->|"No (same ciphertext replayed)"| DROP["Silent drop"]
    classDef io fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef ok fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef reject fill:#fee2e2,stroke:#ef4444,color:#991b1b
    class RECV,RKEY io
    class DEC ok
    class DROP reject
```

> Replay cache (`server/protocol/dnscrypt/server.go`): LRU capped at
> `DefaultDNSCryptReplayCacheSize` (8192) entries, window
> `DefaultDNSCryptReplayWindow` (10s); repeated ciphertexts beyond `DefaultDNSCryptReplayAllow` (3)
> occurrences are dropped outright — UDP retransmission is legitimate, flooding the same datagram is not.

## Anonymized DNSCrypt Relay (RelayPolicy)

```mermaid
graph TD
    PKT[Encrypted query with<br/>anon-magic prefix<br/>0xff×8 0x00 0x00 + 16B IP + 2B port] --> LEN[Length gate<br/>inner size ≤ encapsulated cap]
    LEN --> GATES{Ordered relayGate chain<br/>slice order = precedence}
    GATES -->|target address| ADDR["config.CompiledRelayPolicy.CheckAddress<br/>allow wins → deny → §10.3 floor<br/>→ private/loopback (default posture)"]
    GATES -->|target port| PORT["PortAllowed: allow → deny<br/>→ default 443 posture"]
    GATES -->|not self| SELF["isSelf: own-port + interface snapshot<br/>refresh 30s, failed refresh keeps the snapshot"]
    GATES -->|QUIC confusion + nested relay| CONF[QUIC-v1 magic rejected ·<br/>nested anon-magic rejected]
    ADDR -->|pass| FWD[relaySockets free list<br/>UDP hop to the validated target]
    PORT -->|pass| FWD
    SELF -->|pass| FWD
    CONF -->|pass| FWD
    ADDR -->|deny| DROP["Drop — per-gate Debug reason<br/>(no response to the sender)"]
    PORT -->|deny| DROP
    SELF -->|deny| DROP
    CONF -->|deny| DROP
    FWD --> RESP[Response only from the exact target source<br/>≤ the encapsulated query size<br/>anti-amplification]
    RESP --> CERT[Relayed certificate responses cached<br/>1000 entries / 600s, tid re-stamped]
    SAT[Saturated worker pool] -->|relay query| DROPQ[Drop — a full upstream round trip<br/>is never cheap work<br/>dedicated + shared-port paths alike]
    classDef gate fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef pass fill:#d1fae5,stroke:#10b981,color:#064e3b
    classDef drop fill:#fee2e2,stroke:#ef4444,color:#7f1d1d
    class ADDR,PORT,SELF,CONF gate
    class FWD,RESP,CERT pass
    class DROP,DROPQ drop
```

> The `anonymized` rider on the dnscrypt listener forwards the encapsulated query opaquely — never decrypted,
> never cached (draft-denis-dprive-dnscrypt §10).  The destination policy is ONE shared
> `config.RelayPolicy` compiled once (`CompiledRelayPolicy`) and consumed by both relay roles (this one and
> the ODoH relay): ACL vocabulary, allow-wins semantics, fail-closed default posture (public global unicast,
> §10.3 floor, port 443).  TCP and UDP clients share the same validation core; the upstream hop is always UDP.

## ODoH (RFC 9230) — Target and Relay

```mermaid
graph TD
    subgraph Target["Target mode (the three families publish the same ObliviousDoHConfigs)"]
        REQ["POST {paths.target}<br/>application/ohttp-message"] --> DEC["HPKE open (shared key identity:<br/>certificate.odoh mints ONE keypair/Rotator)"]
        DEC -->|unknown key_id| E401[401 → client refetches configs]
        DEC -->|ok| DNS[query → ServeDNS → answer]
        DNS --> ENC["HPKE seal to the client's key<br/>2xx application/ohttp-message<br/>DNS failures stay inside the body"]
    end
    subgraph Relay["Relay mode (paths.relay)"]
        RREQ["targethost + targetpath<br/>rebuilt into the next hop"] --> VAL["CompiledRelayPolicy — the SAME gate<br/>as the DNSCrypt relay"]
        VAL -->|deny| E403[403 + Proxy-Status<br/>http_request_denied]
        VAL -->|pass| FWD2["Fresh header set — no client header<br/>reaches the target (§4.5)"]
        LOOP["target = this relay's own authority"] --> E508[508 Loop Detected]
        FWD2 --> PASS["Status forwarded unmodified<br/>(+Proxy-Status received-status)<br/>2xx without the media type → 502"]
    end
    FAM["Three per-family sites, ONE target:<br/>odoh entry (TLS standalone or DoH rider) ·<br/>odoh rider on http3 · odoh rider on http-tlcp"]
    FAM --> REQ
    FAM --> RREQ
    classDef http fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef sec fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef drop fill:#fee2e2,stroke:#ef4444,color:#7f1d1d
    class REQ,RREQ,FAM http
    class DEC,ENC,DNS,VAL,FWD2,PASS sec
    class E401,E403,E508 drop
```

> The server side is three independent per-transport-family sites declared in `server.listeners[]`, each with its
> own mode (target/relay/dual), endpoint paths, and relay policy; the HPKE key identity is shared by all three
> (`certificate.odoh`), so every transport publishes the same ObliviousDoHConfigs.  The upstream client
> (`server/transport/odoh`) rides injected hop builders; each retry re-seals with a fresh HPKE nonce.
> The relay destination gate is the shared `CompiledRelayPolicy` — the two relay roles cannot drift.

## Synchronous Statistics Recording

```mermaid
graph LR
    REQ[Stats middleware<br/>qctx.Result → RequestRecord] -->|Synchronous · in request path| ATOMIC["Atomic counters<br/>result×protocol · rcode×dnssec×poison<br/>latency histogram"]
    REQ --> TOPK[Non-hit results<br/>per-RCODE top-N domains<br/>bounded sharded topk.Map]
    TOPK --> DONE[Done<br/>no channel · no background goroutine<br/>reset on restart]
    QUERY[zjdns.stats CH TXT] --> SNAP[Lock-free snapshot<br/>O(1) counters]
    SNAP --> TXT["TXT lines: totals + latency / results /<br/>rcodes / protocols / dnssec / poisoned"]
    RQ[zjdns.stats.rcode CH TXT] --> TOPN[Top-10 per RCODE]
    TOPK --> TOPN
    TOPN --> RTXT["TXT lines labelled by RFC 1035 mnemonic:<br/>name=count …"]
    classDef io fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    classDef proc fill:#fef3c7,stroke:#f59e0b,color:#78350f
    classDef done fill:#d1fae5,stroke:#10b981,color:#064e3b
    class REQ,QUERY,RQ io
    class ATOMIC,TOPK,SNAP,TXT,TOPN,RTXT proc
    class DONE done
```

> Statistics are a purely synchronous in-memory implementation (`internal/stats`): lock-free atomic counters plus a
> sharded topk journal; no buffered channels, no batch flushes, no overload drops. Middleware only sets the
> `qctx.Result` classification (hit/miss/stale/zone/any/acl/special/rejected/blocked/badcookie/error); the `Stats`
> middleware (outermost) generates the single RequestRecord from it, deriving the DNSSEC class from the resolution
> result (secure = validated, bogus = a validation-verdict EDE, insecure = no verdict). The clear endpoints
> `zjdns.stats.clear` / `zjdns.querylog.clear` / `zjdns.cache.clear` / `zjdns.latency.clear` are loopback-only and
> answer with the count each dropped.

## JSON API (Google /resolve schema)

```mermaid
flowchart TD
    G["GET /resolve?name=...&type=...<br/>or /dns-query?name=..."] --> H{"Accept:<br/>application/dns-json?"}
    H -- "no (wildcard ≠ signal)" --> DOH["DoH wire handler<br/>(RFC 8484: dns param / POST)"]
    H -- yes --> P["Parse parameters<br/>name (required, IsName)<br/>type (number or mnemonic)<br/>cd/do (empty/0/false/1/true)<br/>edns_client_subnet (IP/prefix,<br/>bare = host route)<br/>ct, random_padding ignored"]
    P -- "invalid" --> E400["400 {"error": ...}"]
    P --> Q["One IN question, RD+AD-understanding set<br/>EDNS(0), CD/DO per params"]
    Q --> CHAIN["Middleware chain<br/>(ACL, zone, Special, cache —<br/>same path as every query)"]
    CHAIN --> R["Render: Status/TC/RD/RA/AD/CD<br/>Question/Answer/Authority/Additional<br/>EDE options → Comment<br/>RD/CD from request, rest from response"]
    R --> HDR["Content-Type: application/dns-json<br/>Vary: Accept<br/>Cache-Control (private, when ECS scope ≠ 0)<br/>Access-Control-Allow-Origin: *"]
    DOH --> W["application/dns-message wire"]

    subgraph sites["Serving sites (independent per family)"]
        S1["https: rider (path opt-in)<br/>or standalone json listener"]
        S2["http3: json3 rider"]
        S3["http-tlcp: json-tlcp rider<br/>(SNI credential via tlcp.ServerName)"]
    end
    sites -.-> G
```

Notes:
- The trigger is ONLY `Accept: application/dns-json` (Cloudflare's dispatch
  contract); a wildcard `Accept` is not the signal, an RFC 8484 wire GET (a
  `dns` parameter) is never claimed, and `Vary: Accept` rides responses both
  ways (RFC 9111 §4.1).
- A pre-packed cache hit is unpacked for rendering and keeps the AD bit the
  pre-packed builder gated (RFC 6840 §5.8); the CHAOS/Special layer answers
  `localhost` without an upstream.
- A DNS failure stays inside a 200 body (`"Status": 2/3`); an API-level
  failure is `{"error": ...}` under `application/dns-json` (400/500).
- Upstream (`upstreams[].proto: "json"`): GET with the same parameters, the
  document decoded back into a `*dns.Msg` — provider quirks (Google's
  lowercase TypeCovered, raw TXT; Cloudflare's missing trailing dot, root
  owner `""`) are normalized in `server/transport/tls/jsonapi.go`.
