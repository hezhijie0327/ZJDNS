# statestore migration adapter

`internal/statestore` unifies the four per-module state files into one
spillfile-backed store with namespace-scoped views.  This note is the wiring
manual for the migration (the package itself is complete and tested; the
wiring described below has landed: `features.state_file` + `UnifiedStateFile`,
`cache.NewUnified`, `resolver.Config.StateStore`, `dnscrypt.NamespaceStore`,
and `server/state_store.go` — the legacy per-module paths stay active when
the unified path is unset).

## Design

| Decision | Detail |
|----------|--------|
| On-disk format | spillfile v2 **unchanged** — the ns_id / v3 header variant from the design sketch was dropped in favour of the simplified prefix scheme |
| Record key | `ns + "\x00" + moduleKey` — namespaces cluster in the sorted order; binary search, sparse index and Compact need no changes |
| Injection safety | `Store.Namespace` rejects empty names and names containing `\x00`, so splitting on the first `\x00` is unambiguous (module keys may contain further `\x00` bytes — cache keys do) |
| Sharing | one file handle, one `spillfile.AsyncWriter`, one negative-miss cache across all namespaces |
| Hot-path cost | one small string allocation per Get/Put/Indexed/Enqueue (prefix concat); unavoidable because spillfile retains key strings (tail map, miss memo).  Benchmarks: `BenchmarkNamespaceGetHit` / `BenchmarkNamespacePut` vs spillfile's `BenchmarkGetSorted` / `BenchmarkPut` |

## Canonical namespaces (`migrate.go` constants)

| Namespace | Key space | Legacy file |
|-----------|-----------|-------------|
| `cache` | `cacheKey.encode()` output | `cache.state_file` (entries spill) |
| `latency` | upstream IP string | `cache.latency.state_file` |
| `delegation` | zone name | `cache.delegation.state_file` |
| `dnscrypt` | fixed key `state` | `certificate.dnscrypt.state_file` |

## Import adapters (`migrate.go`)

- `ImportV2(dest, ns, legacyPath) (int, error)` — re-puts every record of a
  legacy spillfile v2 store under `ns` (keys keep their module encoding).
  O(1) transient memory (Entries metadata + per-record Get).
- `ImportDNSCryptState(dest, legacyPath) (bool, error)` — stores the legacy
  `[1B ver][96B identity][2B len][windows]` file as one record under
  `dnscrypt`/`state`; wire is `identity(96B) || windows` (the legacy version
  and length fields are dropped).  `(false, nil)` when the file does not
  exist.

Both leave the legacy file in place — **the caller renames it** (`.imported`
suffix) after a successful import so a crash mid-migration loses nothing.
The rename should happen after the first successful `Close` of the unified
store, not immediately after import.

## Wiring plan

### Config (`config/config.go`)

Add one path setting for the unified file, e.g.
`FeatureFlags.Cache.StateFile` — or keep the four existing `state_file`
options as migration sources and introduce `cache.unified_state_file`.  The
four legacy paths keep their meaning as import inputs; once no legacy file
is present they can be deprecated.

### Server wiring (`server/server.go`, `server/resolver_init.go`)

- Open one `statestore.Open(path)` early in `New` (or in
  `cache.New`'s callers) and pass it to both `cache.New` and
  `initDNSResolver` (add a `StateStore *statestore.Store` field to
  `Recursive.Config` alongside `DelegationSpillPath`).
- Run the import sequence once, before the module warm-ups, guarded by the
  legacy files' existence:

```text
1. ImportV2(store, "cache", cacheStatePath)        → rename + ".imported"
2. ImportV2(store, "latency", latencyStatePath)    → rename + ".imported"
3. ImportV2(store, "delegation", delegationPath)   → rename + ".imported"
4. ImportDNSCryptState(store, dnscryptStatePath)   → rename + ".imported"
```

- Shutdown: replace the per-store flush/close calls with one
  `store.Close(ctx)` (drains the shared writer, then fsync + close).  In
  `server/tasks.go` `shutdownServer` this replaces `cc.Flush()` +
  `s.dnsResolver.FlushDelegationSpill()` + `zdnsutil.CloseWithLog(...)` for
  the disk tier (the memory tiers still flush via `cc.Flush()`), and the
  resolver's own `closeDelegationSpill` hook disappears.

### Cache (`cache/spill.go`, `cache/latency_spill.go`, `cache/store.go`)

- `loadSpill` / `loadLatencySpill` take a `*statestore.Namespace` instead of
  opening their own `spillfile.Store`; field types change
  `spill *spillfile.Store` → `ns *statestore.Namespace`, and the two
  `spillfile.AsyncWriter` fields collapse into
  `ns.AsyncWriter() *statestore.Writer`.
- `getFromSpill` / `getLatencyFromSpill` / `SetOnEvict` enqueues switch to
  the namespace methods (signatures are identical).
- Accessors used by the server (`SpillStore`, `SpillCap`,
  `LatencySpillStore`, `LatencySpillCap`) return the namespace views /
  caps so `server/tasks.go` keeps working.

### Resolver (`server/resolver/delegation_snapshot.go`)

- `loadDelegationSpill` receives the `delegation` namespace; `r.spill` /
  `r.spillW` become one `*statestore.Namespace`.
- `FlushDelegationSpill` keeps its drain-then-Indexed-then-Put logic but
  drops the `spillW.Close(drainCtx)` (the shared writer is drained by the
  owner's `Close`); `closeDelegationSpill` is deleted (the server closes the
  shared store).
- `CompactDelegationSpill` passes its keep predicate through
  `Namespace`-filtered compaction — either keep per-namespace
  `Entries`+`Compact` as today (ns view gives both), or move to
  `Store.Compact` with a `switch ns` predicate if the caps should be applied
  jointly.

### DNSCrypt (`server/protocols.go`, `server/protocol/dnscrypt/persist_file.go`)

- `NewFileStore(path)` keeps its interface but gains a namespace-backed
  variant: `LoadDNSCryptState` reads `dnscrypt`/`state` and re-splits
  `wire[:96]` / `wire[96:]`; `SaveDNSCryptState` Puts the concatenated blobs
  (async write optional — the legacy write was once-per-rotation, a
  synchronous `Put` is fine).
- Once the unified path is active, `persist_file.go`'s own file layout is
  legacy-import only.

### State maintenance (`server/tasks.go`)

- `startStateMaintenance` collapses the three per-store compactions into
  `Store.Compact` calls: `compactSpill(spill, cap)` becomes either
  per-namespace compaction (unchanged logic, namespace view) or one global
  pass whose keep callback dispatches on `ns` to apply each module's cap and
  expiry rule (`ttl.CanServeExpired` for cache/latency, `ttl.IsExpired` for
  delegations).
- The `cachePath == "" && latencyPath == "" && delegationPath == ""`
  early-return becomes a check on the single unified path.

## Semantics kept

- Namespace `Get`/`Put`/`Delete`/`Indexed`/`AsyncWriter.Enqueue` have the
  exact spillfile signatures — call-site diffs are mechanical.
- `Namespace.Warm(topN, keep)` preserves the spillfile.Warm contract
  (newest-topN, coldest-first, live count) but selects from the namespace's
  `Entries` snapshot (spillfile.Warm would let a dominant namespace starve
  the others in the topN cut) and reads wires via `Get` — O(ns records)
  snapshot memory instead of O(topN) heap.
- `Store.Compact` hands its keep callback `(ns, key, ts, ttl)`; records
  without a valid prefix are unreachable and dropped by compaction.
- `Store.Len()` is a full-key scan (spillfile `EntryCount`) — not a
  hot-path counter.

## Verification status

`go test ./internal/statestore/ -v` — 8 tests green (isolation, separator
keys, persistence round-trip, async-writer drain, delete+tombstone+compact,
ImportV2, ImportDNSCryptState, name validation), `-race` clean,
`golangci-lint run` zero warnings.
