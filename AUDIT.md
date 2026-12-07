# AUDIT.md — ZJDNS audit playbook

Reusable playbook for whole-repo ZJDNS audits, covering: parallel package-level audits, cross-dimension scans, Sprint fixes, adversarial fix-surface re-checks (Round C), all-protocol E2E regression, defense injection matrix, benchmark allocation contract.
Execute the next round accordingly: baseline → Phase 1 parallel audit → fixes → Round C re-check → E2E → docs.

Goal: **audit round by round until a round produces no new findings.** Every fix carries a red→green regression test; each round lands new root-cause patterns in §5 (never audit the same mistake twice). No standalone round archives — lessons are backfilled in place into this file (§5 root-cause pattern table); historical fix details live in git log.

## 1. Baseline (start of every round)

```sh
sh scripts/prepare-patches.sh      # patched replacement dirs ready (once per clone)
go build ./...                      # zero compile errors
go test -short ./... -count=1       # all tests (check the exit code; don't pipe to tail)
golangci-lint run                   # zero warnings
go test -bench=. -short -benchtime=500ms -benchmem ./...   # baseline numbers
```

- Focus surface = the commit diff since the previous round (`git log <previous-round-baseline>..HEAD`) — review migration-type commits one by one (historical incidents in eTLS/protocol-stack migrations mostly sit at the seams we introduced ourselves).
- Dependency upgrades don't ride along with an audit: commit them independently first (build+test green), then open the audit round.

## 2. Audit architecture and dimensions

Phase 1: 7 parallel read-only package-level audits (foundation=`internal/*`, domain=`config/cache/edns/zone/ruleset/spillfile`, protocol, upstream, resolver, handler, defense) — each agent reads the previous round's lessons first to avoid duplicate reports.
Phase 2: cross-dimension scan (locks, memory, panic, error wrapping %w, context propagation, goroutine owner, Close idempotence, parameter validation, dead code, performance, architecture layering, logging, doc consistency, constants vs RFC values, RFC reference validity, comment accuracy, declaration order, Go version features, flowchart coverage).
Phase 3: synthesis ranking → Sprint batches of fixes → **Round C adversarial re-check** (read diffs commit by commit, specifically hunting "regressions introduced by the fixes themselves" — wrap up only after two consecutive re-check rounds with no new findings).

The highest-yield entry points among the 20 audit dimensions (the grep command is the audit command):

| Dimension | Entry point |
|------|------|
| Error wrapping | `grep -rn 'fmt.Errorf.*%v.*err'` — spots that should be %w |
| Broken context | `grep -rn 'context.Background()\|context.TODO()'` (exclude main/test) |
| Goroutine owner | `grep -rn 'go func'` — check each against errgroup/WaitGroup/done channel + HandlePanic |
| Close idempotence | `grep -rn 'func.*Close()'` — sync.Once / atomic CAS / nil guard |
| Hand-rolled bounded cache | `grep -rn 'map\[.*\].*sync\.(Mutex|RWMutex)'` — should migrate to `lrumap` |
| Redundant function pairs | `grep -rn 'func.*With[A-Z]'` — merge Foo/FooWithB into an exported field |
| lrumap resource leak | `grep -rn 'lrumap.New'` — values holding fd/goroutine must have OnEvict |
| Magic numbers | `grep -nE '[0-9]{3,}'` — extract constants, check against RFC recommended values, unique across packages |
| Lagging Go features | `go fix ./...`; `errors.As`→`errors.AsType[T]`, hand-written reverse loops→`slices.Backward` |
| Comment style | dates/audit numbers/pprof war stories/`previously` narration must not appear (present-tense constraint) |
| Flowchart coverage | new features/protocols/middleware must sync `docs/flowcharts.md` (mermaid renderable) |

## 3. Fix process

| Sprint | Scope | Criteria |
|--------|------|------|
| 1 | CRITICAL/HIGH | Immediate — data corruption, crashes, DoS, defense bypass |
| 2 | MEDIUM | Resource exhaustion, races, cache poisoning, security consistency |
| 3 | LOW | Comment drift, micro-optimizations, discipline gaps |

- Priority order: one-line fixes → pattern-matching fixes (templatable) → logic rewrites → dead-code removal.
- Every fix **comes with a regression test** (first prove the test fails before the fix); one commit per class of fix, subject line states the concrete fix + audit number (`fix: … (R1)`); `fix: audit fixes` is forbidden.
- Before committing: `go fix ./... && golangci-lint run && golangci-lint fmt` (zero warnings).

## 4. Quality gates

### 4.1 Benchmark regression

```sh
# Refresh baseline (-benchmem is mandatory: alloc regressions don't show up in ns/op)
go test -bench=. -short -benchtime=500ms -benchmem ./... \
  | grep '^Benchmark' | sort > docs/benchmark/benchmark-baseline.txt
```

| Metric | Verdict |
|------|------|
| ns/op >15% slower | Regression — roll back or optimize |
| Any increase in allocs/op | **Regression** — allocations on zero-alloc paths (direct cache-hit serve) are contract violations |
| Anomalously fast/slow | First verify the benchmark measures the intended path (response assertions), then conclude |
| Cross-version comparison | `git worktree add` at the old commit, run the same command (comparable only on the same machine with the same flags); attribute alloc regressions after dependency floats this way (same numbers = upstream cost) |

### 4.2 E2E gate

14 protocol-dedicated ports + 7 shared-port groups + MQTYPE (forwarding/recursive merge/FORMERR) + recursive real-network (DNSSEC + CNAME chains) + **EDNS-free TCP cache hit** (guards the blind spot of the direct-serve path) + 12-protocol load test (fail=0; environmental noise ruled out by reproducing the same signature with the pre-fix binary) + two load-test rounds with exactly matching memory + `-race` all green + full domain-list A/B resolution (diff of old vs new failure sets is empty). All-protocol methods in `docs/debug/debug.md` and `docs/benchmark/loadtest.md`.

### 4.3 Defense injection matrix

Deterministic injection test rig (`docs/poc/interception`): scripted upstream injects N per-packet-varying fake answers + delayed real answer per threat model (bare / case-blind / EDNS-forging); count leak rate per guard combination — **zero leaks across solo-on × combinations × all three threat models**; the no-guard baseline must leak 100% (proves the rig is effective). The rig itself is also an audit target.

### 4.4 pprof forensics

allocs diff (sample once before and once after load, `-base` attribution in B/query) → CPU profile (healthy cache-hit path syscall/netpoll>90%, application stack in single digits) → goroutineleak must be empty → two load-test rounds with exactly matching memory. **Platform wall**: macOS loopback ~10⁵ qps hits the datagram stack wall — cross-machine QPS comparisons are invalid; what's comparable is allocations and CPU/query. For suspicious phenomena run discriminating experiments before attributing (swap pool implementation, tune GOGC, Little's-law check of QPS-vs-worker).

## 5. Root-cause patterns (backfilled across rounds — check against them before fixing)

| Pattern | Root cause | Prevention |
|------|------|------|
| **Pool return discipline** | Protocol handlers developed independently, no shared template | New protocols use the TLS DoT handler as template; every `Get()` paired with `defer Put()`; `Data=nil` before `Put` |
| **Concurrency safety** | Critical sections too narrow/missing, lock-drop windows | Comment the lock-protected regions; `-race` must pass |
| **Defense algorithms** | State machines missing escape paths, over-rejecting legitimate responses | fuzz + boundary cases; for each downgrade path ask "what justifies clearing the mark" |
| **Cross-protocol consistency** | Same-shape bug repeated across protocol handlers | After fixing one spot, globally search the same pattern |
| **Spill persistence** | Append writes failing silently, index drift, startup scan misalignment | Put/Compact errors must be logged; Compact holds the lock throughout + temp/rename atomic swap; corruption distinguished from cold start |
| **Pool buffer lifetime** | `response.Data` points at an already-returned buffer (use-after-Put) | nil before returning; in struct literals read derived values before Release |
| **TODO management** | TODOs accumulate into false security | Implement, convert to NOTE explaining why, or delete |
| **Log quality** | info/warn flooding hot paths; missing locator info | One-log-per-query principle: hot paths Debug; warn sampled; error unrecoverable; logs carry qname/qtype/server |
| **Doc rot** | Architecture docs describe deleted types; AGENTS.md stale | Every PR greps affected .md files; reference symbol names, not line numbers |
| **Missing parameter validation** | Public functions don't check nil/empty; `net.ParseIP` result not nil-checked; `_` discards errors without comment | Validate at entry; `_` must comment the type and reason; delete `_` parameters of standalone functions outright |
| **Non-standard commit messages** | `fix: audit fixes` can't be bisected | Subject line states the concrete fix + audit number |
| **Magic numbers** | Bare numbers scattered around; duplicate definitions across packages | Extract constants into `config/defaults*.go`; traceable to RFC sections |
| **RFC deviation** | Misreading/omitted edge cases/new RFCs not archived | `cp` into `docs/rfc/` before implementing; code references carry section numbers; run compliance probes after implementing |
| **Comment rot** | References to moved symbols, stale TODOs, line-number references | After refactoring grep old symbol names; TODOs carry deadlines |
| **Scattered functions** | Methods inserted at random; same receiver scattered across files | Find the receiver's method block before inserting; `New*` immediately follows the type (const/var wedged in between is a decorder requirement, normal) |
| **Manual bounded cache** | Hand-written map+mutex eviction: random eviction, TOCTOU, unbounded growth | Unify on `lrumap.Map[K,V]` (atomic LoadOrStore); only custom eviction gets a separate implementation |
| **Redundant function pairs** | `Foo` + `FooWithB` pair bloat | Merge into a single function + exported field (e.g. `m.OnEvict`) |
| **LRU eviction resource leak** | lrumap values holding connections/goroutines without OnEvict | Check the value type at every `lrumap.New` call site |
| **Broken error wrapping** | `%v` severs the error chain | `%w` by default; `%v` only for intentional hiding, with a comment |
| **Broken context** | Signature carries ctx but internals bypass it; goroutines inherit parent ctx | Audit point by point excluding main/test; `WithoutCancel` severs every cancellation chain — for root cancellation propagation derive from the root ctx |
| **Non-idempotent Close** | Second Close panics/races | sync.Once / atomic CAS / nil channel |
| **Ownerless goroutines** | fire-and-forget orphans | Pick one of errgroup/WaitGroup/done + `defer HandlePanic` |
| **Lagging Go features** | Hand-written patterns already replaced in the stdlib | `go fix`; `errors.AsType`, `slices.Backward`, `new(expr)` |
| **Re-Pack of pre-packed responses** | Frame writer Packs unconditionally — pre-packed hits become 12-byte header frames | Guard `len(Data)==0` before Pack; E2E must include EDNS-free TCP cache hit |
| **Pool slot ownership aliasing** | Getter returns a pointer into the slot, dangling after a later Put | Clear the slot on return (ownership transfer) or document the contract |
| **Error variable shadowing** | Inner `resp, err :=` shadows the outer → returns (nil, nil) | Different variable names for inner/outer scopes (acqErr/exErr) |
| **Read after pool return** | ReleaseWire executes before field evaluation within the same statement | Read derived values into locals before returning |
| **Context key misuse** | `http.ServerContextKey` stores a Server, not a Conn; non-stdlib TLS stacks need an explicit channel | Check the real type of the stdlib key before asserting; E2E verifies credentials non-empty |
| **Fix-introduced regression** | Fix carries a new defect; verification only watches the original finding, not the diff | Round C: read diffs commit by commit + full tests + E2E re-verification of claimed behavior |
| **Injection rig fidelity** | Forged packets inadvertently carry real-traffic features (SetReply copies the DO bit → materializes OPT) | Bare GFW model sets `Security=false` explicitly; annotate each multi-threat-model switch |
| **Rig state leakage** | Global warm-up counters leak across scenarios; leftover processes hold ports | Restart the rig per scenario; pgrep/lsof cleanup before running; spot-check logs to confirm defense paths actually execute |
| **Solo-guard gap** | All-green combination tests mask solo-on gaps | Matrix includes "each guard solo-on × each threat model"; re-review acceptance logic of downgrade paths |
| **Level-triggered polling spin** | poll(2) + MSG_PEEK never consumes → all-core spin | Exponential backoff on zero progress + POLLRDHUP/POLLHUP + POLLERR/NVAL; tests assert CPU, not just correctness |
| **Mark dropped at aggregation** | Per-hop security marks dropped/overwritten at the aggregation layer | Aggregation propagates explicitly + AND semantics; E2E covers every path the feature claims |
| **Precomputed keys drift from growing container** | append grows dst inside the loop, precomputed keys go out of bounds | Grow keys and container in lockstep; unit tests cover "append then dedupe" |
| **Address-level state masquerading as per-query verification** | "Baseline armed" treated as "this datagram verified" | Verification marks propagate per-query; for each downgrade path ask "what justifies clearing the mark" (TTL=0/divergent state both say no) |
| **Validation depending on a dead-code branch** | `SplitHostPort("http://host")` doesn't error → URL validation never runs | URL family uses url.Parse directly to check scheme/host; tests include http:// forms |
| **Closed-channel select spin** | One-shot signal case gets a closed channel, always ready → tight spin burns cores | `ch = nil` inside the case body (one-shot semantics); tests assert CPU share |
| **Register/re-register round mismatch** | Each loop round registers a new key; breaking into the next round leaks this round's registration | Enumerate all break/return exits and check pairing; tiny quotas like maxPipe=1 make a single leak observable |
| **Defense state machine abnormal-exit downgrade** | conn-death/budget-exhaustion exits bypass the normal corroboration discipline | Abnormal exits run the same corroboration standard; drip attacks (interval < window) explicitly tested |
| **Recovery-path sample capture** | Rejected samples fed back 1/N with no content gate/cap — N-times-rate packet floods win the mode competition | Separate histogram + merge capped by verified-traffic proportion (one-shot copy); rejection path doesn't drive the rebuild cadence; time-based rebuild prevents pure-drift lock-in |
| **Multi-instance field last-wins** | Multiple shards at startup publish their own state into a shared field | Per-instance state goes through parameters; multi-instance startup paths enter E2E |
| **Dependency-float alloc attribution** | After an upgrade, benches show consistent +N allocs across packages, misattributed to local changes | Worktree isolation (run the same-flag bench on the dependency-bump-only commit) for attribution |
| **Background optimization tasks with no admission cap** | Per-key dedup + engine-internal semaphore don't constrain **queued callers** — a flood rotates distinct keys, each call spawns a goroutine blocked on the engine semaphore, unbounded growth (speed-test round: arbitrary distinct multi-A domains × bgGroup without SetLimit) | Best-effort optimization tasks get a round cap at the spawn point (non-blocking try-acquire, drop when full — dropping is the correct semantics); regression tests assert spawn count ≤ cap, not just functional correctness |
| **Truncation leaves stale frame envelope** | TruncateWire shrank the slice but not the 2-byte fork prefix; UDP strips the prefix on write (masked), DTLS/DTLCP send it on the wire — the peer waits forever for body bytes and the pipelined conn stalls to idle timeout | wire-level truncation tools must rewrite the envelope; E2E must run the RFC 9715 TC scenario over a DTLS upstream, not just UDP |
| **Defense marks dropped at transform layers** | DNS64 propagated Validated but not UpstreamEDE — the transform made an uncertain answer cacheable | every layer that derives new records from another result must AND the no-cache mark like the cname.go aggregation |
| **Pool seams have no test hook** | double-Put of a pooled *dns.Msg is unobservable without wrapping the concrete pool type | keep pointer-hygiene by exit-path enumeration as a named review step, or give internal/pool a test-only accounting wrapper |
| **Unified compaction drops namespaces it doesn't enumerate** | The Compact keep callback returned false for any namespace missing from its keep map — a dnscrypt identity written into the unified store was wiped by the next cache-triggered rewrite (re-minted identity on restart) | compaction keep callbacks must default to keep and enumerate namespaces explicitly; adding a namespace and touching compaction land in the same commit; the compact test includes every namespace |
| **Saturation inline path runs non-cheap work** | The worker-saturated path served relay queries inline on the UDP read loop — a full upstream round trip (2s bound) stalls every later datagram on that socket; saturation is exactly when relay floods hit | inline saturation paths serve only instant work (handshake, SERVFAIL); anything doing network IO is dropped or queued, never awaited inline |
| **Partial staging defeats auto-re-staging hooks** | The pre-commit hook re-staged whole files whose worktree differed from the index — a hunk-split commit silently absorbed the other feature's hunks | hunk-split commits run with --no-verify after a full-tree lint pass; or commit full files only; after any hook-assisted commit, re-read `git show --stat` |
| **Benchmark/loadtest runs contaminate each other** | The R2 baseline refresh ran `go test -bench ./...` (145 benchmarks, compile+run saturating all cores) concurrently with a benchclient loadtest against a live server — both baselines read 15-30% slow across unrelated packages, inviting phantom "regression" hunts. A second agent session on the same box is the same hazard: its benchmark started in the middle of a 32-worker A/B, the same binary read ±15% within an hour, and both rounds used the bench ports of `loadtest.md` (10533, pprof 6060) | exactly one measurement at a time on a dev box: run the bench baseline OR the loadtest, never both; verify a suspected regression by re-running the specific benchmark alone before touching code. Another session counts: refuse to start while the bench ports are held, check `pgrep` for foreign load generators before a run and sample `ps` every 2 s during it; on any hit void the round and stop at once instead of polluting theirs; never quote QPS from a shared window |
| **Compat shims accrete into the storage format** | Two generations of per-module state files, a one-shot import path, and dual-mode bridges (interface + type-assert pairs) had accumulated around the unified state store — every new store feature (compaction keep-all rule, namespace Warm) had to be implemented twice | policy (v5.0.0): no historical baggage, single-version formats — a new store layout ships as a version-gate rejection of the old, never a reader for it; legacy surface is deleted in the same commit that lands the replacement |
| **Guard by statement order** | A shut-down pool "failed fast" only because `closed` was checked before the dial error — the dial still ran (and its full timeout on a hanging address); reordering the two checks in a refactor surfaced it | gate at the entry, before the work being gated; when refactoring, treat every check's position as behaviour and re-run the tests that pin the contract |
| **Generic-core hot path** | Deduplicating N pools into a generic core turned two inlined atomics into dictionary-dispatched method calls (+0.4 ns) and one extra generic helper call on the warm path (+1.9 ns more) | keep the common single-element case free of helper calls; pin zero allocs with `AllocsPerRun`; attribute the cost by interleaved A/B of two test binaries on one machine state, never by comparing against a stored baseline |
| **Dual-transport fixture probed on one transport** | A test server that binds the same number on TCP and UDP was probed on TCP only; under parallel load the UDP side was already taken, `ResolveBindAddrs` skipped it, `Start` still returned nil, and the tests failed far downstream with an ICMP-driven `pool: connection closed` (~50% of runs at 6-way load) | a fixture probes every transport its server binds and asserts the server owns the address before the test talks to it; a flaky suite is triaged with an old-vs-new binary A/B under identical load before any refactor is blamed |
| **Hand-rolled protocol handler copies** | The plain TCP, DoT and TLCP connection loops were copy-forks of one another, and so were the DTLS/DTLCP datagram loops: every fix (re-pack of pre-packed responses, pooled-buffer lifetime, half-close flush) landed once per copy and the copies drifted (TLCP silently swallowed unpack errors, read-error filters differed) — and none had a unit test, so refactors rode on E2E alone | one shared loop per wire shape (`shared.ServeStream`, `shared.ServeDatagrams`) with a loopback unit harness (pipelining, half-close, nil response, malformed frame, worker cap, saturation drop, idle close); a transport differs only through its config struct |
| **Third-party stall read as load noise** | A deterministic 1 s stall in a library handshake (gotlcp's client `break`s out of a `switch`, not the read loop, after HelloVerifyRequest — the cookie-carrying ClientHello waits for the retransmit timer) showed only as a high fail count on one load-test row, multiplied by the upstream pool's saturation gate; an earlier baseline row (fail=580) could not be reproduced with the very binary that produced it. Fixed as a build-time patch (`third_party/patches/gotlcp/`, patch flow generalised to several modules) | a non-zero fail count is triaged to a packet timeline (timestamped conn wrappers on both endpoints) before a baseline row is accepted; A/B both ends — the load tool links the production client code, so swapping the server binary is not a full A/B; check build provenance with `go version -m` |
| **Saturation gate failed instead of waiting** | The upstream pool answered `ErrNoAvailableSocket` the moment a key's 8 dial slots were in flight: a 32-worker cold-start burst failed tcp 213 / tls 4679 / quic 4222 / dtls 3710 / tlcp 769 queries per listener start, and every DTLS/DTLCP failure then paid a cross-protocol fallback dial to a port with no stream listener ("connection refused") | a cap bounds the work, not the callers of the work — park them on the in-flight work's outcome (reuse on success, share the last failure, wake on shutdown); load shedding belongs where the caller retries cheaply (a datagram read loop), not where one query is the unit |
| **Slot released after its visible effect** | The datagram worker slot was released after the response write, while the client frees its pipeline slot the moment it reads the response; at exactly `maxPipe` in flight the client's next datagram hit a full set and was dropped, and the upstream client (no retransmit) waited out its whole 9 s budget — recorded as `max=9002 ms` on the dtls/dtlcp rows of two baselines and read as noise (probe: one server-side drop ↔ one nine-second stall) | when two sides release matching slots on one event, the server side releases first; read the `max` column — a value equal to a timeout is a bug; prove a drop with an instrumented build before theorising about the client |
| **Fallback masks the root cause** | The DTLS→TLS and DTLCP→TLCP fallbacks returned only the fallback's error, so a nine-second DTLS stall surfaced as `dial tcp …: connection refused`; the UDP→TCP branch already joined both errors | a failed fallback returns `errors.Join(primary, fallback)` on every branch — the fallback's error describes the fallback's target, not the query |
| **Shutdown double close logged as failure** | `http.Server.Shutdown` closes its listeners before the sweep's safety-net close reaches them; the second `Close` returned `net.ErrClosed` and was logged as a WARN on every shutdown, and gotlcp's `Close` reported a close_notify it had made unwritable by closing the socket first | an already-closed resource is the intended end state of a close sweep — silence `net.ErrClosed` at the logging helper; a library `Close` that errors on every established connection is a library bug to patch, not noise to filter |
| **Half-finished read-only tree blocks regeneration** | The patch-prepare script copied the module cache (read-only) before unlocking it; a run aborted in between left files the next wipe could not remove, and every later run failed the same way — reached only when a second module joined the flow | clean up behind a failed step by unlocking first (`chmod -R u+w` before the wipe); exercise the failure path of a build script once, not only its happy path |
| **Latency outlier read as a regression of the diff under review** | After the parked-acquire change one QUIC cold-start query read ~203 ms in a fraction of fresh-server runs, and the pool diff was the obvious suspect. Crossing server × client binaries showed it on the old client too (pre-existing); a qlog of both ends (scratch-worktree build with `qlog.DefaultConnectionTracer`, `QLOGDIR`-gated) gave the packet timeline: 8 concurrent dials send 2 Initial packets each (the 1524-byte post-quantum ClientHello spans two packets), each token-less Initial from an unverified address asks for a Retry, quic-go's server drains Retries through an 8-slot queue and silently drops the overflow, and a connection losing both its Retries waits one PTO (200 ms before any RTT sample). The old pool only masked it — its fail-fast loop burned CPU and spread each connection's two packets apart | attribute a latency outlier by crossing the binaries of both ends (four combinations, ≥10 fresh-server runs each) before reading the diff; ~200 ms with fail=0 on QUIC is a PTO — take a qlog rather than theorising; a library-side queue drop under a connection burst is not a pool regression |
| **Log contract enforced nowhere** | The internal/log performance contract (gate hot-loop Debugf) lived only in log.go comments: the middleware chain obeyed it, the three other hot zones (protocol listeners, upstream, resolver) drifted to ~295 bare Debugf sites — invisible because nothing checks for bare Debugf on per-query paths, and each filtered call still paid 20 ns / 3 allocs | treat the contract as repo-wide, not package-local: every Debugf on a per-query/conn/datagram loop gets `if log.IsDebug()`, and a residual scan (`grep -rn 'log\.Debugf(' server/protocol server/upstream server/resolver` + path judgment) is an audit checklist item |
| **Ungated argument evaluation** | Gating the Debugf statement alone still evaluates its arguments: DoQ connection logs called `ConnectionState()` ×3 under lock + `CipherSuiteName` unconditionally per connection, `RemoteAddr().String()` allocated in GetConfigForClient per handshake, anonymized relay rejections formatted strings at attacker-controlled rates | the gate wraps the evaluation, not just the call: expensive expressions (`.String()`, `ConnectionState()`, `Sprintf`, slice `%v`) move inside the `if log.IsDebug()` block; values with a non-log use stay evaluated |
| **Request-scoped panic logged as Error** | `HandlePanic`/`packSafe` sat on the per-request defer chain and logged Error + 8 KB stack per occurrence — a crafted packet that reliably panics a parser becomes a log flood plus CPU amplifier at the attacker's send rate | sample per operation: first occurrence logs Warn with the full stack, repeats stay visible at Debug only (`dnsutil.LogPanic` sync.Map pattern); recovery returning an error reports through the same sampler |
| **Component prefix inside error strings** | `errors.New("dns64: parse prefix …")` surfaced through `log.Warnf("DNS64: %v")` as "DNS64: dns64: …" — the prefix duplicates, the same wording drifts across layers (≈130 prefixed error strings counted) | the log layer owns the component prefix; error strings carry only the fact as a lowercase noun phrase + `%w`; keep a distinguishing qualifier only where a bare-print consumer needs it (CLI stamp sentinels, config field paths like `server.acl.%s[%d]:`) |
| **Six-dimension log format drift** | 599 call sites evolved without a written contract: 57/35 lower/uppercase sentence split, three failure phrasings (`X failed`/`X error`/`failed to`), camel/snake kv mix, 4 sites dropping an err in hand — each individually small, the sum unreadable | the contract lives in AGENTS.md "## Log format" as greppable patterns; batch normalization runs the residual scan per dimension (uppercase-after-prefix, `[a-z] error:`, `failed to`, `err=%v`, `fmt.Errorf` trailing `%s/%v`) until each reads zero-or-justified, and tests pinning changed text update with the intent stated |
| **Canonicalized fragment + dotted suffix = double dot** | The CHAOS registry refactor built map keys as `dnsutil.Canonical(brand) + ".stats."` — Canonical already appends the trailing dot, so every key carried an empty label ("zjdns..stats.") and silently never matched the canonical rule name; the whole feature died with a green suite because nothing tested the wiring | when composing values with a canonicalizing/escaping helper, canonicalize the FULL composed value once (or never canonicalize fragments); a wiring test enumerating every registry name is cheap and would have caught it red |
| **Platform-semantics intuition in lifecycle code** | The relay socket pool's release drain read with a past deadline believing "pending data is returned before the timeout" — Go's poller rejects an expired-deadline read in `prepareRead` BEFORE the kernel recvfrom, so the drain was dead code and stale datagrams rode into the next borrower; the invariant comment stated the opposite of reality and no test exercised the pool | drain non-blocking fds with `RawConn.Read` + `Recvfrom` (EWOULDBLOCK = dry, zero wait) instead of deadline games; every pool type gets a queue-stuffing test pinning its core invariant; platform-behavior claims in comments cite the mechanism (poller ordering), not the intention |

## 6. Environment trap checklist

- **Piping to `| head`/`| tail` swallows exit codes** — judge full test runs by exit code — pipe truncation swallows FAIL lines.
- **Leftover load-test/test processes hold ports**: QUIC re-tests all failing was actually previous-round processes not fully exited, holding UDP ports — `pgrep` + `lsof` cleanup before running.
- **pgrep -f matches its own monitoring shell**: a background monitor whose command line contains `go test|golangci|pprof-dual` makes `pgrep -f` self-match — "still running" is a false positive; exclude the monitor's own PID or match on binary paths.
- **zsh doesn't word-split**: `$var` expands as a single argument — scripts use explicit branches or `sh -c`.
- **dig EDNS-free/case variants must be mixed in explicitly**: using only DNSSEC domains masks the entire pre-packed direct-serve path (RR-section filtering forces unpacking).
- **Test rigs/fixtures are also audit targets**: under DO=1 a rig real-answer pack failure once invalidated the whole defense matrix (fake NO RESPONSE); forged packets must explicitly control the OPT/DO bits.
- **External helpers go stale**: third-party test tools referenced by docs (e.g. the go-socks5 cmd package) get deleted upstream — vendor dependent test tools into the repo (docs/debug/socks5srv precedent).
- **RFC probe lessons**: extended RCODE lives in the high byte of the response OPT TTL (reading only the low 4 bits of the header misjudges BADVERS as NOERROR); hand-built DNS packets' ARCOUNT must match the additional section; EDNS TTL layout = ext-rcode(31..24) | version(23..16) | DO(15) | Z(14..0).

## 7. Closing loop

1. Fixes → full tests + lint zero warnings → bench baseline comparison (§4.1) → E2E gate (§4.2).
2. Round C re-check with no new findings → refresh `docs/benchmark/benchmark-baseline.txt` and `loadtest-baseline.txt` → land new root-cause patterns in §5 → flowchart sync (`docs/flowcharts.md`) → AGENTS.md consistency check against code.
3. Commit style: conventional granularity (`fix:`/`perf:`/`docs:`…), one commit per class of fix, docs separate from code; keep only one Co-authored-by line.