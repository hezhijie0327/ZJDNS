# POC Digest

Quick reference for the defense-mechanism proof-of-concept programs. Full write-ups for each POC
(problem → principle → demo output → key insights) are in [README.md](README.md); this doc distills
the algorithm essentials and the code/UI conventions — **required reading before adding or modifying a POC**.

## Overview

| POC | Defense layer | Mirrored source | Key functions | `-real` upstream |
|-----|--------|----------|----------|-------------|
| **hopguard** | UDP upstream (IP TTL fingerprint) | `server/defense/hopguard.go` | `HopGuard.Validate` / `Feed` | 8.8.8.8:53 |
| **spoofguard** | UDP upstream (multi-read injection detection) | `server/upstream/plain/spoofguard.go` + `udp.go` | `processPacket` / `pickBest` / `executeUDPCollect` | 8.8.8.8:53 |
| **splitguard** | TCP upstream (DPI segmentation evasion) | `internal/dnsutil/tcpframe.go` | `WriteTCPMsgSegmented` | 8.8.8.8:53 |
| **poisonguard** | Recursive (root/TLD hijack detection) | `server/defense/poisonguard.go` | `Detector.Validate` / `IsPoisonedByTLD` | root/TLD servers |
| **capsguard** | All upstreams (DNS 0x20 randomization) | `server/defense/capsguard.go` + `server/upstream/client.go` | `RandomizeCase` / `ExecuteQuery` | 8.8.8.8:53 |

## Algorithm essentials per POC

### HopGuard — IP TTL fingerprint
- Arms after learning 32 samples: `threshold = max(mode_freq/4, 4)`; the mode always passes, neighbors must reach the threshold
- Verdict: TTL within `trusted ± 2` passes, otherwise rejected; every 32 samples the history decays ×¾ (rebuilds on the same cycle once armed)
- Recovery path: rejected TTLs are fed back into the histogram via **1/16 uniform sampling** — legitimate TTL drift
  from anycast rerouting wins the mode contest at the next rebuild and re-arms (Scenario C demo); attacker TTLs are diluted 16× and can never win
- All baselines fully decayed → auto-disarm back to the learning state
- Lock-free read path (`hopView` immutable snapshot + `atomic.Pointer`, mainline v4.4.7)
- `-real` reads each packet's IP-layer TTL via the x/net control-message API (`ipv4.FlagTTL` / `ipv6.FlagHopLimit`,
  isomorphic to production `internal/ipttl`) and runs the full learn/arm/reject cycle;
  only Windows is unsupported, degrading to DNS-layer signals (poisoned IPs + record TTLs) — **the verdict logic does not fake being armed**

### Spoofguard — UDP multi-read injection detection
- Adaptive collection window: wait 150ms for a single packet; if a second packet appears (suspected injection), wait the full 500ms;
  the timer re-arms adaptively — with candidates present it wakes exactly at window expiry (no more fixed 100ms polling quantization, mainline v4.4.7)
- Fast return: `AN≥2 | NS>0 | AD=1` serves directly; two **identical** EDNS responses are a deterministic confirmation
- Ambiguity (single answer without EDNS): ≥2 responses → re-query to confirm (up to 3 rounds); serve only on a match
- `-real` runs real data through the same `sgState` rule engine; verdicts agree

### Splitguard — TCP segmentation
- Each segment is a random `[1, segSize]` bytes (default 4); the first segment carries the 2-byte length prefix; `TCP_NODELAY`
- No single segment contains a complete domain label → DPI cannot match
- `-real` compares plain TCP vs segmented TCP on the same path (plain gets RST, segmented survives = empirical DPI evidence)

### Poisonguard — root/TLD hijack detection
- root/TLD returning data records for a subdomain = POISONED (authority-layer content is indistinguishable → UNCERTAIN; the blind spot is covered by spoofguard/hopguard)
- Exemptions: signed answers with matching RRSIGs; the TLD probe asks the TLD server directly with `RD=0`
- `-real` judges real root/TLD responses with the same `detector.validate`

### CapsGuard — DNS 0x20 question randomization
- 1 random bit per ASCII letter (50% case-bit flip); the response must echo the question byte-for-byte
- Mismatch → drop + one unrandomized retry (§6.4 baseline fallback)
- **8 consecutive** mismatches → that upstream skips randomization for 10 minutes (no retry doubling; a successful echo resets the counter, S8)
- PTR reverse queries are exempt from echo verification (middleboxes such as Cisco DNS guard rewrite reverse names)
- `-real` reuses `randomizeCase` + the simulation mode's four-column table and stats line

## UI and code conventions (mandatory for all POCs)

1. **Clear screen + colored box header**: after `\033[2J\033[H`, render the `╔═╗` box (`XxxGuard — subtitle`);
   every mode (including `-real`) must carry the box header
2. **main() dispatch order**: `flag` → `-h` help → clear screen + box header → `if *realMode { realTest(...); return }` → simulation mode.
   The `-real` dispatch must come **after** the box header (the spoofguard/capsguard pattern), otherwise real output is bare text
3. **real mode reuses the simulation rendering structure**: scenario titles (`━━━ Scenario ... ━━━`), same tables, same stats lines —
   real only **swaps the data source**; rendering and verdicts go through exactly the same code paths as simulation
4. **Table rendering extracted into shared functions**: simulation and real share one `render*` function
   (e.g. capsguard's `renderRows`, hopguard's `renderRealTable`); column widths and box lines match exactly
5. **Stats line format**: yellow `→ N queries: M retries (mismatch rate = M/N)`
6. **Honest labeling**: print platform/network limitations directly (e.g. hopguard's IP TTL is unavailable only on Windows);
   never fake the appearance of an active defense
7. **Unified color constants**: the seven ANSI constants `reset/bold/dim/red/green/yellow/cyan`
8. **Verdict logic reuses the simulation state machine**: spoofguard's `sgState`, poisonguard's `detector`,
   capsguard's `simulate/renderRows`, hopguard's `hgState` — real mode must not write separate verdict logic
9. **Algorithm mirror comment**: the file header states `// Algorithm mirror (server/.../xxx.go)`

## New POC checklist

- [ ] Simulation mode: clear screen + box header + scenario tables + stats lines
- [ ] `-real` reuses simulation rendering (dispatch after the box header, same state machine/rule engine)
- [ ] `-h` help text + `-real`/`-server`/`-qname` flags
- [ ] Algorithm mirror comment points at the real source
- [ ] README.md gains a section (problem → principle → demo output → key insights) + architecture mapping table updated
- [ ] This doc's overview table + algorithm essentials updated
- [ ] `go build ./... && golangci-lint run` zero warnings
- [ ] Manually run `go run ./<poc> -real` once to verify UI consistency

## Real-network observations (2026-08, measured on CN networks)

| Signal | Observed behavior | Corresponding POC |
|------|----------|----------|
| google UDP | Bare single-answer fake A packets (Facebook 157.240.x/69.171.x, 185.45.x, SoftLayer 174.132.x), 3 packets/round; real 8-answer EDNS response (142.251.x) | spoofguard picks the real response via FAST-RETURN every round |
| google TCP | Plain TCP gets RST (`connection reset by peer`); segmented TCP survives (8 answers in ~600ms) | splitguard |
| TLD layer | `a.gtld-servers.net` returns injected A records for `www.google.com`; root responses clean | poisonguard POISONED |
| 0x20 echo | 8.8.8.8 echoes the randomized case byte-for-byte | capsguard 5/5 ACCEPT |
| baidu | Clean dual answers, no injection | hopguard Source=REAL |