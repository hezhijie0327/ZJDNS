# Dependency Upstream Sync Inspection

**Purpose**: once a week, run a "pin vs upstream HEAD" check across every direct dependency in go.mod,
absorbing the past week's changes and surfacing API changes that need adaptation plus new capabilities
worth leveraging. About 1 hour end to end (dominated by clone time).

**Method**: proxy version lookups are only a reference — **the git repos are the ground truth**: compare
the pinned commit against upstream HEAD repo by repo, pull the past week's `git log`, and classify
decisions by impact.

## Inspection steps

```bash
# 1. Check latest versions via the proxy (reference only; goproxy.io 502s on gitee modules, proxy.golang.org may be unreachable)
go list -m -u codeberg.org/miekg/dns github.com/quic-go/quic-go ...  # all direct dependencies

# 2. Clone the 9 direct-dependency repos in parallel (replace <pin> with the commit/tag from go.mod)
mkdir -p /tmp/dep-review && cd /tmp/dep-review
(git clone https://codeberg.org/miekg/dns dns &)           # or git fetch an existing clone
(git clone https://github.com/quic-go/quic-go &)
(git clone https://github.com/pion/dtls dtls &)            # master is v4
(git clone https://gitlab.com/go-extension/tls etls &)
(git clone https://gitlab.com/go-extension/tlsfinger &)   # browser ClientHello presets (tls_fingerprint)
(git clone https://github.com/cloudflare/circl &)
(git clone https://gitee.com/Trisia/gotlcp &)
(git clone https://github.com/emmansun/gmsm &)
(git clone https://github.com/klauspost/compress &)

# 3. Per repo: past week's commits + delta since the pin
git -C <repo> log --oneline --since="7 days ago"
git -C <repo> log --oneline <pin>..HEAD        # the 12-hex-digit part of a pseudo-version is the commit
git -C <repo> diff --stat <tag>..HEAD -- . ':(exclude)internal' ':(exclude).github'  # public surface when pinned to a tag

# 4. Classify each code diff (see below); grep this repo's usage surface to assess impact
grep -rl "<module path>" --include="*.go" .

# 5. Verify: build + full tests + lint
go build ./... && go test ./... -short && golangci-lint run
```

## Change classification (four-tier decision)

| Category | Criterion | Action |
|------|------|------|
| **Must adapt** | Public API signature changes, constructor renames, behavior breakage | Bump the pin + change code in the same commit (see the 8/29–8/30 pion/dtls v3 refactor adaptation) |
| **Free win** | Behavior fixes, performance optimizations, compliance fixes; API unchanged | Bump the pin only; confirm all tests green |
| **Adoptable capability** | New feature fits this project's scenarios | Implement as needed; keep the conclusion and delta analysis in the implementation/upgrade commit (e.g. SM3 DS in `4a59f92`) |
| **Irrelevant** | `internal/`, CI, docs, unrelated platforms (riscv64 assembly, etc.) | Leave alone; tag pins wait for the next tag |

## Direct dependency list

| Dependency | Repo | Role |
|------|------|------|
| codeberg.org/miekg/dns | codeberg.org/miekg/dns | DNS messages/types/parsing (fork) |
| github.com/quic-go/quic-go | github.com/quic-go/quic-go | QUIC/DoQ/DoH3 |
| github.com/pion/dtls/v4 | github.com/pion/dtls | DTLS 1.2+ client/server (v3 line frozen; switched to v4 in 2026-11: zero exported-surface breakage, SessionStore interface unchanged) |
| gitlab.com/go-extension/tls | **Build-time patch**: `scripts/prepare-patches.{sh,ps1}` → `.patched/etls` (go.mod replace; patches in `third_party/patches/etls/`, see `third_party/patches/README.md`; dependency refresh goes through `scripts/update-deps.{sh,ps1}`) | eTLS (crypto/tls fork + KTLS) |
| gitlab.com/go-extension/tlsfinger | gitlab.com/go-extension/tlsfinger | Browser ClientHello presets (`upstreams[].tls_fingerprint`: firefox/chrome/edge/safari) |
| github.com/cloudflare/circl | github.com/cloudflare/circl | X-Wing PQ/T KEM (DNSCrypt) |
| github.com/emmansun/gmsm | github.com/emmansun/gmsm | SM2/SM3/SM4/XTS (TLCP side, RFC 8998 suites, DNSSEC SM3 DS); `pkcs7` (IANA root-anchors CMS, RFC 7958 §4) |
| gitee.com/Trisia/gotlcp | **Build-time patch**: same flow → `.patched/gotlcp` (patches in `third_party/patches/gotlcp/`: DTLCP cookie ClientHello sent at once, close_notify before the socket close) | TLCP/DTLCP protocol stacks |
| github.com/klauspost/compress | github.com/klauspost/compress | zstd (DNS wire compression) |

golang.org/x/{crypto,net,sync,sys} track tags; no update from the proxy's `go list -m -u` means already latest.

## Pending removals

Local workarounds for upstream defects — code that exists only until a pin carries the fix.  Check this table whenever the named dependency moves: a workaround kept past its fix is dead code with a test pinning it in place.

| Workaround | Upstream fix | Remove when |
|------|----------|---------|
| `server/resolver/dnssec/cms_ber.go` (+ `cms_ber_test.go` and the `checkBERDepth` call in `cms_verify.go`): an iterative BER nesting bound in front of `pkcs7.Parse`, the parser's own recursion being unbounded — a deep blob is a fatal stack overflow, not an error | gmsm `af57142` "fix(pkcs7): limit BER nesting depth and prevent length overflow in ber2der" | the gmsm pin is **v0.45.7 or later**.  The fix sits on `develop`; the v0.45.6 tag is the main-side merge commit it does not descend from, so `git merge-base --is-ancestor af57142 <tag>` is the check — and a develop pseudo-version cannot be `go get` into the build either (it sorts *below* v0.45.6, MVS picks the tag back).  After the bump `go test ./server/resolver/dnssec/` must stay green on `TestVerifyRootAnchorCMS*` alone |

## Notes

- **Pin policy**: pseudo-versions (commit pins) stay at upstream HEAD; tag-release deps (gmsm, x/*) track the latest tag.
- **Relationship to CI**: `.github/workflows/deps.yml` (manual trigger) runs `go get -u <mod>@<branch>` + PR
  for the 8 commit-pinned dependencies; the local inspection is equivalent to running that command first
  (an empty `git diff go.mod` means everything is already at branch HEAD), then adding gmsm/x/* and per-repo
  diff reading — CI guarantees "keeping up", the inspection answers "what did we keep up with".
- **Fallback when cloning fails**: no need to clone the whole repo —
  ```bash
  go doc codeberg.org/miekg/dns <Type/Func>          # API signatures of the currently pinned version
  go mod download <mod>@<ref>                        # fetch only that ref's source zip into the module cache
  diff -r "$(go env GOMODCACHE)/<mod>@<old>" \
        "$(go env GOMODCACHE)/<mod>@<new>"           # source diff between two versions; see changes without git
  ```
- Proxy 502s / timeouts do not affect the conclusion — the step-2 git comparison is the basis.
- Codeberg clones slowly (~10 minutes for a full clone); do the other 8 repos first. Codeberg also has a Gitea API for quickly pulling the week's commits:
  `https://codeberg.org/api/v1/repos/miekg/dns/commits?since=<ISO8601>&limit=50`
- If upstream breaks the API after a pin bump, land the adaptation code in the same commit as the pin bump for easy tracing.

## Inspection record: 2026-11-14 (commit 7974576d)

| Dependency | Pin change | Category | Notes |
|------|----------|------|------|
| miekg/dns | 20261103 → 20261113 (v0.6.134) | Free win + evaluated & rejected | `MsgOptionPackExpand` evaluated, not adopted (compression is a load-bearing dependency of the UDP truncation budget; Pack only happens on cache-write); msg.Z→Flags unused in this repo. **Cost**: Pack/Unpack path +2 allocs/+96B (proven via worktree isolation) |
| pion/dtls/v4 | rc.8 → v4.0.3 | Free win | Data delivery before close_notify (#1291), continued accept after rejection, DTLS 1.3 hardening series |
| quic-go | v0.65.0 → 20261110 | Free win | send-stream reset leak (#6157), http3 Server.Close deadlock (#6162), two-level frame sorter 4096 (#6185) |
| gmsm | v0.45.2 → v0.45.3 | Free win | Minor fixes |
| klauspost/compress | 20261103 → 20261111 | Free win | zstd/s2/gzip boundary and error fix series |
| x/crypto, x/sync, x/sys, x/text, brotli | floating | Free win | |
| gotlcp / circl / eTLS | no change | — | Already latest |