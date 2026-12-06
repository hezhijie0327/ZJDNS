# Build-time patches

Some dependencies are consumed through a build-time patch flow instead of a
vendored copy or a fork:

| Module | Patches | Replacement directory |
|---------|---------|----------------------|
| `gitlab.com/go-extension/tls` (eTLS) | `etls/` | `./.patched/etls` |
| `gitee.com/Trisia/gotlcp` | `gotlcp/` | `./.patched/gotlcp` |

Every replacement tree lands under the shared `./.patched/` directory (one
subdirectory per module) — the dot prefix keeps the generated trees out of
`./...`, and the only git-visible file there is a bootstrap `README.md`.

- `go.mod` pins each upstream version and redirects it with a
  `replace <module> => ./.patched/<name>` directive.
- `sh scripts/prepare-patches.sh` (POSIX/Docker twin; Windows: `pwsh
  scripts/prepare-patches.ps1`) copies every pinned version out of the module
  cache into its gitignored replacement directory and applies the
  `NNNN-*.patch` files of its `third_party/patches/<name>/` directory in
  numbered order (`git apply`, zero extra tools).
- Every build environment runs the script first: the Dockerfile does it
  (through `sh scripts/update-deps.sh`) before `go get`/`go build`; locally run
  it once per clone.  Until it has run, go fails with "replacement directory
  ./.patched/<name> does not exist".

A patch that no longer applies aborts the script — upstream drifted, see
"Re-sync" below.

## Version tracking

The Docker build tracks the patched modules at upstream HEAD deliberately: it
runs `sh scripts/update-deps.sh`, which drops the replaces, `go get`s each
upstream branch (eTLS `master`, gotlcp `main`), re-adds the replaces and
re-runs the prepare script — so a patch that no longer applies to upstream
HEAD **fails the Docker build loudly**.  That failure is the intended drift
signal: it means the patches need regenerating (or upstream fixed the bugs
and the whole mechanism can be deleted).  A plain `go get` cannot do this
dance — with a replace present it silently no-ops the module.

Local/dev builds stay on whatever version go.mod pins (updated by the same
`scripts/update-deps.sh` / `scripts/update-deps.ps1` weekly dependency
refresh).

## eTLS

### 0001 — kernel_linux.go: semver.Parse rejects 4-part vendor kernel releases

`init()` parsed `uname.Release` with strict semver. Vendor releases with a
4-part version core (WSL `6.18.33.2-microsoft-standard-WSL2`, BSP kernels)
are invalid semver, so the parse failed and `init()` returned before setting
any capability — silently disabling KTLS process-wide. Fix: on parse
failure, coerce the pre-release base's first three dot segments to
MAJOR.MINOR.PATCH and retry; any other malformed release keeps the upstream
behaviour. Every capability threshold is a minor-version boundary, so the
dropped suffix can never cross one.

Verified on WSL (real `6.18.33.2-microsoft-standard-WSL2`): upstream code
makes zero `TCP_ULP` attempts; with the coercion the shared-port DoT/DoH
install sequence succeeds and `TlsTxSw` increments.

(Previously this directory also carried a patch for a missing `fallthrough` in
the `>=6.19` capability case; fixed upstream in `v0.0.0-20261130204206-281d4dfba43b`.)

## gotlcp

Both defects are in upstream `v1.6.3` (the latest tag; `main` points at it).

### 0001 — dtlcp/handshake_client.go: the cookie ClientHello waits for the retransmit timer

`exchangeClientHello`'s read loop handles HelloVerifyRequest inside a
`switch`, and its `break` statements leave the switch — not the read loop.
The client goes straight back to `readHandshake` and sends the
cookie-carrying ClientHello only when the read deadline (the retransmit
timer, 1 s by default) fires.  Every DTLCP handshake therefore cost at least
a second (loopback: ~1002 ms; DTLS on the same box: ~3 ms), and under
concurrency the surplus queries behind the upstream pool's dial budget failed
during every dial window.  Fix: label the read loop and `break` to it, the
same transition the peer-retransmit and timeout paths already take.

Pinned by `TestDTLCPPatch_HandshakeIsPrompt`
(`server/protocol/tlcp/dtlcp_patch_test.go`).

### 0002 — dtlcp/conn.go: close_notify is sent after the socket is closed

`Conn.Close` closed the underlying `PacketConn` first (to unblock active
I/O), waited for the active calls to exit, and only then called `closeNotify`
— a write on a socket it had just closed, which always fails.  The peer never
received close_notify (it learned of the close by timing out) and `Close`
returned a "failed to send closeNotify alert" error for every established
connection.  Fix: send the alert before tearing down the socket, as
`CloseWrite` does.  The send lock is only tried (`TryLock`) — a blocked
writer is unblocked by the socket close alone, so the alert is skipped rather
than waited for — and a handshake that never completed still has nothing to
send.  `closeNotify` keeps its behaviour; the send itself moved to
`closeNotifyLocked`.

Pinned by `TestDTLCPPatch_CloseNotifiesPeer`.

## Re-sync (after upstream fixes this / when bumping the pin)

1. Update the `require` version in `go.mod` (once upstream fixes a bug: also
   delete its patch here and update the rationale above; when the last patch
   of a module goes, delete its replace line in `go.mod`, its row in
   both `scripts/prepare-patches.{sh,ps1}` and its `bump_patched` call in
   `scripts/update-deps.{sh,ps1}`; when the last patched module goes, delete
   the whole mechanism (remaining replace lines, the `.gitignore` stanza and
   `.patched/`)).
2. Bump only: `sh scripts/prepare-patches.sh` (or the `.ps1` twin) — if a
   patch fails to apply, regenerate it against the new source
   (`git diff --no-index --no-prefix` pristine vs patched tree, paths
   relative to the module root) and update the rationale above.
