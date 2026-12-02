# eTLS build-time patches

`gitlab.com/go-extension/tls` (eTLS) is consumed through a build-time patch
flow instead of a vendored copy:

- `go.mod` pins the upstream version and redirects it with
  `replace gitlab.com/go-extension/tls => ./.etls-patched`.
- `sh scripts/prepare-etls.sh` (POSIX/Docker twin; Windows: `pwsh
  scripts/prepare-etls.ps1`) copies the pinned version out of the module
  cache into the gitignored `./.etls-patched/` and applies every
  `NNNN-*.patch` here in numbered order (`git apply`, zero extra tools).
- Every build environment runs the script first: the Dockerfile does it
  before `go get`/`go build`; locally run it once per clone. Until it has
  run, go fails with "replacement directory ./.etls-patched does not exist".

A patch that no longer applies aborts the script — upstream drifted, see
"Re-sync" below.

## Version tracking

The Docker build tracks `gitlab.com/go-extension/tls@master` deliberately:
it runs `sh scripts/update-deps.sh`, which drops the replace, `go get`s
master, re-adds the replace and re-runs the prepare script — so a patch that
no longer applies to master HEAD **fails the Docker build loudly**.  That
failure is the intended drift signal: it means the patches need regenerating
(or upstream fixed the bugs and the whole mechanism can be deleted).  A
plain `go get` cannot do this dance — with the replace present it silently
no-ops the module.

Local/dev builds stay on whatever pseudo-version go.mod pins (updated by the
same `scripts/update-deps.sh` / `scripts/update-deps.ps1` weekly dependency
refresh).

## Patches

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

## Re-sync (after upstream fixes this / when bumping the pin)

1. Update the `require` version in `go.mod` (once upstream fixes the remaining
   bug: also delete the patch here, the replace line in `go.mod`, this
   directory, `scripts/prepare-etls.{sh,ps1}`, the `.gitignore` stanza and
   the `.etls-patched/README.md` bootstrap).
2. Bump only: `sh scripts/prepare-etls.sh` (or the `.ps1` twin) — if a patch fails to apply,
   regenerate it against the new source (`git diff --no-index` pristine vs
   patched tree, paths relative to the module root) and update the rationale
   above.
