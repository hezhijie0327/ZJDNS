# update-deps.ps1 - refresh the tracked direct dependencies (weekly review).
# Usage:
#   pwsh scripts/update-deps.ps1
#
# A patched module (eTLS, gotlcp, dtls - see third_party/patches/README.md) needs the
# dropreplace / go-get / re-replace dance from the Dockerfile: with the replace
# directive active a plain `go get` silently no-ops the module (see
# third_party/patches/README.md "Version tracking"). A patch that no longer
# applies to the fresh upstream HEAD aborts the second prepare-patches loudly -
# regenerate it per README "Re-sync".
#
# The patch step calls the native PowerShell twin scripts/prepare-patches.ps1
# (the Docker build uses the POSIX twin scripts/prepare-patches.sh instead).
#
# Local workarounds waiting on an upstream fix are tabled in
# docs/deps-sync.md "Pending removals".  Every direct dependency floats to its
# active upstream branch - gmsm tracks develop, golang.org/x/* track master.

$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

function Invoke-Step {
    # ValueFromRemainingArguments is required: without it PowerShell silently
    # swallows dash tokens like `-u` or `-dropreplace=...` (no matching
    # parameter), e.g. "go get -u pkg" became "go get pkg".
    param(
        [Parameter(Position = 0)][string]$Exe,
        [Parameter(Position = 1, ValueFromRemainingArguments)][string[]]$ArgList
    )
    Write-Host "+ $Exe $($ArgList -join ' ')"
    & $Exe @ArgList
    if ($LASTEXITCODE -ne 0) { throw "update-deps: failed: $Exe $($ArgList -join ' ')" }
}

function Restore-Replace {
    # Re-add the replaces so go.mod stays buildable against the previously
    # prepared replacement trees.
    go mod edit "-replace=gitlab.com/go-extension/tls=./.patched/etls" "-replace=gitee.com/Trisia/gotlcp=./.patched/gotlcp" "-replace=github.com/pion/dtls/v4=./.patched/dtls"
}

function Bump-Patched {
    # With the replace directive active a plain `go get` silently no-ops the
    # module, so drop it, fetch, and re-add it.
    param([string]$Module, [string]$Ref, [string]$Dest)
    Invoke-Step go mod edit "-dropreplace=$Module"
    Invoke-Step go get -u "$Module@$Ref"
    Invoke-Step go mod edit "-replace=$Module=$Dest"
}

# The replacement dirs must exist before any go command while the replaces are active.
Invoke-Step pwsh scripts/prepare-patches.ps1

Invoke-Step go get -u codeberg.org/miekg/dns@main
Invoke-Step go get -u github.com/cloudflare/circl@main
Invoke-Step go get -u github.com/emmansun/gmsm@develop
Invoke-Step go get -u github.com/klauspost/compress@master
Invoke-Step go get -u github.com/quic-go/quic-go@master
Invoke-Step go get -u github.com/tarantool/go-gostcrypto@master
Invoke-Step go get -u gitlab.com/go-extension/tlsfinger@master
Invoke-Step go get -u golang.org/x/crypto@master
Invoke-Step go get -u golang.org/x/net@master
Invoke-Step go get -u golang.org/x/sync@master
Invoke-Step go get -u golang.org/x/sys@master

# Patched modules track upstream HEAD: a patch that no longer applies there
# fails the prepare step below loudly; on failure re-add the replaces so go.mod
# stays buildable against the previously prepared replacement trees.
try {
    Bump-Patched gitlab.com/go-extension/tls master ./.patched/etls
    Bump-Patched gitee.com/Trisia/gotlcp main ./.patched/gotlcp
    Bump-Patched github.com/pion/dtls/v4 main ./.patched/dtls
}
catch {
    Restore-Replace
    throw
}
Restore-Replace

Invoke-Step pwsh scripts/prepare-patches.ps1
Invoke-Step go mod tidy
Write-Host "update-deps: done - review git diff go.mod go.sum before committing"
