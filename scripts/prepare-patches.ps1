# prepare-patches.ps1 - materialise every build-time patched replacement
# directory: copy the go.mod-pinned version out of the module cache and apply
# the patches in third_party/patches/<name>/ (numbered order).  Any patch that
# fails to apply aborts the build loudly - that means upstream drifted; see
# third_party/patches/README.md for the re-sync procedure.
#
# Run once per fresh clone and after every version bump of a patched module.
# Until it has run, every go command fails with:
#   "replacement directory ./.<name>-patched does not exist"
#
# (POSIX twin: scripts/prepare-patches.sh, used by the Docker build.)

$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

function Prepare {
    param([string]$Name, [string]$Module)
    $Dest = ".$Name-patched"

    # go.mod pins the version on the require line; the replace directive names
    # the module too, so the pattern anchors on the module in first position.
    $pattern = "^\s*" + [regex]::Escape($Module) + " (v\S+)"
    $pin = Select-String -Path go.mod -Pattern $pattern | Select-Object -First 1
    if (-not $pin) { throw "prepare-patches: cannot find $Module version in go.mod" }
    $Ver = $pin.Matches[0].Groups[1].Value

    # Fetch the pinned version into the module cache WITHOUT loading this repo's
    # go.mod: the replace directive points at $Dest, which does not exist yet - a
    # plain `go mod download` here would fail on it.  A throwaway module in a
    # temp dir has no such replace.
    $Tmp = Join-Path ([IO.Path]::GetTempPath()) ("$Name-" + [IO.Path]::GetRandomFileName())
    try {
        New-Item -ItemType Directory (Join-Path $Tmp "m") -Force | Out-Null
        Push-Location (Join-Path $Tmp "m")
        try {
            go mod init tmp *> $null
            if ($LASTEXITCODE -ne 0) { throw "prepare-patches: go mod init failed" }
            go mod edit "-require=$Module@$Ver"
            if ($LASTEXITCODE -ne 0) { throw "prepare-patches: go mod edit failed" }
            $OldGoFlags = $env:GOFLAGS
            $env:GOFLAGS = "-mod=mod"
            try {
                # The module cache escapes uppercase letters in the path
                # ("!trisia"), so the directory comes from go itself, not from
                # the module path.
                $Meta = go mod download -json "$Module@$Ver" | ConvertFrom-Json
            }
            finally {
                $env:GOFLAGS = $OldGoFlags
            }
            if ($LASTEXITCODE -ne 0) { throw "prepare-patches: go mod download $Module@$Ver failed" }
            $Src = $Meta.Dir
        }
        finally {
            Pop-Location
        }

        if (-not $Src -or -not (Test-Path $Src)) { throw "prepare-patches: $Src not found after download" }

        # Wipe any previous generation but keep the tracked bootstrap README (it is
        # the only git-visible file in this gitignored directory).
        if (Test-Path $Dest) {
            Get-ChildItem $Dest -Force | Where-Object { $_.Name -ne "README.md" } | Remove-Item -Recurse -Force
        }
        else {
            New-Item -ItemType Directory $Dest | Out-Null
        }
        Copy-Item (Join-Path $Src "*") $Dest -Recurse -Force
        # chmod -R u+w equivalent: the module cache stores files read-only.
        Get-ChildItem $Dest -Recurse -File | ForEach-Object { $_.IsReadOnly = $false }

        Get-ChildItem "third_party/patches/$Name/*.patch" | Sort-Object Name | ForEach-Object {
            Write-Host "prepare-patches: applying $Name/$($_.Name)"
            git apply "--directory=$Dest" $_.FullName
            if ($LASTEXITCODE -ne 0) { throw "prepare-patches: patch failed to apply: $Name/$($_.Name)" }
        }

        Write-Host "prepare-patches: $Module@$Ver + patches -> $Dest/"
    }
    finally {
        Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Prepare etls gitlab.com/go-extension/tls
Prepare gotlcp gitee.com/Trisia/gotlcp
