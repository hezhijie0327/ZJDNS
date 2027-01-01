#!/bin/sh
# update-deps.sh — refresh the tracked direct dependencies (weekly review).
# Usage: sh scripts/update-deps.sh
#
# A patched module (eTLS, gotlcp, dtls — see third_party/patches/README.md) needs the
# dropreplace / go-get / re-replace dance from the Dockerfile: with the replace
# directive active a plain `go get` silently no-ops the module (README
# §Version tracking).  A patch that no longer applies to the fresh upstream
# HEAD aborts the second prepare-patches loudly — regenerate it per README
# §Re-sync.
#
# Local workarounds waiting on an upstream fix are tabled in
# docs/deps-sync.md "Pending removals".  Every direct dependency floats to its
# active upstream branch — gmsm tracks develop, golang.org/x/* track master.
set -eu

cd "$(dirname "$0")/.."

run() {
	echo "+ $*"
	"$@"
}

# bump_patched <module> <upstream ref> <replacement dir> — with the replace
# directive active a plain `go get` silently no-ops the module, so drop it,
# fetch, and re-add it.
bump_patched() {
	run go mod edit -dropreplace="$1"
	run go get -u "$1@$2"
	run go mod edit -replace="$1=$3"
}

# If the dance fails halfway, re-add the replaces so go.mod stays buildable
# against the previously prepared replacement trees.
restore_replace() {
	go mod edit -replace=gitlab.com/go-extension/tls=./.patched/etls -replace=gitee.com/Trisia/gotlcp=./.patched/gotlcp -replace=github.com/pion/dtls/v4=./.patched/dtls
}

# The replacement dirs must exist before any go command while the replaces are active.
sh scripts/prepare-patches.sh

run go get -u codeberg.org/miekg/dns@main
run go get -u github.com/cloudflare/circl@main
run go get -u github.com/emmansun/gmsm@develop
run go get -u github.com/klauspost/compress@master
run go get -u github.com/quic-go/quic-go@master
run go get -u github.com/tarantool/go-gostcrypto@master
run go get -u gitlab.com/go-extension/tlsfinger@master
run go get -u golang.org/x/crypto@master
run go get -u golang.org/x/net@master
run go get -u golang.org/x/sync@master
run go get -u golang.org/x/sys@master

# Patched modules track upstream HEAD: a patch that no longer applies there
# fails the prepare step below loudly.
trap restore_replace EXIT
bump_patched gitlab.com/go-extension/tls master ./.patched/etls
bump_patched gitee.com/Trisia/gotlcp main ./.patched/gotlcp
bump_patched github.com/pion/dtls/v4 main ./.patched/dtls
trap - EXIT

sh scripts/prepare-patches.sh

run go mod tidy
echo "update-deps: done — review git diff go.mod go.sum before committing"
