#!/usr/bin/env bash
# Per-domain event trace out of a guard instance's debug log (guard-ab.sh
# writes it as guard.log): every launch line naming the domain, every
# transport outcome, guard decision, delegation step and terminal line between
# the "CNAME step 1" marker of the LAST resolution of <domain> <type> and its
# RESULT line — with the IPv6-unreachable and cancellation noise removed.
#
# The guard log interleaves parallel queries; a trace is cleanest when the
# domain is queried alone (guard-ab.sh KEEP=1, then one dig against the guard
# port).
#
# Usage: bash docs/debug/guard-ab-trace.sh <guard.log> <domain> <A|AAAA> [max-lines]
set -u
LOG="$1"
D="$2"
T="${3:-A}"
MAXN="${4:-200}"
S=$(grep -n "CNAME step 1/16: resolving $D\. $T\$" "$LOG" | tail -1 | cut -d: -f1)
[ -z "$S" ] && {
	echo "no resolution of $D $T in $LOG"
	exit 1
}
E=$(tail -n "+$S" "$LOG" | grep -n "RESULT: $D. $T | rcode" | tail -1 | cut -d: -f1)
[ -z "$E" ] && E=2500
E=$((S + E))
echo "--- $D $T: lines $S-$E of $LOG"
sed -n "${S},${E}p" "$LOG" |
	grep "UPSTREAM: querying .* for $D\.\|UPSTREAM: \(success\|query failed\|udp query failed\|udp fallback\|UDP \|pipelined\|TCP \|hopguard\)\|RECURSION: \(ns=\|zone=\|all [0-9]* nameservers\|poisonguard\|depth=\)\|SECURITY:\|RESULT:\|splitguard\|collect" |
	grep -v 'network is unreachable' |
	sed -E 's/^\[[0-9-]+ ([0-9:]+)\] DEBUG /\1 /; s/ ns=\[.*//' |
	cut -c1-240 | head -n "$MAXN"
