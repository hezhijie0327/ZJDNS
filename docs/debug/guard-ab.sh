#!/usr/bin/env bash
# Guard A/B walk: one Unix binary, two recursive instances — the defense
# pipeline vs no defense, both on the default dnssec_enforce posture — over
# every domain of a list, A and AAAA, queried in parallel so both instances
# see the same network.
#
# Run it on Linux (native or WSL) or macOS: hopguard's TTL capture builds
# only on Unix, so a Windows build proves nothing about the pipeline.
#
# Output, under $WORK/out/<timestamp>-<family>/:
#   pairs.txt     one line per (domain, type): "<domain> <type> | <guard> | <nodefense>",
#                 each side "<rcode> ad=<ad|-> ans=<n> ede=<code|-> rd=<first A/AAAA rdata|-> ms=<t>"
#                 or TIMEOUT (dig reached no server)
#   guard.log     the guard instance's RECURSION / SECURITY / UPSTREAM debug log
#   nodefense.log, meta.txt (binary, commit, kernel, IPv6 route, per-instance counts)
# A summary is printed at the end, followed by every line whose rcode differs.
# Exit status is non-zero when an instance fails to answer before or after the
# walk — a run whose instances died must not read as a clean walk.
#
# Usage (on Linux or macOS):
#   bash docs/debug/guard-ab.sh [domains-file] [parallel] [dual|ipv4]
# Environment:
#   ZJDNS_BIN   a prebuilt Unix binary; unset = build from the repo (needs Go)
#   WORK        staging directory (default ~/zjdns-guard-ab)
#   PORT_BASE   first of two consecutive ports (default 10553)
#   KEEP=1      leave both instances running after the walk (ad-hoc probing);
#               stop them with: pkill -f zjdns-guard-ab/guard.json
set -u

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DOM="${1:-$ROOT/docs/debug/domains.txt}"
PAR="${2:-8}"
FAMILY="${3:-dual}"
WORK="${WORK:-$HOME/zjdns-guard-ab}"
PG="${PORT_BASE:-10553}"
PN=$((PG + 1))

case "$FAMILY" in
dual | ipv4) ;;
*)
	echo "address family must be dual or ipv4, got '$FAMILY'" >&2
	exit 2
	;;
esac
for tool in dig awk xargs pgrep; do
	command -v "$tool" >/dev/null || {
		echo "missing tool: $tool" >&2
		exit 2
	}
done
[ -r "$DOM" ] || {
	echo "cannot read domain list $DOM" >&2
	exit 2
}
if [ ! -d "$WORK" ]; then
	mkdir -p "$WORK"
	chmod 700 "$WORK"
fi
OUT="$WORK/out/$(date +%Y%m%d-%H%M%S)-$FAMILY"
mkdir -p "$OUT"

# ── Binary ───────────────────────────────────────────────────────────────────
BIN="${ZJDNS_BIN:-$WORK/zjdns}"
if [ -z "${ZJDNS_BIN:-}" ]; then
	command -v go >/dev/null || {
		echo "no Go toolchain here and ZJDNS_BIN is unset" >&2
		exit 2
	}
	(cd "$ROOT" && CGO_ENABLED=0 go build -o "$BIN" ./cmd/zjdns) || exit 2
fi
[ -x "$BIN" ] || {
	echo "not an executable binary: $BIN" >&2
	exit 2
}

# Root hints and trust anchors are looked up next to the config file; the
# repo copies are untracked local files, so they are used when present and the
# server downloads them otherwise.
for f in named.root root-anchors.xml; do
	[ -f "$ROOT/$f" ] && cp "$ROOT/$f" "$WORK/$f"
done

# ── Configs ──────────────────────────────────────────────────────────────────
FEATURES=""
[ "$FAMILY" = ipv4 ] && FEATURES='
    "features": { "address_family": "ipv4" },'

write_config() { # name port log-level upstreams-json
	cat >"$WORK/$1.json" <<EOF
{
  "server": {
    "listeners": [
      { "port": "$2", "proto": "udp" },
      { "port": "$2", "proto": "tcp" }
    ],$FEATURES
    "log_level": "$3"
  },
  "upstreams": [ $4 ]
}
EOF
	chmod 600 "$WORK/$1.json"
	"$BIN" --check --config "$WORK/$1.json" >/dev/null || {
		echo "config check failed: $WORK/$1.json" >&2
		exit 2
	}
}
write_config guard "$PG" "debug:RECURSION,SECURITY,UPSTREAM,RESULT" '{
      "proto": "recursive",
      "defense": ["poisonguard", "spoofguard", "splitguard", "hopguard", "capsguard"]
    }'
write_config nodefense "$PN" "info" '{ "proto": "recursive" }'

# ── Instances ────────────────────────────────────────────────────────────────
# An aborted earlier run keeps its instances (they outlive the shell that
# launched them) — kill exactly this harness's before binding the ports again.
stop_instances() {
	pkill -f -- "$WORK/guard.json" 2>/dev/null
	pkill -f -- "$WORK/nodefense.json" 2>/dev/null
}
stop() { [ "${KEEP:-0}" = 1 ] || stop_instances; }
trap stop EXIT
trap 'exit 130' INT TERM
stop_instances
sleep 1

nohup "$BIN" --config "$WORK/guard.json" >"$OUT/guard.log" 2>&1 </dev/null &
nohup "$BIN" --config "$WORK/nodefense.json" >"$OUT/nodefense.log" 2>&1 </dev/null &

# dig prints its failure banner on stdout even with +short, so a non-empty
# output proves nothing — the probe must see an address.
ready() { dig @127.0.0.1 -p "$1" example.com A +time=3 +tries=1 +short 2>/dev/null | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; }
for _ in $(seq 1 30); do
	ready "$PG" && ready "$PN" && break
	sleep 1
done
if ! ready "$PG" || ! ready "$PN"; then
	echo "instances did not answer within 30s — see $OUT/*.log" >&2
	exit 1
fi

# ── Walk ─────────────────────────────────────────────────────────────────────
one() { # port domain type
	dig @127.0.0.1 -p "$1" "$2" "$3" +dnssec +time=10 +tries=1 +noall +comments +answer +stats 2>/dev/null | awk '
    /connection timed out|no servers could be reached|communications error/ { to = 1 }
    /^;; ->>HEADER<<-/ { if (match($0, /status: [A-Z]+/)) st = substr($0, RSTART+8, RLENGTH-8) }
    /^;; flags:/ { ad = ($0 ~ / ad[; ]/) ? "ad" : "-"; if (match($0, /ANSWER: [0-9]+/)) ans = substr($0, RSTART+8, RLENGTH-8) }
    /EDE: [0-9]+/ { if (match($0, /EDE: [0-9]+/)) ede = substr($0, RSTART+5, RLENGTH-5) }
    $2 ~ /^[0-9]+$/ && $3 == "IN" && ($4 == "A" || $4 == "AAAA") && rd == "" { rd = $5 }
    /^;; Query time:/ { ms = $4 }
    END { if (to) printf "TIMEOUT"; else printf "%s ad=%s ans=%s ede=%s rd=%s ms=%s", (st ? st : "NONE"), ad, (ans == "" ? 0 : ans), (ede == "" ? "-" : ede), (rd == "" ? "-" : rd), (ms == "" ? -1 : ms) }'
}
worker() { # domain type
	d=$1
	t=$2
	T=$(mktemp -d "$OUT/tmp.XXXXXX")
	one "$PG" "$d" "$t" >"$T/guard" &
	one "$PN" "$d" "$t" >"$T/nodefense" &
	wait
	# O_APPEND makes each short line atomic on the local filesystem; the
	# workers write one line each, so no lock is needed (macOS has no flock).
	echo "$d $t | $(cat "$T/guard") | $(cat "$T/nodefense")" >>"$OUT/pairs.txt"
	rm -rf "$T"
}
export -f one worker
export PG PN OUT
: >"$OUT/pairs.txt"
grep -v '^\s*$' "$DOM" | grep -v '^#' | while read -r d; do echo "$d A"; echo "$d AAAA"; done |
	xargs -P "$PAR" -L 1 bash -c 'worker "$@"' _
sort -o "$OUT/pairs.txt" "$OUT/pairs.txt"

# A run whose instances died mid-walk must not read as a clean walk.
if ! ready "$PG" || ! ready "$PN"; then
	echo "an instance stopped answering during the walk — see $OUT/*.log" >&2
	exit 1
fi

# ── Summary ──────────────────────────────────────────────────────────────────
{
	echo "date=$(date +%Y-%m-%dT%H:%M:%S%z)"
	echo "family=$FAMILY"
	echo "parallel=$PAR"
	echo "domains=$(grep -vc '^\s*$' "$DOM")"
	echo "lines=$(wc -l <"$OUT/pairs.txt")"
	echo "guard_SERVFAIL=$(grep -Ec '^[^|]+\| SERVFAIL' "$OUT/pairs.txt")"
	echo "guard_TIMEOUT=$(grep -Ec '^[^|]+\| (TIMEOUT|NONE)' "$OUT/pairs.txt")"
	echo "guard_AD=$(grep -Ec '^[^|]+\| (NOERROR|NXDOMAIN) ad=ad' "$OUT/pairs.txt")"
	echo "nodefense_SERVFAIL=$(awk -F' [|] ' '{print $3}' "$OUT/pairs.txt" | grep -c '^SERVFAIL')"
	echo "nodefense_TIMEOUT=$(awk -F' [|] ' '{print $3}' "$OUT/pairs.txt" | grep -c '^\(TIMEOUT\|NONE\)')"
	echo "nodefense_AD=$(awk -F' [|] ' '{print $3}' "$OUT/pairs.txt" | grep -c 'ad=ad')"
	echo "binary=$BIN"
	echo "commit=$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
	echo "kernel=$(uname -srm)"
	if ip -6 route show default 2>/dev/null | grep -q .; then echo "ipv6_default_route=yes"; else echo "ipv6_default_route=no"; fi
} >"$OUT/meta.txt"
cat "$OUT/meta.txt"
echo "--- rcode disagreements (domain type | guard | nodefense)"
awk -F' [|] ' '{ split($2, a, " "); split($3, b, " "); if (a[1] != b[1]) print $1 " | " $2 " | " $3 }' "$OUT/pairs.txt" |
	sed 's/ ad=-//g; s/ ms=[0-9-]*//g; s/ rd=-//g'
echo "--- output: $OUT"
[ "${KEEP:-0}" = 1 ] && echo "instances kept running: guard=127.0.0.1:$PG nodefense=127.0.0.1:$PN"
exit 0
