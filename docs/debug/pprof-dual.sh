#!/usr/bin/env bash
# Dual-end load test & pprof capture (ZJDNS <-> ZJDNS)
#
# Difference from loadtest.md: LOADTEST points benchclient directly at a single
# end, while this script walks the full protocol chain in docs/debug/loopback -
# ZJDNS forwarding client (12 protocols + 4 DNSCrypt variants) -> ZJDNS
# all-protocol server, with pprof enabled on both ends. Used to verify protocol
# stack E2E correctness, connection-pool reuse, and memory/goroutine leaks.
#
# Acceptance criteria (re-check after every audit fix):
#   1. per-protocol dig smoke = 0 failures
#   2. load test ok count > 0 and fail = 0
#   3. goroutine count is stable after the load test (compare two samples for
#      the same protocol before and after)
#   4. server heap inuse converges across the whole load test (round two
#      matches round one exactly)
#   5. 0 PANIC in logs; pool "dialed" = 1 per protocol, "falling back" = 0
#   6. goroutineleak sample is empty (Go 1.27 leak detection GA)
#
# Usage: bash docs/debug/pprof-dual.sh [protocol...]   # default: all 14
# Dependencies: dig, curl, go tool pprof, /tmp/zjdns, /tmp/benchclient

set -u
cd "$(dirname "$0")/../.."

# -- Port table (client listen ports = debug.md port table) --
declare -A PORTS=(
  [udp]=10553 [tcp]=10653 [tls]=10753 [https]=11853 [http3]=13953
  [quic]=10953 [dtls]=14953 [tlcp]=14553 [http-tlcp]=13553 [dtlcp]=14653
  [dnscrypt]=12444 [dnscrypt-classic]=12445 [dnscrypt-ephemeral]=12446
  [dnscrypt-ephemeral-classical]=22544 [odoh]=12953 [odoh-relay]=12954
)
declare -A PPROF=(
  [server]=16060
  [udp]=17061 [tcp]=17062 [tls]=17063 [https]=17064 [http3]=17065
  [quic]=17066 [dtls]=17067 [tlcp]=17068 [http-tlcp]=17069 [dtlcp]=17070
  [dnscrypt]=17071 [dnscrypt-classic]=17072 [dnscrypt-ephemeral]=17073
  [dnscrypt-ephemeral-classical]=17074 [odoh]=17075 [odoh-relay]=17076
)

WORK=/tmp/zjdns-pprof
DUR=8              # seconds of load per protocol
WORKERS=8

if [ $# -gt 0 ]; then CLIENTS=("$@"); else CLIENTS=("${!PORTS[@]}"); fi

# -- Build --
[ -x /tmp/zjdns ]       || go build -o /tmp/zjdns ./cmd/zjdns
[ -x /tmp/benchclient ] || go build -o /tmp/benchclient ./docs/benchmark/loadtest

# -- Generate dual-end configs (inject pprof; server also gets state persistence) --
mkdir -p "$WORK"
python3 - "$WORK" <<'PYEOF'
import json, sys
work = sys.argv[1]
srv = json.load(open('docs/debug/loopback/server.json'))
srv['server']['pprof'] = '16060'
# One unified state file (features.state_file) carries every namespace — the
# per-module state_file keys are gone (strict decoding rejects them).
srv['server'].setdefault('features', {})['state_file'] = f'{work}/zjdns.state'
srv['server']['features']['cache'] = {
    'entries':    {'limit': {'mem': 2000, 'disk': 20000}},
    'latency':    {'limit': {'mem': 1000, 'disk': 5000}},
    'delegation': {'limit': {'mem': 1000, 'disk': 20000}},
}
json.dump(srv, open(f'{work}/server.json', 'w'), indent=1)
rly = json.load(open('docs/debug/loopback/server-odoh-relay.json'))
rly['server']['pprof'] = '16061'
json.dump(rly, open(f'{work}/server-odoh-relay.json', 'w'), indent=1)
pprof = {'udp':17061,'tcp':17062,'tls':17063,'https':17064,'http3':17065,
         'quic':17066,'dtls':17067,'tlcp':17068,'http-tlcp':17069,'dtlcp':17070,
         'dnscrypt':17071,'dnscrypt-classic':17072,'dnscrypt-ephemeral':17073,
         'dnscrypt-ephemeral-classical':17074,'odoh':17075,'odoh-relay':17076}
for name, p in pprof.items():
    cfg = json.load(open(f'docs/debug/loopback/client-{name}.json'))
    cfg['server']['pprof'] = str(p)
    json.dump(cfg, open(f'{work}/client-{name}.json', 'w'), indent=1)
PYEOF

# -- Clear leftovers from the previous run (stale logs pollute the summary's falling back / dialed counts) --
rm -f "$WORK"/*.log "$WORK"/*.prof

stop_all() { pkill -f "$WORK/server.json" 2>/dev/null; pkill -f "$WORK/server-odoh-relay.json" 2>/dev/null; pkill -f "$WORK/client-" 2>/dev/null; }
trap stop_all EXIT

# -- Start server + ODoH relay instance (the relay cannot forward to itself; it must listen on 10446 in its own process) --
/tmp/zjdns -config "$WORK/server.json" > "$WORK/server.log" 2>&1 &
/tmp/zjdns -config "$WORK/server-odoh-relay.json" > "$WORK/server-odoh-relay.log" 2>&1 &
sleep 4
if ! dig @127.0.0.1 -p 10533 www.baidu.com A +short +time=3 +tries=1 >/dev/null 2>&1; then
  echo "FATAL: server not resolving"; exit 1
fi
echo "== server up (pprof :16060) =="

# -- Per protocol: client smoke + load test + dual-end sampling --
for c in "${CLIENTS[@]}"; do
  port=${PORTS[$c]}
  /tmp/zjdns -config "$WORK/client-$c.json" > "$WORK/client-$c.log" 2>&1 &
  CPID=$!
  sleep 2.5

  # smoke
  SMOKE=$(dig @127.0.0.1 -p "$port" www.baidu.com A +short +time=3 +tries=1 2>&1 | head -1)
  # load test — qname matches the smoke name: benchclient's default
  # www.bench.test. falls under the .test special-use domain, where the
  # forwarding client's Special middleware answers NXDOMAIN locally (RFC 6761
  # §6.1), so the load never reaches the server.
  LOAD=$(/tmp/benchclient -proto udp -addr "127.0.0.1:$port" -qname www.baidu.com. -workers "$WORKERS" -seconds "$DUR" 2>&1 | tail -1)
  # sampling (client goroutine + heap, server heap)
  curl -s "http://127.0.0.1:${PPROF[$c]}/debug/pprof/goroutine" -o "$WORK/g-$c.prof"
  curl -s "http://127.0.0.1:${PPROF[$c]}/debug/pprof/goroutineleak" -o "$WORK/gl-$c.prof"
  curl -s "http://127.0.0.1:${PPROF[$c]}/debug/pprof/heap"      -o "$WORK/h-$c.prof"
  curl -s "http://127.0.0.1:${PPROF[server]}/debug/pprof/heap"  -o "$WORK/hs-$c.prof"
  curl -s "http://127.0.0.1:${PPROF[server]}/debug/pprof/goroutineleak" -o "$WORK/gls-$c.prof"

  G=$(go tool pprof -top "$WORK/g-$c.prof" 2>/dev/null | grep "Showing nodes" | awk '{print $5}')
  kill "$CPID" 2>/dev/null; wait "$CPID" 2>/dev/null

  OK=$(echo "$LOAD" | grep -o 'ok=[0-9]*' | cut -d= -f2)
  FAIL=$(echo "$LOAD" | grep -o 'fail=[0-9]*' | cut -d= -f2)
  printf "%-28s port=%-6s smoke=%-22s ok=%-8s fail=%-4s goroutines=%s\n" \
    "$c" "$port" "${SMOKE:-TIMEOUT}" "${OK:-0}" "${FAIL:-?}" "${G:-?}"
done

# -- Summary checks --
echo "== summary =="
echo -n "server heap inuse (after all load): "
go tool pprof -top -inuse_space "$WORK/hs-${CLIENTS[-1]}.prof" 2>/dev/null | grep "Showing"
echo -n "server leaked goroutines: "
go tool pprof -top "$WORK/gls-${CLIENTS[-1]}.prof" 2>/dev/null | grep "Showing nodes" || echo "none"
echo -n "client leaked goroutines: "
go tool pprof -top "$WORK/gl-${CLIENTS[-1]}.prof" 2>/dev/null | grep "Showing nodes" || echo "none"
echo -n "panics in server log:    "; cat "$WORK"/server*.log | grep -c "PANIC" || true
echo -n "panics in client logs:   "; grep -c "PANIC" "$WORK"/client-*.log | grep -v ':0' | wc -l
echo -n "falling back (all logs): "; grep -c "falling back" "$WORK"/*.log | grep -v ':0' | wc -l
echo "pool dialed counts (expect 1 per protocol):"
grep -h -o "TCPPOOL: dialed new connection" "$WORK"/client-*.log | wc -l
grep -h -o "UDPPOOL: dialed new socket to [^ ]*" "$WORK"/client-*.log | sort -u | wc -l
grep -h -o "UPSTREAM: dialed new QUIC connection" "$WORK"/client-*.log | wc -l
echo "profiles saved under $WORK/"
