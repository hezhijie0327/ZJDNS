#!/usr/bin/env bash
# Port-sharing matrix (every subset of the 443-family listeners)
#
# On one port, take every subset of HTTPS (H) / HTTPoverTLCP (T) / DNSCrypt (D) /
# ODoH (O), each with and without DoH3, start a real ZJDNS instance for each,
# and probe every protocol:
#   - combinations that must pass validation: the server starts and all 7
#     protocol probes match the expectation (enabled answers, disabled does not
#     - a reverse assertion)
#   - combinations that must be rejected: the process reports port conflict at
#     startup
#   - the server log must contain no ERROR / PANIC
#   - the server must exit within KILL_AFTER seconds after SIGTERM (on timeout
#     it is SIGKILLed and the row fails)
#
# Expected rules (ODoH's three families are enabled independently: with O=1 the
# odoh site is always declared - riding on the https listener when H is set,
# otherwise as a standalone odoh entry; the QUIC / TLCP family odoh riders mount
# only when the matching http3 / http-tlcp listener exists - riding is explicit):
#   DoH/TLS    ok <=> H              DoH/TLCP   ok <=> T        DoH3       ok <=> h3
#   ODoH/TLS   ok <=> O && (H || !T)          ODoH/TLCP  ok <=> T && O
#   ODoH/HTTP3 ok <=> h3 && O
#     (without a DoH listener to ride, odoh binds a standalone TLS listener;
#      odoh does not mount on DoH-TLCP automatically - ODoH-over-TLCP is
#      controlled solely by the odoh rider on the http-tlcp listener)
#   DNSCrypt   ok <=> D
#   validation rejects <=> !H && (T + D + O >= 2)
#     (without an HTTPS anchor for the shared group, any two listeners on the
#      443 TCP side conflict: D+T / D+O / T+O - the last one is the new conflict
#      after splitting the three families)
#
# Usage: bash docs/debug/port-share-matrix.sh
#   PORT=11443            port under test (default 11443; 443 needs root, the
#                         logic is independent of the port number)
#   BIN=/tmp/zjdns        binary under test (default: build ./cmd/zjdns to a temp path)
#   UPSTREAM=223.5.5.5:53 upstream for probes (must resolve example.com)
#   ONLY=15,6             run only these masks (bit0=H bit1=T bit2=D bit3=O),
#                         default all
# Dependencies: dig, go

set -u
cd "$(dirname "$0")/../.."

PORT="${PORT:-11443}"
UPSTREAM="${UPSTREAM:-223.5.5.5:53}"
DOMAIN="zjdns-test.local"
SEED="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
DNSCRYPT_PRIVATE="1A58FB447665ABF7FEA009B2750A9AB8528B2269CCB443192E82F4029C79592354FFA8CCFC7CA6AC94EB30FE97AE1A647FFF14E7ECD360CA5AE65C111F2C237B"
DNSCRYPT_PUBLIC="54FFA8CCFC7CA6AC94EB30FE97AE1A647FFF14E7ECD360CA5AE65C111F2C237B"
BASE="${BASE:-12970}"   # probe client port base (+1 ... +7)
ONLY="${ONLY:-}"
KILL_AFTER="${KILL_AFTER:-8}"   # seconds to wait for exit after SIGTERM
# Known-failure registry (comma-separated mask:h3 entries; once fixed, a stale
# entry is reported as UNEXPECTED PASS so you remove it).
# Windows loopback registers 5:0,7:0,13:0,15:0 - dnscrypt shares TCP with DoH
# and has no UDP family companion (H3=0), so the dnscrypt UDP listener is
# deliberately not bound (the descriptor Shares only recognizes UDP-family
# companions); probes rely on the client's UDP->TCP fallback, while loopback
# silently blackholes UDP to an unbound port (no ICMP unreachable), so the
# fallback trigger is unstable under parallel load. Serial reproduction (single
# client) passes the same combinations at full speed - the deployment
# environment (Linux) delivers ICMP immediately and is unaffected.
KNOWN_FAIL="${KNOWN_FAIL-5:0,7:0,13:0,15:0}"
QNAME="${QNAME:-example.com}"

WORK="$(mktemp -d)"
PIDS=""   # processes started by this script - clean up by PID only, never pkill -f (avoids killing other ZJDNS instances on the host)
cleanup() { for pid in $PIDS; do kill -9 "$pid" 2>/dev/null; done; rm -rf "$WORK"; }
trap cleanup EXIT
if [ -z "${BIN:-}" ]; then
  BIN="$WORK/zjdns"
  go build -o "$BIN" ./cmd/zjdns || exit 1
fi

command -v dig >/dev/null || { echo "dig not found" >&2; exit 1; }

# Probes: name | client port | upstream protocol
PROBES=(
  "doh-tls|$((BASE+1))|https"
  "doh-tlcp|$((BASE+2))|http-tlcp"
  "odoh-tls|$((BASE+3))|odoh"
  "odoh-tlcp|$((BASE+4))|odoh-tlcp"
  "odoh-h3|$((BASE+5))|odoh3"
  "doh3|$((BASE+6))|http3"
  "dnscrypt|$((BASE+7))|dnscrypt"
)

write_client() { # <name> <port> <protocol>
  local name=$1 cport=$2 proto=$3 upstream
  if [ "$proto" = dnscrypt ]; then
    upstream="{\"address\":\"127.0.0.1:$PORT\",\"proto\":\"dnscrypt\",\"server_name\":\"2.dnscrypt-cert.$DOMAIN\",\"public_key\":\"$DNSCRYPT_PUBLIC\"}"
  else
    upstream="{\"address\":\"https://127.0.0.1:$PORT/dns-query\",\"proto\":\"$proto\",\"server_name\":\"$DOMAIN\",\"privacy_profile\":\"opportunistic\",\"skip_tls_verify\":true}"
  fi
  printf '{"server":{"log_level":"warn","listeners":[{"proto":"udp","port":"%s"},{"proto":"tcp","port":"%s"}]},"upstreams":[%s]}\n' \
    "$cport" "$cport" "$upstream" > "$WORK/c-$name.json"
  chmod 600 "$WORK/c-$name.json"
}

write_server() { # <H> <T> <D> <O> <h3>
  local H=$1 T=$2 D=$3 O=$4 H3=$5 cert listeners=""
  # ODoH riding is explicit in the new schema: when any of the H/T/H3 listeners
  # exists, odoh mounts as a rider (one per family); when none exists, odoh
  # binds a standalone TLS listener - a one-to-one match with the old
  # port-equality semantics. Each listener is constructed once (a rider is a
  # field of the listener entry).
  if [ "$O" = 1 ]; then
    [ "$H" = 1 ]  && listeners="$listeners{\"proto\":\"https\",\"port\":\"$PORT\",\"riders\":[{\"name\":\"odoh\",\"mode\":\"dual\"}]},"
    [ "$H" = 0 ]  && listeners="$listeners{\"proto\":\"odoh\",\"port\":\"$PORT\",\"mode\":\"dual\"},"
    [ "$T" = 1 ]  && listeners="$listeners{\"proto\":\"http-tlcp\",\"port\":\"$PORT\",\"riders\":[{\"name\":\"odoh\",\"mode\":\"dual\"}]},"
    [ "$H3" = 1 ] && listeners="$listeners{\"proto\":\"http3\",\"port\":\"$PORT\",\"riders\":[{\"name\":\"odoh\",\"mode\":\"dual\"}]},"
  else
    [ "$H" = 1 ]  && listeners="$listeners{\"proto\":\"https\",\"port\":\"$PORT\"},"
    [ "$T" = 1 ]  && listeners="$listeners{\"proto\":\"http-tlcp\",\"port\":\"$PORT\"},"
    [ "$H3" = 1 ] && listeners="$listeners{\"proto\":\"http3\",\"port\":\"$PORT\"},"
  fi
  [ "$D" = 1 ] && listeners="$listeners{\"proto\":\"dnscrypt\",\"port\":\"$PORT\"},"
  listeners="${listeners%,}"
  cert="\"tls\":{\"self_signed\":true}"
  [ "$T" = 1 ]  && cert="$cert,\"tlcp\":{\"self_signed\":true}"
  [ "$O" = 1 ]  && cert="$cert,\"odoh\":{\"key_seed\":\"$SEED\"}"
  [ "$D" = 1 ]  && cert="$cert,\"dnscrypt\":{\"private_key\":\"$DNSCRYPT_PRIVATE\",\"public_key\":\"$DNSCRYPT_PUBLIC\"}"
  printf '{"server":{"log_level":"info","listeners":[%s],"certificate":{"domain":"%s",%s}},"upstreams":[{"address":"%s","proto":"udp"}]}\n' \
    "$listeners" "$DOMAIN" "$cert" "$UPSTREAM" > "$WORK/server.json"
  chmod 600 "$WORK/server.json"
}

# Start the server: 0 = ready, 1 = rejected by validation / startup failure, 2 = timeout
SERVER_PID=""
start_server() {
  SERVER_PID=""
  nohup "$BIN" -config "$WORK/server.json" > "$WORK/server.log" 2>&1 < /dev/null &
  SERVER_PID=$!
  PIDS="$PIDS $SERVER_PID"
  disown "$SERVER_PID" 2>/dev/null
  local i
  for i in $(seq 1 60); do
    if grep -qi 'starting DNS server' "$WORK/server.log" 2>/dev/null; then sleep 1; return 0; fi
    if grep -qE 'Config load failed|startup failed|Server creation failed' "$WORK/server.log" 2>/dev/null; then return 1; fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then return 1; fi
    sleep 0.25
  done
  return 2
}

# Stop a process: SIGTERM -> wait for exit -> SIGKILL on timeout. Prints exited / killed
stop_pid() { # <pid>
  local pid=$1 i
  kill -0 "$pid" 2>/dev/null || { echo exited; return; }
  kill -TERM "$pid" 2>/dev/null
  for i in $(seq 1 $((KILL_AFTER * 4))); do
    kill -0 "$pid" 2>/dev/null || { echo exited; return; }
    sleep 0.25
  done
  kill -9 "$pid" 2>/dev/null
  echo killed
}

# Run one probe: prints ok / no
query() { # <client-port>
  if dig @127.0.0.1 -p "$1" "$QNAME" A +tries=1 +time=8 2>/dev/null | grep -q 'status: NOERROR'; then
    echo ok
  else
    echo no
  fi
}

mark() { # <expected 0|1> <got ok|no>
  if [ "$2" = ok ]; then got=1; else got=0; fi
  if [ "$1" = "$got" ]; then printf ' ✓   '; else printf ' \033[31m✗ %s\033[0m' "$2"; MISMATCH=$((MISMATCH+1)); fi
}

for p in "${PROBES[@]}"; do IFS='|' read -r name cport proto <<< "$p"; write_client "$name" "$cport" "$proto"; done

echo "port=$PORT upstream=$UPSTREAM binary=$BIN"
echo "probe columns: ✓ = matches expectation (enabled answers, disabled does not); ✗ = mismatch, followed by the actual result"
printf '%s\n' " H T D O h3 | server    | doh/tls doh/tlcp odoh/tls odoh/tlcp odoh/h3 doh3 dnscrypt | result"
printf '%s\n' "-------------+-----------+--------------------------------------------------------+-------"

TOTAL=0 MISMATCH=0 FAILED=0 KNOWN=0
for mask in $(seq 1 15); do
  H=$((mask&1)); T=$(((mask>>1)&1)); D=$(((mask>>2)&1)); O=$(((mask>>3)&1))
  if [ -n "$ONLY" ] && ! printf ',%s,' "$ONLY" | grep -q ",$mask,"; then continue; fi
  for H3 in 0 1; do
    TOTAL=$((TOTAL+1)); ROW_MISMATCH=0
    CONFLICT=0
    [ "$H" = 0 ] && [ $((T+D+O)) -ge 2 ] && CONFLICT=1
    write_server "$H" "$T" "$D" "$O" "$H3"
    start_server; START=$?
    printf ' %s %s %s %s %s  |' "$H" "$T" "$D" "$O" "$H3"

    if [ "$CONFLICT" = 1 ]; then
      if [ "$START" = 1 ] && grep -qE 'port conflict|cannot share' "$WORK/server.log"; then
        printf ' \033[33mrejected\033[0m  |%42s| PASS\n' ''
      else
        printf ' %-9s |%42s| \033[31mFAIL\033[0m (expected port conflict at validation)\n' "start=$START" ''
        FAILED=$((FAILED+1))
      fi
      sed 's/\x1b\[[0-9;]*m//g' "$WORK/server.log" | grep -E 'port conflict|cannot share|Config load failed|startup failed' | sed 's/^\[[^]]*\] *//' | sed 's/^/      /' | cut -c1-170
      continue
    fi

    if [ "$START" != 0 ]; then
      printf ' %-9s |%42s| \033[31mFAIL\033[0m (expected startup to succeed)\n' "start=$START" ''
      FAILED=$((FAILED+1))
      sed 's/\x1b\[[0-9;]*m//g' "$WORK/server.log" | grep -E 'ERROR|failed' | sed 's/^\[[^]]*\] *//' | sed 's/^/      /' | cut -c1-170
      continue
    fi
    printf ' %-9s |' "up"

    CLIENT_PIDS=""
    for p in "${PROBES[@]}"; do
      IFS='|' read -r name _ _ <<< "$p"
      nohup "$BIN" -config "$WORK/c-$name.json" > "$WORK/c-$name.log" 2>&1 < /dev/null &
      CLIENT_PIDS="$CLIENT_PIDS $!"
      PIDS="$PIDS $!"
      disown "$!" 2>/dev/null
    done
    sleep 2
    # Wait only for the dig probes - a bare wait would also wait for the long-lived client processes.
    DIG_PIDS=""
    for p in "${PROBES[@]}"; do
      IFS='|' read -r name cport _ <<< "$p"
      query "$cport" > "$WORK/r-$name" &
      DIG_PIDS="$DIG_PIDS $!"
    done
    for pid in $DIG_PIDS; do wait "$pid"; done
    for pid in $CLIENT_PIDS; do stop_pid "$pid" > /dev/null; done

    MISMATCH=0
    mark "$H"                        "$(cat "$WORK/r-doh-tls")"
    mark "$T"                        "$(cat "$WORK/r-doh-tlcp")"
    mark "$((O & (H | (1-T))))"      "$(cat "$WORK/r-odoh-tls")"
    mark "$((T&O))"                  "$(cat "$WORK/r-odoh-tlcp")"
    mark "$((H3&O))"                 "$(cat "$WORK/r-odoh-h3")"
    mark "$H3"                       "$(cat "$WORK/r-doh3")"
    mark "$D"                        "$(cat "$WORK/r-dnscrypt")"
    ROW_MISMATCH=$MISMATCH

    stop_pid "$SERVER_PID" > "$WORK/stop"
    HUNG=0
    grep -q killed "$WORK/stop" && HUNG=1
    ERRORS=$(sed 's/\x1b\[[0-9;]*m//g' "$WORK/server.log" | grep -cE ' (ERROR|PANIC) ')

    NOTE=""
    [ "$ROW_MISMATCH" != 0 ] && NOTE="$NOTE probe mismatch x${ROW_MISMATCH}"
    [ "$HUNG" = 1 ] && NOTE="$NOTE server did not exit within ${KILL_AFTER}s after SIGTERM"
    [ "$ERRORS" != 0 ] && NOTE="$NOTE server log ERROR/PANIC x${ERRORS}"

    KEY="$mask:$H3"
    if printf ',%s,' "$KNOWN_FAIL" | grep -q ",$KEY,"; then
      if [ -z "$NOTE" ]; then
        printf ' | \033[35mUNEXPECTED PASS\033[0m (%s is registered in KNOWN_FAIL; remove it)\n' "$KEY"
        FAILED=$((FAILED+1))
      else
        printf ' | \033[33mKNOWN-FAIL\033[0m (%s)%s\n' "$KEY" "$NOTE"
        KNOWN=$((KNOWN+1))
      fi
      continue
    fi
    if [ -z "$NOTE" ]; then
      printf ' | PASS\n'
    else
      printf ' | \033[31mFAIL\033[0m%s\n' "$NOTE"
      FAILED=$((FAILED+1))
      [ "$ERRORS" != 0 ] && sed 's/\x1b\[[0-9;]*m//g' "$WORK/server.log" | grep -E ' (ERROR|PANIC) ' | sed 's/^\[[^]]*\] *//' | sed 's/^/      /' | cut -c1-170 | head -5
    fi
  done
done

printf '%s\n' "-------------+-----------+--------------------------------------------------------+-------"
echo "total combinations $TOTAL: passed $((TOTAL-FAILED-KNOWN)), known existing failures $KNOWN, unexpected $FAILED"
[ "$FAILED" = 0 ] || exit 1
