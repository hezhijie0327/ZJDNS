#!/usr/bin/env bash
# 端口复用矩阵（443 家族监听的全部子集组合）
#
# 在一个端口上取 HTTPS(H) / HTTPoverTLCP(T) / DNSCrypt(D) / oDoH(O) 的每一种
# 子集，各带 / 不带 DoH3，逐个真实启动 ZJDNS 并按协议探测：
#   - 校验应通过的组合：启动成功，且 7 个协议探针的结果全部与预期一致
#     （已启用的必须通，未启用的必须不通 —— 反向断言）
#   - 校验应拒绝的组合：进程启动即报 port conflict
#   - 服务端日志不得出现 ERROR / PANIC
#   - 服务端必须在 SIGTERM 后 KILL_AFTER 秒内退出（超时则 SIGKILL 并记为失败）
#
# 已知的既有缺陷（与 oDoH 无关，基线同样复现；登记在 KNOWN_FAIL，修好后脚本会提示移除）：
#   P1 DNSCrypt 与 DoH3 共享 UDP 端口时，服务端 SIGTERM 后挂死
#      （quic-go Transport.Close ← tls.Server.Shutdown）
#   P2 上述组合不带 HTTPS 时，DNSCrypt 查询不通
#
# 预期规则：
#   DoH/TLS    通 ⇔ H        DoH/TLCP   通 ⇔ T        DoH3      通 ⇔ h3
#   oDoH/TLS   通 ⇔ O ∧ (H ∨ ¬T)        oDoH/TLCP  通 ⇔ T ∧ O
#   oDoH/HTTP3 通 ⇔ h3 ∧ O
#     （无 DoH 监听可搭时 oDoH 绑独立 TLS 监听，所以只有「仅搭 DoH-TLCP」时没有 TLS oDoH）
#   DNSCrypt   通 ⇔ D
#   校验拒绝 ⇔ D ∧ (T ∨ O) ∧ ¬H
#     （DNSCrypt 的 TCP 侧只能借 HTTPS 锚定的共享 demux；oDoH 则可搭任意 DoH 监听）
#
# 用法: bash docs/debug/port-share-matrix.sh
#   PORT=11443            被测端口（默认 11443；443 需要 root，逻辑与端口号无关）
#   BIN=/tmp/zjdns        被测二进制（默认临时构建 ./cmd/zjdns）
#   UPSTREAM=223.5.5.5:53 探测用上游（需可解析 example.com）
#   ONLY=15,6        只跑这些掩码（bit0=H bit1=T bit2=D bit3=O），默认全部
#   KNOWN_FAIL=4:1,5:1     预期失败的「掩码:h3」组合（默认即 P1/P2 的五种）
# 依赖: dig, go

set -u
cd "$(dirname "$0")/../.."

PORT="${PORT:-11443}"
UPSTREAM="${UPSTREAM:-223.5.5.5:53}"
DOMAIN="zjdns-test.local"
SEED="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
DNSCRYPT_PRIVATE="1A58FB447665ABF7FEA009B2750A9AB8528B2269CCB443192E82F4029C79592354FFA8CCFC7CA6AC94EB30FE97AE1A647FFF14E7ECD360CA5AE65C111F2C237B"
DNSCRYPT_PUBLIC="54FFA8CCFC7CA6AC94EB30FE97AE1A647FFF14E7ECD360CA5AE65C111F2C237B"
BASE="${BASE:-12970}"   # 探测客户端端口基址（+1 … +7）
ONLY="${ONLY:-}"
KILL_AFTER="${KILL_AFTER:-8}"   # SIGTERM 后等待退出的秒数
KNOWN_FAIL="${KNOWN_FAIL-4:1,5:1,7:1,13:1,15:1}"   # D+h3：4 另有 P2
QNAME="${QNAME:-example.com}"

WORK="$(mktemp -d)"
PIDS=""   # 本脚本启动的进程 —— 只按 PID 清理，不用 pkill -f（避免误杀同机其它 ZJDNS）
cleanup() { for pid in $PIDS; do kill -9 "$pid" 2>/dev/null; done; rm -rf "$WORK"; }
trap cleanup EXIT
if [ -z "${BIN:-}" ]; then
  BIN="$WORK/zjdns"
  go build -o "$BIN" ./cmd/zjdns || exit 1
fi

command -v dig >/dev/null || { echo "dig not found" >&2; exit 1; }

# 探针：名称 | 客户端端口 | 上游协议
PROBES=(
  "doh-tls|$((BASE+1))|https"
  "doh-tlcp|$((BASE+2))|http-tlcp"
  "odoh-tls|$((BASE+3))|odoh"
  "odoh-tlcp|$((BASE+4))|odoh-tlcp"
  "odoh-h3|$((BASE+5))|odoh-http3"
  "doh3|$((BASE+6))|http3"
  "dnscrypt|$((BASE+7))|dnscrypt"
)

write_client() { # <name> <port> <protocol>
  local name=$1 cport=$2 proto=$3 upstream
  if [ "$proto" = dnscrypt ]; then
    upstream="{\"address\":\"127.0.0.1:$PORT\",\"protocol\":\"dnscrypt\",\"server_name\":\"2.dnscrypt-cert.$DOMAIN\",\"public_key\":\"$DNSCRYPT_PUBLIC\"}"
  else
    upstream="{\"address\":\"https://127.0.0.1:$PORT/dns-query\",\"protocol\":\"$proto\",\"server_name\":\"$DOMAIN\",\"skip_tls_verify\":true}"
  fi
  printf '{"server":{"log_level":"warn","protocol":{"udp":"%s","tcp":"%s"}},"upstream":[%s]}\n' \
    "$cport" "$cport" "$upstream" > "$WORK/c-$name.json"
  chmod 600 "$WORK/c-$name.json"
}

write_server() { # <H> <T> <D> <O> <h3>
  local H=$1 T=$2 D=$3 O=$4 H3=$5 proto="" cert
  [ "$H" = 1 ]  && proto="$proto\"https\":{\"port\":\"$PORT\",\"endpoint\":\"/dns-query\"},"
  [ "$T" = 1 ]  && proto="$proto\"http_tlcp\":{\"port\":\"$PORT\",\"endpoint\":\"/dns-query\"},"
  [ "$H3" = 1 ] && proto="$proto\"http3\":{\"port\":\"$PORT\",\"endpoint\":\"/dns-query\"},"
  [ "$O" = 1 ]  && proto="$proto\"odoh\":{\"port\":\"$PORT\",\"mode\":\"dual\",\"key_seed\":\"$SEED\"},"
  [ "$D" = 1 ]  && proto="$proto\"dnscrypt\":\"$PORT\","
  cert="\"tls\":{\"self_signed\":true}"
  [ "$T" = 1 ]  && cert="$cert,\"tlcp\":{\"self_signed\":true}"
  [ "$D" = 1 ]  && cert="$cert,\"dnscrypt\":{\"private_key\":\"$DNSCRYPT_PRIVATE\",\"public_key\":\"$DNSCRYPT_PUBLIC\"}"
  printf '{"server":{"log_level":"info","protocol":{%s},"certificate":{"domain":"%s",%s}},"upstream":[{"address":"%s","protocol":"udp"}]}\n' \
    "${proto%,}" "$DOMAIN" "$cert" "$UPSTREAM" > "$WORK/server.json"
  chmod 600 "$WORK/server.json"
}

# 启动服务端：0 = 已就绪，1 = 被校验拒绝 / 启动失败，2 = 超时
SERVER_PID=""
start_server() {
  SERVER_PID=""
  nohup "$BIN" -config "$WORK/server.json" > "$WORK/server.log" 2>&1 < /dev/null &
  SERVER_PID=$!
  PIDS="$PIDS $SERVER_PID"
  disown "$SERVER_PID" 2>/dev/null
  local i
  for i in $(seq 1 60); do
    if grep -q 'Starting DNS server' "$WORK/server.log" 2>/dev/null; then sleep 1; return 0; fi
    if grep -qE 'Config load failed|startup failed|Server creation failed' "$WORK/server.log" 2>/dev/null; then return 1; fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then return 1; fi
    sleep 0.25
  done
  return 2
}

# 停止一个进程：SIGTERM → 等待退出 → 超时 SIGKILL。输出 exited / killed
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

# 探测一次：输出 ok / no
query() { # <client-port>
  if dig @127.0.0.1 -p "$1" "$QNAME" A +tries=1 +time=5 2>/dev/null | grep -q 'status: NOERROR'; then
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
echo "每个探针列：✓ = 与预期一致（已启用则通、未启用则不通）；✗ = 不一致，后跟实际结果"
printf '%s\n' " H T D O h3 | server    | doh/tls doh/tlcp odoh/tls odoh/tlcp odoh/h3 doh3 dnscrypt | result"
printf '%s\n' "-------------+-----------+--------------------------------------------------------+-------"

TOTAL=0 MISMATCH=0 FAILED=0 KNOWN=0
for mask in $(seq 1 15); do
  H=$((mask&1)); T=$(((mask>>1)&1)); D=$(((mask>>2)&1)); O=$(((mask>>3)&1))
  if [ -n "$ONLY" ] && ! printf ',%s,' "$ONLY" | grep -q ",$mask,"; then continue; fi
  for H3 in 0 1; do
    TOTAL=$((TOTAL+1)); ROW_MISMATCH=0
    CONFLICT=0
    [ "$D" = 1 ] && [ $((T|O)) = 1 ] && [ "$H" = 0 ] && CONFLICT=1
    write_server "$H" "$T" "$D" "$O" "$H3"
    start_server; START=$?
    printf ' %s %s %s %s %s  |' "$H" "$T" "$D" "$O" "$H3"

    if [ "$CONFLICT" = 1 ]; then
      if [ "$START" = 1 ] && grep -q 'port conflict' "$WORK/server.log"; then
        printf ' \033[33mrejected\033[0m  |%42s| PASS\n' ''
      else
        printf ' %-9s |%42s| \033[31mFAIL\033[0m（预期校验报 port conflict）\n' "start=$START" ''
        FAILED=$((FAILED+1))
      fi
      sed 's/\x1b\[[0-9;]*m//g' "$WORK/server.log" | grep -E 'port conflict|Config load failed|startup failed' | sed 's/^\[[^]]*\] *//' | sed 's/^/      /' | cut -c1-170
      continue
    fi

    if [ "$START" != 0 ]; then
      printf ' %-9s |%42s| \033[31mFAIL\033[0m（预期启动成功）\n' "start=$START" ''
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
    # 只等 dig 探针 —— 裸 wait 会连常驻的客户端进程一起等。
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
    [ "$ROW_MISMATCH" != 0 ] && NOTE="$NOTE 探针不符合预期×${ROW_MISMATCH}"
    [ "$HUNG" = 1 ] && NOTE="$NOTE 服务端 SIGTERM 后 ${KILL_AFTER}s 未退出"
    [ "$ERRORS" != 0 ] && NOTE="$NOTE 服务端日志 ERROR/PANIC ×${ERRORS}"

    KEY="$mask:$H3"
    if printf ',%s,' "$KNOWN_FAIL" | grep -q ",$KEY,"; then
      if [ -z "$NOTE" ]; then
        printf ' | \033[35mUNEXPECTED PASS\033[0m（%s 登记在 KNOWN_FAIL，请移除）\n' "$KEY"
        FAILED=$((FAILED+1))
      else
        printf ' | \033[33mKNOWN-FAIL\033[0m（%s）%s\n' "$KEY" "$NOTE"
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
echo "组合总数 $TOTAL：通过 $((TOTAL-FAILED-KNOWN))，已知既有缺陷 $KNOWN，不符合预期 $FAILED"
[ "$FAILED" = 0 ] || exit 1
