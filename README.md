# ZJDNS

[![Version](https://img.shields.io/badge/Version-6.1.1-informational)](https://github.com/hezhijie0327/ZJDNS/releases)
[![License](https://img.shields.io/badge/License-Apache%202.0--Commons%20Clause-blue)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go)](https://go.dev/)

高性能递归 DNS 服务器：DNSSEC 完整信任链、五层防污染、纯内存缓存、全协议加密传输（DoT / DoQ / DoH / DoH3 / DTLS / (PQ)DNSCrypt / TLCP / DTLCP）、oDoH 匿名查询（RFC 9230）与匿名 DNSCrypt 中继，KTLS 内核卸载。Go 1.27，纯 Go 交叉编译（`CGO_ENABLED=0`）。

**架构即插件**：一张协议描述符表驱动校验与装配；15 条出向网络线路原生实现 `Transport` 接口经 registry 分发（recursive 上游是解析模式，由 resolver 直接分发）；防御与跨线路回退是 `Middleware`，按 `defense[]` 管道组合；入向监听器统一 `Listener` 生命周期由 Supervisor 按显式优先级启停；rider（oDoH）以 HTTP 中间件挂载到任意 HTTP 族监听。新协议 = 一个包 + 一条注册装配项，核心代码零改动。工程契约与架构见 [AGENTS.md](AGENTS.md)。

## 特性

### DNS 解析

- **递归解析**：从 IANA 根服务器逐级走到权威服务器，完整 DNSSEC 信任链；QNAME 最小化（[RFC 9156](docs/rfc/rfc9156.txt)，默认启用）；zone-cut 委派缓存（NS + DS，LRU）让子域查询跳过已知层级；CNAME 链最大 16 级防循环
- **上游转发**：多上游并发查询、首胜策略；`fallback` 上游并发但只在主上游超时/全失败后采纳（EDE 65280 标记、全链不缓存）；`proto: "recursive"` 显式纯递归
- **并发去重**：同 key 并发 miss 合并为一次上游查询
- **紧凑否认**：[RFC 9824](docs/rfc/rfc9824.txt) —— 出站查询设 CO 位，上游 NXNAME 信号自动恢复 NXDOMAIN 语义
- **分片避免**：[RFC 9715](docs/rfc/rfc9715.txt) —— UDP 响应 1400 字节上限，超限 TC + TCP 重试
- **多类型捆绑**：[RFC 10029](docs/rfc/rfc10029.txt) —— `upstream[*].mqtype`（如 `[1, 28]`）一次查询带回 A + AAAA，合并记录 warm 缓存并从客户端响应剥离

### 加密传输

| 协议 | 默认端口 | 传输 | 标准 |
|------|----------|------|------|
| Plain DNS | 53 | UDP / TCP | [RFC 1035](docs/rfc/rfc1035.txt) |
| DoT | 853 | TCP + TLS 1.3 | [RFC 7858](docs/rfc/rfc7858.txt) |
| DoQ | 853 | QUIC | [RFC 9250](docs/rfc/rfc9250.txt) |
| DoH | 443 | HTTP/2 | [RFC 8484](docs/rfc/rfc8484.txt) |
| DoH3 | 443 | HTTP/3 | [RFC 9114](docs/rfc/rfc9114.txt) |
| oDoH | 443 | HTTP/2 / HTTP/3 / TLCP + HPKE | [RFC 9230](docs/rfc/rfc9230.txt) |
| DNSCrypt | 443 | UDP / TCP + PQ KEM（X-Wing） | [draft-denis-dprive-dnscrypt](docs/rfc/draft-denis-dprive-dnscrypt.txt) |
| TLCP DoT | 853 | TCP + SM2/SM3/SM4 | GB/T 38636-2020 |
| TLCP DoH | 443 | HTTP + SM2/SM3/SM4 | GB/T 38636-2020 |
| DTLS | 853 | UDP + DTLS 1.2+ | [RFC 8094](docs/rfc/rfc8094.txt) |
| DTLCP | 853 | UDP + SM2/SM3/SM4 | GM/T 0128-2023 |

端口全部可配；同一端口多协议共享（TCP 443 = DoH + DoH-TLCP + DNSCrypt，UDP 443 = DoH3，TCP 853 = DoT + TLCP DoT，UDP 853 = DoQ + DTLS + DTLCP），可共享组合由描述符表的 demux 拓扑静态判定，校验器拒绝非法组合。oDoH 服务端是三个独立站点，在 `server.listeners[]` 里声明：`odoh` 条目（端口独立时绑独立 TLS 监听）或 `odoh` rider 挂到 `https` / `http3` / `http-tlcp` 监听上——搭车在 schema 里显式声明，不做端口相等推断。各站点独立控制启停与 mode/`paths{}`/`relay{}` 策略；三家族共享一份 HPKE 身份（`certificate.odoh`）。匿名 DNSCrypt 的服务端 relay 同样是 rider：`anonymized` 挂到 `dnscrypt` 监听（`mode: dual` 与解析并存，`mode: relay` 为纯 relay）。

### 隐私与匿名

- **oDoH（RFC 9230）**：target / relay 双角色 + 上游客户端（`protocol` = `odoh` / `odoh3` / `odoh-tlcp`，客户跳分别走 TLS / QUIC / TLCP）。查询对 relay 与 target 均加密——target 只见 relay，relay 只见密文。relay 兼容 `?targethost,targetpath` 模板，`relay: {allow_ports, allow_non_reserved_ports, allow_private_targets, allow_any_target, blacklisted_ips, skip_tls_verify}` 控制目的地与证书策略——与匿名 DNSCrypt relay 共用同一 `RelayPolicy` 词汇与同一目的地 gate（空 `allow_ports` = 默认 443；`allow_any_target` 为实验开关放行一切地址与端口，`blacklisted_ips` 恒优先）。三个监听路径归组在 `paths: {target, relay, configs}`（默认 `/dns-query`、`/proxy`——与 routedns 参考一致，relay stamp 各家广告自己的路径按需覆盖——`/.well-known/odohconfigs`）——校验器拒绝互相遮蔽的路径组合（relay/configs 与 target、彼此、以及共享端口上的 DoH 端点）。上游对 `/.well-known/odohconfigs` 自动发现（`application/octet-stream`，兼容 odoh-go 的 0xff06 版本字节），401 触发重取并重封一次
- **oDoH 密钥轮换**（可选）：`certificate.odoh.key_rotation_period` 周期换发目标密钥（三家族共享同一身份），`key_rotation_overlap`（默认 24h = 一个 configs 缓存生存期）让退役密钥继续可解密——持旧配置的客户端拿到应答而非 401
- **匿名 DNSCrypt**（[draft §10](docs/rfc/draft-denis-dprive-dnscrypt.txt)）：服务端 relay 是 dnscrypt listener 上的 `anonymized` rider（`mode: relay` = 纯 relay，普通查询拒绝——§10.3 的 relay 义务清单不含解密职责；`mode: dual` 与解密服务并存；`relay: {allow_ports, allow_non_reserved_ports, allow_private_targets, allow_any_target, blacklisted_ips}` 与 oDoH 共用同一 `RelayPolicy` 词汇（空 `allow_ports` = 默认 443；`allow_any_target` 为实验开关，放行全部地址与端口——WARP 的 100.64/10 段含内——`blacklisted_ips` 仍优先），防放大校验、中继证书缓存）；客户端上游 `relay` 字段或两段式 stamp `sdns://<relay>/<server>`——resolver 只见 relay，relay 无法解密
- **DNSCrypt 密钥轮换**：`certificate.dnscrypt.key_rotation_period` 配置短期密钥窗口换发周期（默认 8h，与参考实现同值）；旧窗口在证书有效期内继续可解密
- **DNS Cookie**（RFC 7873/9018）：服务端 cookie 密码学校验 + 24h 自动轮换；`certificate.cookie_secret`（32 个 hex 字符）为 anycast 多实例注入共享签名密钥（RFC 9018 §4.4——各实例返回一致 cookie）
- **SOCKS5 代理**：每上游可选（TCP CONNECT + UDP ASSOCIATE，[RFC 1928](docs/rfc/rfc1928.txt)）
- **TLS 隐私 Profile**：[RFC 8310](docs/rfc/rfc8310.txt) strict（默认）/ opportunistic

### 安全

- **DNSSEC**：DNSKEY→DS→RRSIG 完整信任链，NSEC/NSEC3 否定回答（[RFC 5155](docs/rfc/rfc5155.txt)），REVOKE 检查（[RFC 5011](docs/rfc/rfc5011.txt)）
- **五层防污染**（每上游可配）：hopguard（IP TTL 指纹，自学习基线）、spoofguard（UDP 多读确认）、poisonguard（递归越权检测）、splitguard（TCP 随机分段防 RST 注入）、capsguard（DNS 0x20 大小写随机化，[draft-vixie-dnsext-dns0x20](docs/rfc/draft-vixie-dnsext-dns0x20.txt)）
- **DNS Cookie**：SipHash-2-4（[RFC 9018](docs/rfc/rfc9018.txt)），密钥 24h 轮换并保留历史密钥
- **EDNS Padding**：[RFC 8467](docs/rfc/rfc8467.txt) 块大小，随机填充
- **ANY 最小响应**：[RFC 8482](docs/rfc/rfc8482.txt)
- **DNS64**：[RFC 6147](docs/rfc/rfc6147.txt)，默认前缀 `64:ff9b::/96`
- **ACL + 客户端命名**：条目为 CIDR、裸 IP 或客户端名（allow 命中即豁免的模型，allow 非空即白名单）；DoH 族走 `{endpoint}/{name}` 路径或 `{name}.{domain}` SNI，DoT/DoQ 族走 SNI——名字即凭证；拒绝回 REFUSED + EDE 18（[RFC 8914](docs/rfc/rfc8914.txt)）
- **反代真实 IP**：`server.trusted_proxies` 圈定可信代理后才读 `CF-Connecting-IP` 等头（右到左穿越可信跳）
- **KTLS 内核卸载**：TLS/HTTPS 加解密下放 Linux 内核（非 Linux 静默回退）

### 缓存与发现

- **纯内存**（默认）：LRU + zstd 压缩 + pre-packed 直发路径（命中零分配）；懒惰过期 + 容量淘汰；A/AAAA 按延迟探测排序
- **统一状态文件** `features.state_file`：一个 spillfile 多命名空间（缓存条目、延迟样本、委派快照、DNSCrypt 身份），共享句柄与异步写入器；不配置则全部内存态、重启冷启动
- **DNS64 前缀 / ECS**：[RFC 7871](docs/rfc/rfc7871.txt) 子网可配或 `"auto"` 检测；`prefer_stale` 服务过期缓存（[RFC 8767](docs/rfc/rfc8767.txt)）
- **解析器发现**：DDR（[RFC 9462](docs/rfc/rfc9462.txt)）+ RESINFO（[RFC 9606](docs/rfc/rfc9606.txt)）
- **规则集**：域名后缀 + IP CIDR（radix trie）标签引擎，上游按标签分流、zone 按标签过滤

## 快速开始

```bash
git clone https://github.com/hezhijie0327/ZJDNS && cd ZJDNS
sh scripts/prepare-patches.sh        # 物化 eTLS/gotlcp 补丁目录（首次构建必须）
go build -o zjdns ./cmd/zjdns

./zjdns                              # 默认配置 = 递归解析器（UDP/TCP 53）
./zjdns --generate-config            # 生成覆盖全部可配置项的示例（config.example.json 即其产物）
dig @127.0.0.1 example.com

# 加密协议烟测
kdig @127.0.0.1 -p 853 example.com +tls                       # DoT
kdig @127.0.0.1 -p 853 example.com +quic                      # DoQ
kdig @127.0.0.1 -p 443 example.com +https                     # DoH
dig @127.0.0.1 -p 443 2.dnscrypt-cert.example.com TXT         # DNSCrypt 证书
```

## 配置

`--generate-config` 的产物覆盖全部可配置项并随配置面同步（golden 测试保证不漂移）；以下为最常用子集。

### 服务端监听（listeners[]）

每个条目 = 一个监听器：`proto` 选协议（描述符表见 `config/protocol.go`——它是校验与装配的唯一协议知识源）、`port` 缺省取协议默认、HTTP 族可配 `path`。两个监听器可共享一个端口（描述符 `Shares` 拓扑判定，如 TCP 443 的 DoH 锚定组）；rider 以 `riders[]` 显式挂载（oDoH 挂上 `https` / `http3` / `http-tlcp` 即服务对应家族；`anonymized` 挂上 `dnscrypt` 即启用匿名 relay——省略 `relay{}` 块 = 默认策略：443-only 目标、仅公网；无需端口推断）。

```json
{ "proto": "https", "port": "443", "path": "/dns-query",
  "riders": [ { "name": "odoh", "mode": "dual" } ] }
```

### 上游服务器

```json
{ "address": "223.5.5.5:853", "proto": "tls", "server_name": "dns.alidns.com" }
```

`proto`：`udp` `tcp` `tls` `quic` `https` `http3` `odoh` `odoh3` `odoh-tlcp` `dtls` `tlcp` `http-tlcp` `dtlcp` `dnscrypt` `dnscrypt-tcp` `recursive`；`sdns://` 地址自动推导协议。

| 字段 | 说明 |
|------|------|
| `server_name` | TLS SNI / DNSCrypt provider name（安全协议必填） |
| `public_key` | DNSCrypt 公钥（hex；stamp 形式自动填充） |
| `pqdnscrypt` / `ephemeral_keys` | PQ 严格模式（`true` = 拒绝 Classical 回退，§11.9；默认 `false`） / 每查询 X25519 前向安全（默认 `true`） |
| `relay` | 上游 relay 跳：oDoH relay URI 模板（`{?targethost,targetpath}`）或匿名 DNSCrypt relay（`IP:port` / `host:port` / `sdns://` relay stamp）——两协议同名字段 |
| `proxy` | SOCKS5：`socks5://[user:pass@]host:port` |
| `fallback` | 兜底上游（见特性） |
| `match` | 规则集标签分流（`!tag` 取反） |
| `defense` | 有序防御中间件管道，如 `["poisonguard", "spoofguard", "hopguard", "capsguard"]`（五层：poisonguard 递归越权检测、spoofguard UDP 多读确认、hopguard TTL 指纹、splitguard TCP 分段、capsguard 0x20 随机化；列表顺序即组合顺序） |
| `mqtype` | RFC 10029 捆绑 QTYPE 列表（如 `[1, 28]`） |
| `privacy_profile` | `strict`（默认）/ `opportunistic` |
| `skip_tls_verify` `skip_cache` | 跳过证书验证 / 禁缓存 |

### 服务端监听与匿名化

```json
{
  "server": {
    "listeners": [
      { "proto": "udp", "port": "53" },
      { "proto": "tcp", "port": "53" },
      { "proto": "tls", "port": "853" },
      { "proto": "quic", "port": "853" },
      { "proto": "https", "port": "443", "path": "/dns-query",
        "riders": [ { "name": "odoh", "mode": "dual" } ] },
      { "proto": "http3", "port": "443", "path": "/dns-query",
        "riders": [ { "name": "odoh", "mode": "dual" } ] },
      { "proto": "http-tlcp", "port": "443", "path": "/dns-query",
        "riders": [ { "name": "odoh", "mode": "dual" } ] },
      { "proto": "dtls", "port": "853" },
      { "proto": "tlcp", "port": "853" },
      { "proto": "dtlcp", "port": "853" },
      { "proto": "dnscrypt", "port": "443",
        "riders": [ { "name": "anonymized", "mode": "dual",
          "relay": { "allow_ports": [443, 53], "blacklisted_ips": ["10.0.0.0/8"],
                     "allow_private_targets": false } } ] }
    ],
    "certificate": {
      "domain": "dns.example.com",
      "tls":   { "self_signed": true },
      "tlcp":  { "self_signed": true },
      "odoh":  { "key_rotation_period": "168h", "key_rotation_overlap": "24h" },
      "dnscrypt": {
        "public_key": "…", "private_key": "…",
        "key_rotation_period": "8h"
      }
    },
    "trusted_proxies": ["173.245.48.0/20"],
    "acl": { "deny": ["192.0.2.0/24"], "allow": ["alice", "10.0.0.0/8"] },
    "features": {
      "state_file": "/var/lib/zjdns/zjdns.state",
      "ecs_subnet": { "ipv4": "1.2.3.0/24", "ipv6": "2001:db8::/56" },
      "dns64": { "prefix": "64:ff9b::/96" },
      "cache": { "entries": { "limit": { "mem": 100000, "disk": 1000000 }, "prefer_stale": true } },
      "ktls": { "kernel_tx": true }
    }
  },
  "upstream": [
    { "address": "https://odoh.example.com/dns-query", "proto": "odoh",
      "server_name": "odoh.example.com",
      "relay": "https://odoh-proxy.example.com/proxy{?targethost,targetpath}" },
    { "address": "sdns://<dnscrypt-relay>/<dnscrypt-server>", "proto": "dnscrypt" }
  ]
}
```

`self_signed` 自动生成自签证书（含 `*.{domain}` SAN 供客户端命名）；`state_file` 不配置 = 全内存冷启动，DNSCrypt 证书跨重启稳定时必须配置。

### CLI 工具

```bash
./zjdns --dnsstamp --decode "sdns://..."              # 解码为上游 JSON（两段式含 relay 跳）
./zjdns --dnsstamp --encode --proto doh \             # 编码为 sdns://
    --stamp-addr 9.9.9.9 --provider-name dns.quad9.net:443 --path /dns-query
# --proto: plain dnscrypt dnscrypt-relay doh dot doq odoh-target odoh-relay

./zjdns --probe --pipeline    tcp://8.8.8.8:53       # RFC 7766 管线化探测
./zjdns --probe --conn-reuse  tls://1.1.1.1:853      # 连接复用
./zjdns --probe --idle-timeout tls://1.1.1.1:853     # 服务端空闲超时
./zjdns --probe --keepalive   tcp://8.8.8.8:53       # RFC 7828 EDNS TCP keepalive
```

### 规则集分流

```json
{
  "ruleset": [
    { "tag": "google", "type": "domain", "rule": ["google.com", "*.youtube.com"] },
    { "tag": "cn",     "type": "domain", "file": "china-domains.txt" },
    { "tag": "corp",   "type": "ip",     "rule": ["10.0.0.0/8"] }
  ],
  "upstream": [
    { "address": "8.8.8.8:53",         "proto": "udp", "match": ["google"] },
    { "address": "114.114.114.114:53", "proto": "udp", "match": ["cn"] }
  ]
}
```

`domain` 后缀匹配（`file` 每行一条，`#` 注释）；`ip` CIDR（radix trie）；`match` 兼作 zone 的客户端过滤。

## 构建与测试

```bash
go build -o zjdns ./cmd/zjdns                         # 构建
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o zjdns ./cmd/zjdns   # 交叉编译
go test ./... -short                                  # 全量测试
go test -bench=. -short -benchmem ./...               # Benchmark（基线见 docs/benchmark/）
golangci-lint run && golangci-lint fmt                # Lint（零警告门槛）
```

## 文档

| 文档 | 内容 |
|------|------|
| [AGENTS.md](AGENTS.md) | 工程契约与架构总览（agent-facing） |
| [AUDIT.md](AUDIT.md) | 审计 playbook |
| [docs/flowcharts.md](docs/flowcharts.md) | 查询管道 / 防污染 / DNSSEC / 递归解析流程图 |
| [docs/debug/debug.md](docs/debug/debug.md) | 调试配置、E2E 测试（含 routedns 互通、端口复用矩阵） |
| [docs/benchmark/benchmark.md](docs/benchmark/benchmark.md) | Benchmark 指南 |
| [docs/benchmark/loadtest.md](docs/benchmark/loadtest.md) | 全协议压测方法与基线（benchclient、pprof、瓶颈分析） |
| [docs/rfc/guideline.md](docs/rfc/guideline.md) | RFC 精华指南（关键常量 / 协议流程 / 合规状态） |
| [docs/rfc/](docs/rfc/) | 引用 RFC 与草案本地镜像（125 篇） |

## License

[Apache License 2.0 with Commons Clause v1.0](LICENSE)
