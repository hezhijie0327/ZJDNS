# ZJDNS

[![Version](https://img.shields.io/badge/Version-8.4.3-informational)](https://github.com/hezhijie0327/ZJDNS/releases)
[![License](https://img.shields.io/badge/License-Apache%202.0--Commons%20Clause-blue)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go)](https://go.dev/)

高性能递归 DNS 服务器：完整 DNSSEC 信任链、五层防污染、全协议加密传输（DoT / DoQ / DoH / DoH3 / DTLS / DNSCrypt / TLCP / DTLCP）、ODoH 匿名查询与匿名 DNSCrypt 中继。Go 1.27 实现，纯 Go 交叉编译（`CGO_ENABLED=0`），KTLS 内核卸载。

- 协议栈：Plain DNS / DoT / DoQ / DoH / DoH3 / ODoH / DTLS / DNSCrypt（含 PQ）/ TLCP / DTLCP，支持同一端口多协议共享

## 特性

### DNS 解析

- **递归解析**：从根服务器逐级走到权威服务器；QNAME 最小化（[RFC 9156](docs/rfc/rfc9156.txt)）；zone-cut 委派缓存（NS + DS）让子域查询跳过已知层级；CNAME 链循环检测与 [DNAME](docs/rfc/rfc6672.txt) 子树重定向；glue 仅作地址提示、可信 NS 地址由独立解析写入（[RFC 9471](docs/rfc/rfc9471.txt)）
- **上游转发**：多上游并发查询、首胜策略；`fallback` 兜底上游仅在主上游超时或全失败后采纳；同 key 并发 miss 合并为一次上游查询；**上游失败熔断**——连续 3 次失败的上游冷却 10s，期间只在无健康主上游时才重试，一次成功即恢复；首波对冲——主上游按探测延迟排序，超出首波后延迟 50ms 逐个加入；NXDOMAIN 双票确认——150ms 延迟窗内第二票即服务
- **失败负缓存**（[RFC 9520](docs/rfc/rfc9520.txt)）：SERVFAIL / DNSSEC 验证失败按 5s 起指数退避缓存（封顶 5min），命中不发出任何上游查询；客户端取消与策略拒绝不缓存
- **负缓存**（[RFC 2308](docs/rfc/rfc2308.txt)）：NXDOMAIN/NODATA 按 min(SOA MINIMUM, SOA TTL) 缓存；**NXDOMAIN 子树切割**（[RFC 8020](docs/rfc/rfc8020.txt)）——已否认名字的后代查询直接本地 NXDOMAIN
- **Aggressive NSEC**（[RFC 8198](docs/rfc/rfc8198.txt) / [RFC 9276](docs/rfc/rfc9276.txt)）：验证过的 NSEC/NSEC3 区间索引用于本地合成 NXDOMAIN/NODATA 与通配符展开应答（[RFC 9077](docs/rfc/rfc9077.txt) TTL 语义），Opt-Out 区间不合成；`features.cache.aggressive_nsec` 默认开启
- **Serving Stale**（[RFC 8767](docs/rfc/rfc8767.txt)）：`prefer_stale` 上游不可达时服务过期缓存（3 天保留期），响应附加 EDE 3
- **DNS64**（[RFC 6147](docs/rfc/rfc6147.txt)）：AAAA 缺失时从 A 合成（默认前缀 `64:ff9b::/96`），IPv4-mapped AAAA 视为无 AAAA，WKP 下排除私有 IPv4
- **多类型捆绑**（[RFC 10029](docs/rfc/rfc10029.txt)）：`mqtype` 一次查询带回多个记录类型（如 A + AAAA），合并记录 warm 缓存
- **紧凑否认**（[RFC 9824](docs/rfc/rfc9824.txt)）：出站查询设 CO 位，上游 NXNAME 信号自动恢复 NXDOMAIN 语义
- **UDP 分片避免**（[RFC 9715](docs/rfc/rfc9715.txt)）：响应上限 1400 字节，超限 TC + TCP 重试

### 加密传输

| 协议 | 默认端口 | 传输 | 标准 |
|------|----------|------|------|
| Plain DNS | 53 | UDP / TCP | [RFC 1035](docs/rfc/rfc1035.txt) |
| DoT | 853 | TCP + TLS 1.3 | [RFC 7858](docs/rfc/rfc7858.txt) |
| DoQ | 853 | QUIC（每流一查询，ID=0） | [RFC 9250](docs/rfc/rfc9250.txt) |
| DoH | 443 | HTTP/2 + `Cache-Control` 双向缓存 | [RFC 8484](docs/rfc/rfc8484.txt) |
| DoH3 | 443 | HTTP/3 | [RFC 9114](docs/rfc/rfc9114.txt) |
| JSON API | 443 | HTTP/2 / HTTP/3 / TLCP（`Accept: application/dns-json`） | Google `/resolve` 同构（无 RFC） |
| ODoH | 443 | HTTP/2 / HTTP/3 / TLCP + HPKE | [RFC 9230](docs/rfc/rfc9230.txt) |
| DNSCrypt | 443 | UDP / TCP + PQ KEM（X-Wing） | [draft-denis-dprive-dnscrypt](docs/rfc/draft-denis-dprive-dnscrypt.txt) |
| TLCP DoT | 853 | TCP + SM2/SM3/SM4 | [GB/T 38636-2020](docs/rfc/gb-t-38636-2020.md) |
| TLCP DoH | 443 | HTTP + SM2/SM3/SM4 | [GB/T 38636-2020](docs/rfc/gb-t-38636-2020.md) |
| DTLS | 853 | UDP + DTLS 1.2+，失败回退 DoT | [RFC 8094](docs/rfc/rfc8094.txt) |
| DTLCP | 853 | UDP + SM2/SM3/SM4 | [GM/T 0128-2023](docs/rfc/gm-t-0128-2023.md) |

- **端口共享**：同一端口多协议复用（如 TCP 443 = DoH + DoH-TLCP + DNSCrypt，UDP 853 = DoQ + DTLS + DTLCP），全部端口可配；合法共享组合静态判定，非法组合在配置校验时拒绝
- **rider 挂载**：ODoH、DoH JSON API 与匿名 DNSCrypt relay 以 `riders[]` 显式挂载到宿主监听（`https` / `http3` / `http-tlcp` / `dnscrypt`），各站点独立控制启停与策略；ODoH 与 JSON API 另可作独立监听（`{ "proto": "odoh" }` / `{ "proto": "json" }`）。统计分角色入桶（`zjdns.stats`）：ODoH target `odoh`/`odoh3`/`odoh-tlcp` 与 relay `odoh-relay`/`odoh3-relay`/`odoh-tlcp-relay`、匿名 DNSCrypt relay `dnscrypt-relay`/`dnscrypt-tcp-relay`、JSON API `json`/`json3`/`json-tlcp`
- **DoH JSON API**：Google `/resolve` 同构的 JSON 查询接口——`GET {path}?name=…&type=…` 返回 `Status`/`Question`/`Answer`… 文档（`type` 一律数字）；Cloudflare 风格：默认就在宿主监听的 DoH 路径（`/dns-query`）上服务，任何路径都要求 `Accept: application/dns-json`（`riders[].path` 可加额外别名，如 `/resolve`）；参数 `name` / `type`（数字或助记符）/ `cd` / `do` / `edns_client_subnet` / `ct`，浏览器 `fetch` 可直接读（CORS `*`）
- **TLS 特性**：TLS 1.3（[RFC 9846](docs/rfc/rfc9846.txt) bis，废弃 [RFC 8446](docs/rfc/rfc8446.txt)/RFC 5077，版本号 0x0304 向后兼容）+ 国密 SM 套件（[RFC 8998](docs/rfc/rfc8998.txt)，标准客户端不受影响）；证书压缩 zlib/brotli/zstd（[RFC 8879](docs/rfc/rfc8879.txt)）；会话复用 / Ticket（bis 的 PSK 交换，RFC 5077 机制已废弃）；KTLS 内核卸载（非 Linux 静默回退）；上游 ClientHello 指纹（`upstreams[].tls_fingerprint`，默认全能力集，可按上游选 Firefox / Chrome / Edge / Safari 浏览器指纹或 Go 标准库指纹；仅 eTLS 线路有效——tls / https / json / odoh，QUIC/HTTP3 走标准库握手，配置到其它协议会在校验期报错）；服务端 ServerHello 扩展顺序逐握手随机，握手日志记录对端 JA3
- **TCP 管线化**（[RFC 7766](docs/rfc/rfc7766.txt)）：连接复用 + 管线化连接池；**TCP Keepalive**（[RFC 7828](docs/rfc/rfc7828.txt)）服务端协商 + 客户端空闲管理

### DNSSEC

- **完整信任链**：DNSKEY→DS→RRSIG 逐级验证，根信任锚加载（[RFC 7958](docs/rfc/rfc7958.txt)：root-anchors.xml 下载前强制验随附 CMS 签名，链到内嵌 ICANN Root CA，验签失败回退内嵌 KSK）；**RFC 5011 信任锚自动化**（[RFC 5011](docs/rfc/rfc5011.txt)）——§4 状态机（Add Hold-Down 30 天 / REVOKE 自签即时吊销 / Remove Hold-Down 清理）、§2.3 定时活跃刷新（递归与转发模式均接入）、状态经统一 state file 持久化（重启不复活已吊销键）；每上游 `dnssec_enforce` fail-closed 强制验证
- **上游 DNSSEC 能力探测**：`dnssec_enforce` 转发上游启动时探测一次（DoH/DoH3/DoT/DoQ/DNSCrypt/TLCP 全协议覆盖）；剥夺 RRSIG 的上游会告警，其签名区应答带可执行原因的 EDE（区域顶点 EDE 10、区域下主机名 EDE 12），`dnssec_enforce` 下 fail-closed 拒绝；本地密码学验证从上游 AD 独立（DS/DNSKEY 以 CD=1 拉取 + 内嵌信任锚验证），已验 zone-key 与 DS 分层缓存，后续请求不再重复取链
- **签名算法**：RSASHA256/512（[RFC 5702](docs/rfc/rfc5702.txt)）、ECDSA P-256（[RFC 6605](docs/rfc/rfc6605.txt)）、Ed25519 / Ed448（[RFC 8080](docs/rfc/rfc8080.txt)）、SM2SM3 算法 17（[RFC 9563](docs/rfc/rfc9563.txt) 配套 SM3 DS 摘要）、ECC-GOST12 算法 23（[RFC 9558](docs/rfc/rfc9558.txt) 配套 GOST R 34.11-2012 DS 摘要）、ML-DSA-44 后量子（[draft-westerbaan-dnssec-mldsa](docs/rfc/draft-westerbaan-dnssec-mldsa.txt)）、ML-DSA-MTL 算法 19（[draft-kaizer-dnsop-ml-dsa-mtl-dnssec](docs/rfc/draft-kaizer-dnsop-ml-dsa-mtl-dnssec.txt)，Merkle 树阶梯验证）
- **PQC 降级防护**（draft-westerbaan §8.2）：DS 宣告算法 18 后 alg-18 RRSIG 强制存在——正向验证、zone-cut 穿越、递归走三处漏斗统一执行
- **根密钥哨兵**（[RFC 8509](docs/rfc/rfc8509.txt)）：`root-key-sentinel-is-/not-ta-<tag>` 标签将 Secure 验证应答翻转为 SERVFAIL，根密钥轮换就绪探测（与 RFC 5011 联动）
- **否定证明**：NSEC / NSEC3（[RFC 5155](docs/rfc/rfc5155.txt)）——Opt-Out 证明有效但不置 AD；祖先委派排除、CNAME 位检查（[RFC 6840](docs/rfc/rfc6840.txt)）
- **AD 位门控**（RFC 6840 §5.8）：仅客户端带 DO/AD 位时响应才置 AD；缓存按 DO 位分桶隔离（[RFC 3225](docs/rfc/rfc3225.txt)）
- **算法协商信号**（[RFC 6975](docs/rfc/rfc6975.txt)）：客户端 DAU/DHU/N3U 选项随查询携带——本地验证的解析发出其与验证器自身算法列表的并集（§4.2.1），非验证解析原样透传（§4.2.2）；从不自发添加，也不出现在应答中

### 隐私与匿名

- **ODoH**（[RFC 9230](docs/rfc/rfc9230.txt)）：target / relay 双角色 + 三族上游客户端（`odoh` / `odoh3` / `odoh-tlcp`）；查询对 relay 与 target 均加密——target 只见 relay，relay 只见密文；目标密钥自动轮换，持旧配置的客户端平滑过渡
- **匿名 DNSCrypt relay**：转发加密查询——不解密、不缓存，带防放大校验；客户端经 `relay` 字段或两段式 stamp（`sdns://<relay>/<server>`）走中继
- **DNS Cookie**（[RFC 7873](docs/rfc/rfc7873.txt) / [RFC 9018](docs/rfc/rfc9018.txt)）：SipHash-2-4 密码学校验 + 24h 自动轮换；anycast 多实例共享签名密钥；流式传输不回 BADCOOKIE
- **EDNS Padding**（[RFC 7830](docs/rfc/rfc7830.txt) / [RFC 8467](docs/rfc/rfc8467.txt)）：查询 128 / 响应 468 块大小，支持客户端 `+nopadding` 退出
- **ECS**（[RFC 7871](docs/rfc/rfc7871.txt)）：子网可配或 `"auto"` 检测；出站源前缀截断到最大可缓存前缀（`ipv4_prefix`/`ipv6_prefix` 可配，默认 /24、/56）；缓存按 ECS 前缀分桶；REFUSED 时剥除重试
- **SOCKS5 代理**：每上游可选（TCP CONNECT + UDP ASSOCIATE，[RFC 1928](docs/rfc/rfc1928.txt)），全协议池化
- **TLS 隐私 Profile**：[RFC 8310](docs/rfc/rfc8310.txt) strict（默认）/ opportunistic

### 特殊域名与解析器发现

- **特殊用途域名本地应答**：[RFC 6761](docs/rfc/rfc6761.txt) registry（`localhost.` → 127.0.0.1/::1，`test.` / `invalid.` NXDOMAIN）+ [RFC 6303](docs/rfc/rfc6303.txt) 私有地址反向区域 + `.onion.`（[RFC 7686](docs/rfc/rfc7686.txt)）+ `home.arpa.`（[RFC 8375](docs/rfc/rfc8375.txt)，DS+DO 查询放行转发）——zone 规则优先于 registry 默认
- **zone 规则引擎**：自定义区域数据、zone 文件导入、通配符匹配（[RFC 4592](docs/rfc/rfc4592.txt)）、CHAOS 动态端点（`zjdns.stats` / `trustanchor.zjdns` / `whoami` / `*.clear` 等）
- **NSID**（[RFC 5001](docs/rfc/rfc5001.txt)）：EDNS NSID 选项回填本机标识，anycast 实例识别
- **解析器发现**：DDR（[RFC 9462](docs/rfc/rfc9462.txt)）经 SVCB/HTTPS 记录公布加密端点 + RESINFO（[RFC 9606](docs/rfc/rfc9606.txt)）公布能力（`qnamemin` / `exterr` / `infourl`）

### 安全

- **五层防污染**（每上游按 `defense[]` 有序组合）：

| 机制 | 防护对象 | 原理 |
|------|----------|------|
| `poisonguard` | 递归 | 区域权威交叉验证 |
| `spoofguard` | UDP | 多读确认，多包交叉比对 |
| `hopguard` | UDP | IP TTL 指纹 + 自学习基线 |
| `splitguard` | TCP | 随机载荷分段，防 RST 注入 |
| `capsguard` | 全部 | DNS 0x20 请求大小写随机化（[draft-vixie-dnsext-dns0x20](docs/rfc/draft-vixie-dnsext-dns0x20.txt)），缓存命中响应回显客户端原始大小写 |

- **异常查询必答**（[RFC 8906](docs/rfc/rfc8906.txt)）：未知类型 / 未知 EDNS 选项 / BADVERS 等结构异常查询按矩阵响应，14/14 探针用例通过
- **EDE 扩展错误码**（[RFC 8914](docs/rfc/rfc8914.txt)）：DNSSEC Bogus / Stale Answer / Prohibited / No Reachable Authority 等全程透传
- **ANY 最小响应**（[RFC 8482](docs/rfc/rfc8482.txt)）：HINFO 应答；AXFR/IXFR 拒绝（REFUSED + EDE 30）
- **ACL + 客户端命名**：条目为 CIDR、裸 IP 或客户端名（allow 命中即豁免，allow 非空即白名单）；DoH 族走 `{endpoint}/{name}` 路径或 `{name}.{domain}` SNI，DoT/DoQ 族走 SNI——名字即凭证；拒绝回 REFUSED + EDE 18
- **反代真实 IP**：`server.trusted_proxies` 圈定可信代理后才读 `CF-Connecting-IP` 等转发头
- **上游身份钉扎**：`sdns://` 地址的证书哈希（[draft-denis-dns-stamps](docs/rfc/draft-denis-dns-stamps.txt) §6.2.1）在每个 TLS 栈的链校验之后强制核对，`skip_tls_verify` 下依然生效；provider name 钉到 stamp 地址与 bootstrap 列表，上游拨号不经系统解析器
- **解析器 fuzz**：9 个 fuzz 目标（DNS Stamp、DNSCrypt 证书、spillfile、ODoH 报文与配置、DNS 名字解压、DNS 0x20 大小写随机化），记录在案的失败输入留作 `go test` 回归语料

## 快速开始

```bash
git clone https://github.com/hezhijie0327/ZJDNS && cd ZJDNS
sh scripts/prepare-patches.sh        # 物化 eTLS/gotlcp 补丁目录（首次构建必须）
go build -o zjdns ./cmd/zjdns

./zjdns --check --config zjdns.json   # 只校验配置，不启动（任何错误退出码 1）
./zjdns                              # 默认配置 = 递归解析器（UDP/TCP 53）
dig @127.0.0.1 example.com

# 加密协议烟测
kdig @127.0.0.1 -p 853 example.com +tls                       # DoT
kdig @127.0.0.1 -p 853 example.com +quic                      # DoQ
kdig @127.0.0.1 -p 443 example.com +https                     # DoH
dig @127.0.0.1 -p 443 2.dnscrypt-cert.example.com TXT         # DNSCrypt 证书

# 全量测试 / Benchmark
go test ./... -short
go test -bench=. -short -benchmem ./...
```

## 配置 / 用法

`--generate-config` 生成覆盖全部可配置项的示例（[config.example.json](config.example.json) 即其产物，golden 测试保证随配置面同步）；以下为最常用子集。

### 监听（server.listeners[]）

每个条目 = 一个监听器：`proto` 选协议、`port` 缺省取协议默认、HTTP 族可配 `path`；`riders[]` 显式挂载附加服务。两个监听器可共享一个端口（如 TCP 443 的 DoH 锚定组）。

```json
{ "proto": "https", "port": "443", "path": "/dns-query",
  "riders": [ { "name": "odoh", "mode": "dual" }, { "name": "json" } ] }
{ "proto": "json", "port": "8443" }
```

`json` 即 DoH JSON API：挂在 `https` / `http3` / `http-tlcp` 监听上时不需任何设置——默认在宿主监听的 DoH 路径（`/dns-query`）上服务；或以独立条目 `{ "proto": "json" }` 单开端口（`path` 默认 `/dns-query`）。Cloudflare 风格：必须声明 `Accept: application/dns-json`（不带则透传给 DoH handler）；`riders[].path` 可选加额外别名（如 `/resolve`）。`curl -k -H 'accept: application/dns-json' 'https://127.0.0.1:443/dns-query?name=example.com&type=A'`。

ODoH 三族（`https` / `http3` / `http-tlcp` rider 或独立 `odoh` 条目）与匿名 DNSCrypt（`dnscrypt` listener 上的 `anonymized` rider，`mode: dual` 与解析并存 / `mode: relay` 纯 relay）共用同一 `relay{}` 目的策略，allow/deny 双列表与 ACL 同词同义：`ports: {allow, deny}`（端口或 `"1000-2000"` 范围）与 `addresses: {allow, deny}`（CIDR/IP）。**allow 恒优先**；两表均未命中时保持 fail-closed 默认（公网单播 + 仅 443）。语义细节见 [AGENTS.md](AGENTS.md)。

### 上游（upstreams[]）

```json
{ "address": "223.5.5.5:853", "proto": "tls", "server_name": "dns.alidns.com" }
{ "address": "https://dns.google/resolve", "proto": "json", "server_name": "dns.google" }
```

`proto`：`udp` `tcp` `tls` `quic` `https` `json` `json3` `json-tlcp` `http3` `odoh` `odoh3` `odoh-tlcp` `dtls` `tlcp` `http-tlcp` `dtlcp` `dnscrypt` `dnscrypt-tcp` `recursive`；`sdns://` 地址自动推导协议、`server_name`、DNSCrypt 公钥与证书哈希，两段式 `sdns://<relay>/<target>` 同时填好 `relay`。`json` 为 DoH JSON API 上游（Cloudflare 风格：`GET {URL}?name=…&type=…` + `Accept: application/dns-json`；地址给 https URL，如 `https://dns.google/resolve` 或 `https://cloudflare-dns.com/dns-query`，与 `https` 共用 eTLS 客户端栈——proxy / `tls_fingerprint` / 连接池）；`json3` / `json-tlcp` 为其 HTTP/3 与 TLCP 传输变体）。

| 字段 | 说明 |
|------|------|
| `server_name` | TLS SNI / DNSCrypt provider name（安全协议必填） |
| `public_key` | DNSCrypt 公钥（hex；stamp 形式自动填充） |
| `pq_dnscrypt` / `ephemeral_keys` | PQ 严格模式（拒绝 Classical 回退）/ 每查询 X25519 前向安全（默认 `true`） |
| `relay` | 上游 relay 跳：ODoH relay URI 模板（`{?targethost,targetpath}`）或匿名 DNSCrypt relay（`IP:port` / `host:port` / `sdns://` relay stamp）——两协议同名字段 |
| `proxy` | SOCKS5：`socks5://[user:pass@]host:port` |
| `fallback` | 兜底上游 |
| `match` | 规则集标签分流（`!tag` 取反） |
| `defense` | 有序防御管道，如 `["poisonguard", "spoofguard", "hopguard", "capsguard"]`（列表顺序即组合顺序） |
| `mqtype` | RFC 10029 捆绑 QTYPE 列表（如 `[1, 28]`） |
| `dnssec_enforce` | bogus 应答 fail-closed（SERVFAIL + EDE）：递归上游默认开启（RFC 4035 §5.5），转发上游默认关闭 |
| `privacy_profile` | `strict`（默认）/ `opportunistic`（RFC 8310 §5） |
| `skip_tls_verify` / `skip_cache` | 跳过证书验证（仅 `privacy_profile: "opportunistic"` 下允许，否则配置加载失败）/ 禁缓存 |
| `client_cert` | 出站 mTLS 客户端证书（嵌套块，字段名与 certificate 块一致，见下方"双向认证"） |

### 双向认证（mTLS）

入站（服务端要求客户端证书；`certificate.tls` 管标准 TLS 家族，`certificate.tlcp` 管 TLCP 家族）：

```json
"certificate": {
  "tls":  { "cert_file": "cert.pem", "key_file": "key.pem", "client_ca_file": "client-ca.pem" },
  "tlcp": { "sign_cert_file": "sign.pem", "sign_key_file": "sign.key", "enc_cert_file": "enc.pem", "enc_key_file": "enc.key", "client_ca_file": "client-ca.pem" }
}
```

`client_ca_file` 存在即启用 `RequireAndVerifyClientCert`（RFC 9846/8446 §4.3.2/§4.4.2，GB/T 38636-2020 §6.4.5.5）：无证书或链不信任的客户端在握手期被 `certificate_required` 拒绝。武装后入站 DoQ/DoH3 拒绝 0-RTT（RFC 8446 §8 重放无解、RFC 9001 §4.6）并在客户端证书验证完成前不处理任何查询；非 QUIC 协议的查询本就只能在握手完成后读取。客户端证书身份映射到 client-name——SAN DNS 的 `{name}.{domain}` 优先、CN 兜底，凭证优先级 **证书 > path > SNI**；ACL 的 client-name 条目与按名统计直接生效。会话恢复时证书链随 ticket 携带并重新校验，身份稳定。可与 kTLS 同时开启（认证在握手期完成，record 层随后才移交内核）。

rider 与 standalone 形态自动继承：`json` rider（DoH/DoH3/HTTP-TLCP 挂载）与独立 `json` 监听、ODoH 三个家族站点（含 standalone）都从同一武装后的 TLS 配置派生，无需单独配置；JSON API 的客户端证书身份在全部四种形态生效（TLCP 家族经 stashed-conn 读取）。出站 `json` / `json3` / `json-tlcp` / `odoh` 上游沿对应协议栈携带同一 `client_cert`。

出站（向要求客户端证书的上游出示身份）：

```json
{ "address": "203.0.113.1:853", "proto": "tls", "server_name": "dns.example.net",
  "client_cert": { "cert_file": "client.pem", "key_file": "client.key" } }
{ "address": "203.0.113.3:953", "proto": "tlcp", "server_name": "dns.example.net",
  "client_cert": { "sign_cert_file": "sign.pem", "sign_key_file": "sign.key",
                   "enc_cert_file": "enc.pem", "enc_key_file": "enc.key" } }
```

标准 TLS 家族（`tls` `quic` `https` `json` `json3` `http3` `dtls` `odoh` `odoh3`）用 `cert_file`/`key_file` 单证书；TLCP 家族（`tlcp` `http-tlcp` `json-tlcp` `odoh-tlcp` `dtlcp`）按国标双证书（§6.4.5.7，CertificateVerify 覆盖加密证书 §6.4.5.9）。家族不匹配、字段不成对、文件缺失在配置校验期报错。

### 完整示例

```json
{
  "server": {
    "listeners": [
      { "proto": "udp", "port": "53" },
      { "proto": "tcp", "port": "53" },
      { "proto": "tls", "port": "853" },
      { "proto": "quic", "port": "853" },
      { "proto": "https", "port": "443", "path": "/dns-query",
        "riders": [ { "name": "odoh", "mode": "dual" }, { "name": "json" } ] },
      { "proto": "http3", "port": "443", "path": "/dns-query",
        "riders": [ { "name": "odoh", "mode": "dual" } ] },
      { "proto": "http-tlcp", "port": "443", "path": "/dns-query",
        "riders": [ { "name": "odoh", "mode": "dual" } ] },
      { "proto": "json", "port": "10446" },
      { "proto": "dtls", "port": "853" },
      { "proto": "tlcp", "port": "853" },
      { "proto": "dtlcp", "port": "853" },
      { "proto": "dnscrypt", "port": "443",
        "riders": [ { "name": "anonymized", "mode": "dual",
          "relay": { "ports": { "allow": [443, 53] },
                     "addresses": { "deny": ["10.0.0.0/8"] } } } ] }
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
      "ecs": { "ipv4": "1.2.3.0/24", "ipv6": "2001:db8::/56" },
      "dns64": { "prefix": "64:ff9b::/96" },
      "cache": { "entries": { "limit": { "mem": 100000, "disk": 1000000 }, "prefer_stale": true, "aggressive_nsec": true } },
      "ktls": { "kernel_tx": true }
    }
  },
  "upstreams": [
    { "address": "https://odoh.example.com/dns-query", "proto": "odoh",
      "server_name": "odoh.example.com",
      "relay": "https://odoh-proxy.example.com/proxy{?targethost,targetpath}" },
    { "address": "sdns://<dnscrypt-relay>/<dnscrypt-server>", "proto": "dnscrypt" }
  ]
}
```

`self_signed` 自动生成自签证书（含 `*.{domain}` SAN 供客户端命名）；`state_file` 不配置 = 全内存冷启动，要求 DNSCrypt 证书跨重启稳定时必须配置。

### CLI 工具

```bash
./zjdns --check --config zjdns.json              # 只校验配置，不启动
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
  "rulesets": [
    { "tag": "google", "type": "domain", "rule": ["google.com", "*.youtube.com"] },
    { "tag": "cn",     "type": "domain", "file": "china-domains.txt" },
    { "tag": "corp",   "type": "ip",     "rule": ["10.0.0.0/8"] }
  ],
  "upstreams": [
    { "address": "8.8.8.8:53",         "proto": "udp", "match": ["google"] },
    { "address": "114.114.114.114:53", "proto": "udp", "match": ["cn"] }
  ]
}
```

`domain` 后缀匹配（`file` 每行一条，`#` 注释）；`ip` CIDR（radix trie）；`match` 兼作 zone 的客户端过滤。

## 文档

| 文档 | 内容 |
|------|------|
| [docs/README.md](docs/README.md) | 文档索引——导航树与约定 |
| [AGENTS.md](AGENTS.md) | 工程契约与架构总览（agent-facing） |
| [AUDIT.md](AUDIT.md) | 审计 playbook——威胁模型、加固清单、审计维度与门禁、根因模式 |
| [docs/flowcharts.md](docs/flowcharts.md) | 查询管道 / 防污染 / DNSSEC / 递归解析流程图 |
| [docs/rfc/guideline.md](docs/rfc/guideline.md) | RFC 精华指南——逐条合规状态（关键常量 / 协议流程 / 实现位置） |
| [docs/debug/debug.md](docs/debug/debug.md) | 调试配置、E2E 测试（含 routedns 互通、端口复用矩阵） |
| [docs/benchmark/benchmark.md](docs/benchmark/benchmark.md) | Benchmark 指南 |
| [docs/benchmark/loadtest.md](docs/benchmark/loadtest.md) | 全协议压测方法与基线（benchclient、pprof、瓶颈分析） |
| [docs/poc/README.md](docs/poc/README.md) | 防污染机制 PoC 程序（hopguard / spoofguard / splitguard / poisonguard / capsguard） |
| [docs/rfc/README.md](docs/rfc/README.md) | RFC / 草案 / 国密标准本地镜像索引 |

## License

[Apache License 2.0 with Commons Clause v1.0](LICENSE)
