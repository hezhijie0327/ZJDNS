# RFC 精华指南

每个 RFC 与国密标准的核心协议要点提炼，供开发者快速理解规范要求而无需阅读标准全文。

格式：**概述 → 常量 → 关键要求 → 协议流程 → 我们的实现**

## 状态图例

Section 标题栏位格式：`[RFC NNNN: 状态]` `合规标记`

| 标记 | RFC 状态 | 说明 |
|------|----------|------|
| `[Standard]` | Internet Standard (STD) | 正式互联网标准 |
| `[Internet Standard]` | Internet Standard (STD) | 正式互联网标准 |
| `[Proposed Standard]` | Standards Track | 标准轨道提案 |
| `[Best Current Practice]` | BCP | 当前最佳实践 |
| `[Informational]` | Informational | 信息性文档 |
| `[Experimental]` | Experimental | 实验性协议 |
| `[Historic]` | Historic | 已废弃/被取代 |
| `[现行]` | 国密标准 | GB/T、GM/T 现行国家标准/行业标准（非 RFC） |

| 标记 | 合规状态 | 说明 |
|------|----------|------|
| `[OK]` | 合规 | 已完整实现 |
| `[PARTIAL]` | 部分合规 | 已知差距，见条目详情 |
| `[REF]` | 参考 | 不适用（非递归解析器职责）或仅供参考 |
| `[MISSING]` | 不合规 | 要求未实现（当前无此项） |

## RFC 768 — User Datagram Protocol  `[RFC 768: Standard (STD 6)]`  `[OK]`
**DNS 的 UDP 传输基础（端口 53、最大 512 字节消息、无连接语义）。**

- UDP 头 8 字节；IPv4 最小 MTU 68、IPv6 最小 MTU 1280
- 512 字节限制 → EDNS(0)（RFC 6891）扩展

### 我们的实现

- 全链路 UDP 支持（服务端 + 上游客户端），EDNS 载荷 1232——已验证

---

## RFC 1034 — DNS 概念与设施  `[RFC 1034: Internet Standard (STD 13)]`  `[OK]`
**域名系统（DNS）的概念基础：命名空间、资源记录、名称服务器、解析器算法。**

### 关键常量

- 域名最大长度: **255** 字节（线格式）、**253** 字符（表示格式）
- 标签最大长度: **63** 字符
- 标签类型: 标准（高 2 位 = 00）、压缩指针（= 11）
- SOA 字段: SERIAL（32 位）、REFRESH、RETRY、EXPIRE、MINIMUM（均秒）

### 关键要求

- **MUST**: 标签大小写不敏感比较（ASCII，高零位）
- **MUST**: 压缩指针的标签必须能在任意消息位置出现（所有实现必须能解析）
- **MUST**: CNAME 记录与同标签其他记录互斥
- **MUST**: NS/MX RData 不能是别名（CNAME）
- **MUST**: DNS Header 的 Z 标志（保留位）必须为 0
- **SHOULD**: UDP 重传间隔最低 2–5 秒

### 关键概念

- **区域切割（Zone Cut）**: 父域 NS 记录委托到子域权威服务器，glue 记录位于 Additional Section
- **泛域名（Wildcard）**: `*.example.com` 匹配下层标签但不匹配自身；显式数据抑制泛域名；委托取消泛域名
- **CNAME 处理**: CNAME 存在时不得有其他 RR；解析器跟随 CNAME 链（循环检测）
- **否定回答缓存**（§4.3.4）: 权威 SOA 放入 Authority Section；SOA MINIMUM 控制否定 TTL

### 解析器算法（§5.3.3）

1. 查找本地缓存/主机信息
2. 查找最佳 NS 服务器
3. 按需向 NS 发送查询
4. 分析响应（回答/委托/CNAME/错误）

### 我们的实现

- 递归解析器实现完整的 §5.3.3 算法（`server/resolver/recursive.go`）
- `zonecut.go`：区域切割检测与 glue 记录处理
- CNAME 链处理在 `cname.go` 带循环检测

## RFC 1035 — DNS 实现规范  `[RFC 1035: Internet Standard (STD 13)]`  `[OK]`
**域名系统（DNS）的线格式、消息结构、传输协议和查询语义。**

### 关键常量

- DNS 端口: **53** (UDP + TCP)
- 域名最大长度: **255** 字节（线格式）= 253 字符（表示格式，去掉长度前缀和根终止符）
- 标签最大长度: **63** 字符
- UDP 消息最大: **512** 字节（无 EDNS）

### 关键要求

- **MUST**: UDP 和 TCP 均使用端口 53
- **MUST**: TCP 消息以 2 字节大端长度前缀开头
- **MUST**: 支持 TCP 连接复用（同一连接多查询）
- **MUST**: 截断（TC）响应触发 TCP 重试
- TCP 空闲超时建议约 **2 分钟**

### 我们的实现

- `config.MaxDNSMessageSize = 65535`（TCP 最大消息）
- `config.MaxDomainLength = 253`
- TCP 管线化：`server/transport/pool/tcp_conn.go` + `tcp_conn.go`（RFC 7766 增强）

---

## RFC 1348 — NSAP Records（已废弃）  `[RFC 1348: Historic (Obsoleted by RFC 1706)]`  `[REF]`
**NSAP RR（22）：OSI NSAP 地址的 DNS 发布（后被 RFC 1706 取代并从标准中移除）。**

### 我们的实现

- `[REF]` 历史参考

---

## RFC 1876 — LOC Record  `[RFC 1876: Experimental]`  `[OK]`
**LOC RR（29）：地理定位（纬度/经度/高度/精度）。**

### 我们的实现

- miekg/dns 类型支持；zone 规则可配置——已验证

---

## RFC 1995 — Incremental Zone Transfer (IXFR)  `[RFC 1995: Proposed Standard]`  `[REF]`
**增量区域传输：仅传输变化的 RRset（SOA SERIAL 比较）。**

### 我们的实现

- `[REF]` 参考：ZJDNS 不做区域传输（非权威）；AXFR/IXFR 查询被拒绝（REFUSED + EDE 30）——已验证；ANY 不拒绝——按 RFC 8482 以 HINFO "RFC8482" 最小应答——已验证

---

## RFC 1996 — DNS NOTIFY  `[RFC 1996: Proposed Standard]`  `[REF]`
**区域变更提示：主服务器通知辅助服务器"区域变了"，辅助再发起 SOA 查询/传输。**

### 我们的实现

- `[REF]` 参考：非权威/辅助场景，ZJDNS 无此职责

---

## RFC 2065 / 2537 / 3110 / 3445 — DNSSEC 历史与旧算法  `[RFC 2065: Historic (Obsoleted by RFC 4033–4035) | RFC 2537: Historic (Obsoleted by RFC 3110) | RFC 3110: Historic (Obsoleted) | RFC 3445: Historic (Obsoleted by RFC 4033–4035)]`  `[REF]` `[REF]` `[REF]` `[REF]`

**历史参考：**
- 2065: DNSSEC 原始规范（被 2535 取代）
- 2537: RSA/MD5 KEY/SIG（算法 1，已废弃）
- 3110: RSA/SHA-1 SIG 与 KEY（算法 5，已废弃）
- 3445: 限制 KEY RR 作用域（仅静态/动态更新标识，后被 4034 DNSKEY 取代）

### 我们的实现

- `[REF]` 历史参考：现代 DNSSEC 见 RFC 4033/4034/4035、5702、6605、8080 条目

---

## RFC 2136 — Dynamic Updates in the DNS (DNS UPDATE)  `[RFC 2136: Proposed Standard]`  `[REF]`
**DNS 动态更新协议（UPDATE 消息、Prerequisite 与 Update 段、SOA 序列号递增）。**

### 关键点

- OPCODE=5；Prerequisite（依赖检查）与 Update（添加/删除/替换）段
- 更新须经授权（TSIG/源地址）；SOA SERIAL 由主服务器维护

### 我们的实现

- `[REF]` 参考：ZJDNS 非权威服务器，不提供动态更新；Validation 中间件拒绝非 QUERY opcode（NOTIMP）——已验证

---

## RFC 2181 — DNS 规范澄清  `[RFC 2181: Proposed Standard]`  `[OK]`
**对 RFC 1034/1035 的关键澄清：RRsets、TC 位语义、TTL 一致性、缓存信任等级。**

### 关键要求

- **MUST**: 同标签、同类、同类型的所有 RR 组成一个 RRSet，查询返回完整的 RRSet
- **MUST**: RRSet 内所有 RR 的 TTL 必须一致（不一致视为错误，取最小值）
- **MUST**: 服务器绝不将缓存 RR 与响应合并形成 RRSet
- **MUST**: 源地址选择：UDP 响应的源 IP 必须匹配查询的目标 IP
- **MUST**: NS/MX RData 不能是别名（CNAME）
- **MUST NOT**: Additional/Authority Section 中非权威数据不可缓存为回答

### TC 位语义（§9）

- TC **仅**在必须的完整 RRSet 放不下时设置
- **不应**因 Additional Section 数据放不下而设 TC
- TC 设置时可保留部分 RRSet；接收者应忽略并改用 TCP

### 缓存信任等级（§5.4.1）

1. 主区域文件数据
2. 区域传输（AXFR/IXFR）
3. 权威 Answer Section
4. 权威 Authority Section
5. Glue 数据
6. 非权威 Answer Section
7. 权威响应的 Additional Section / 非权威的 Authority Section
8. 额外信息（最低信任）

### TTL 限制（§8）

- TTL 为无符号 32 位（最大 2^31 − 1）
- MSB 置位的 TTL 值应视为 0（RFC 2181 §8 原文——**已被 RFC 8767 §4 推翻**：MSB 置位的 TTL 按正值处理，实现遵循 RFC 8767）
- 实现可以强制上限

### 我们的实现

- TC 语义：`server/handler_bridge.go` 分级截断（§9——先剥 Additional、再剥 Authority，仅 Answer 放不下才 TC=1 回退 `TruncateWire` 保 OPT；RFC 8914 §3 的 EDE 取舍由构造保证）。**已知偏差**：当 OPT 保持拼接两级都放不下、而一次普通节裁剪恰好放得下时，该回退发出的响应不带 OPT 且 TC=0——RFC 6891 §6.1.1 要求 OPT-in/OPT-out 对称（带 OPT 的查询必得带 OPT 的响应）；触发需要响应头部预算恰好落在两个拼接块与单节之间，实践中罕见，TC=1 路径（保 OPT）总是可达
- RRSet 验证：`dnssec/crypto.go` 遵循 §5
- 源地址选择：多宿主主机按 §4.1 将应答源地址写为查询目的地址——listener 经 `ipv4.ReadBatch` + `FlagDst` 捕获 dst 入 `sess.OOB`，fork 的 `Msg.WriteTo` 内置 `udpoob.Source` 回写 Src=dst（单地址主机无差异；非 unix 平台回退内核默认）
- §5.2 混合 TTL：`cache.cacheTTL` 取全段最低 TTL——任一字面零 TTL 记录钳制整条为 0、不缓存（`TestSet_ZeroTTLNotCached`）；MSB 置位的 TTL 按正值处理（RFC 8767 §4，取代 §8 的"视为 0"）并照常封顶（`TestCacheTTL_MSBSetPositive`）

## RFC 2308 — Negative Caching of DNS Queries (DNS NCACHE)  `[RFC 2308: Proposed Standard]`  `[OK]`
**负缓存：NXDOMAIN/NODATA 响应的缓存规则——TTL = min(SOA 的 MINIMUM 字段, SOA 自身 TTL)，无 SOA 不缓存。**

### 关键要求

- §5: 负响应的缓存 TTL 是 SOA MINIMUM 字段与 SOA 记录 TTL 的**较小值**（并非 Authority 段各记录的最小 TTL）
- §5: 不含 SOA 的负响应 **SHOULD NOT** 缓存；TTL 0 的负响应同理
- 负缓存条目到期前，权威方可能的"名称已创建"事件无法通知解析方——TTL 上限即为此权衡
- 取代 RFC 2308 之前的旧实现（旧 NSCD 行为把 MINIMUM 当作整个 SOA 的 TTL）

### 我们的实现

- `cache/wire.go cacheTTL`：空 Answer（NXDOMAIN/NODATA）→ 扫 Authority 取首个 SOA，TTL = min(Minttl, SOA.TTL)，封顶 `DefaultMaxCacheableTTL`；无 SOA / MINIMUM=0 → 不缓存
- 回归：`TestSet_NegativeTTL`（5 例：minimum 优先/soa ttl 优先/无 SOA/零 minimum/封顶）
- （此前实现取全段最小正 TTL——典型为 SOA 自身 TTL，负缓存超存数倍；2026-09 修复）

## RFC 2671 — Extension Mechanisms for DNS (EDNS0)  `[RFC 2671: Historic (Obsoleted by RFC 6891)]`  `[REF]`
**EDNS(0) 原始规范（被 RFC 6891 取代）：OPT 伪记录、UDP 载荷扩展、扩展 RCODE。**

### 我们的实现

- 已实现（RFC 6891 条目）；本条目为历史参考

---

## RFC 2782 — SRV Record  `[RFC 2782: Proposed Standard]`  `[OK]`
**SRV RR（33）：服务定位（`_service._proto.name` → 目标 + 端口 + 权重/优先级）。**

### 关键点

- RDATA: priority、weight、port、target；权重 0 表示无负载均衡偏好
- 客户端按 priority 升序、weight 随机选择

### 我们的实现

- miekg/dns 类型支持；zone 规则可配置——已验证

---

## RFC 2845 / 4635 — TSIG  `[RFC 2845: Proposed Standard | RFC 4635: Proposed Standard]`  `[REF]` `[REF]`

**TSIG（250）：事务签名（HMAC-SHA* 的共享密钥认证，4635 定义 HMAC-SHA1/224/256/384/512 算法标识）。**

### 关键点

- 签名覆盖消息 + TSIG 变量（时间戳、MAC 等）；时间戳防重放（±300s 窗口）
- 用于动态更新、区域传输、缓存投毒防护

### 我们的实现

- `[REF]` 参考：ZJDNS 上游查询/客户端不启用 TSIG（RFC 8945 提及但无部署需求）；miekg/dns 类型支持

---

## RFC 2915 / 3401 / 3402 / 3403 — NAPTR 与 DDDS  `[RFC 2915: Proposed Standard (Obsoleted by RFC 3401–3403) | RFC 3401: Informational | RFC 3402: Proposed Standard | RFC 3403: Proposed Standard]`  `[REF]` `[OK]` `[OK]` `[OK]`

**NAPTR RR（35）+ DDDS 框架三部曲：字符串重写规则驱动的服务解析（ENUM、SIP 等）。**

- NAPTR RDATA: order、preference、flags（"s"/"a"）、service、regexp、replacement
- DDDS 算法：迭代应用重写规则直到 terminal 规则；RFC 3403 定义 DNS 作为 DDDS 数据库的编码

### 我们的实现

- miekg/dns 类型支持；zone 规则可配置——已验证

---

## RFC 2929 / 6895 — DNS IANA Considerations  `[RFC 2929: Best Current Practice (BCP 42) | RFC 6895: Best Current Practice (BCP 182)]`  `[REF]` `[REF]`

**DNS 参数注册表管理：类型/类/操作码/RCODE 的分配政策与保留。**

### 我们的实现

- `[REF]` 参考：类型/选项号与 miekg/dns 一致

---

## RFC 3123 — APL Record  `[RFC 3123: Experimental]`  `[OK]`
**APL RR（42）：地址前缀列表（IPv4/IPv6 CIDR + 否定标记）。**

### 我们的实现

- miekg/dns 类型支持——已验证

---

## RFC 3225 — DO bit (DNSSEC OK)  `[RFC 3225: Proposed Standard]`  `[OK]`
**EDNS0 扩展位（DO）：客户端声明理解 DNSSEC 记录；无 DO 的响应不应包含 DNSSEC 记录。**

### 关键要求

- 响应方 SHOULD 在响应 OPT 中回显 DO 位（RFC 3225 最初语义，后由 RFC 6840 §5.9 调整）
- DO=0 客户端不应收到 RRSIG/NSEC/NSEC3/DNSKEY/DS

### 我们的实现

- `msg.Security`（DO 位）解析/设置 ——已验证；缓存按 dnssec_ok 键隔离 DO=0/1 内容；DO=0 命中过滤 DNSSEC 证明——已验证

---

## RFC 3596 — AAAA Record  `[RFC 3596: Proposed Standard]`  `[OK]`
**AAAA RR（28）：IPv6 地址。更新 RFC 1886。**

### 我们的实现

- 全链路支持（含 DNS64 合成）——已验证

---

## RFC 3597 — Handling of Unknown DNS RR Types  `[RFC 3597: Proposed Standard]`  `[OK]`
**未知 RR 类型的通用表示（TYPE=\<any\>、`\#` 格式的 RDATA 十六进制编码），允许 DNS 软件在不更新代码的情况下处理新 RR 类型。**

### 关键点

- 未知类型用 `\# <length> <hex>` 表示 RDATA
- DNS 软件 MUST 能解析和转发未知类型，不得因未知类型拒绝消息

### 我们的实现

- miekg/dns 完整支持 RFC 3597 未知类型表示；ZJDNS 透传所有未知类型——已验证

---

## RFC 4025 — IPSECKEY Record  `[RFC 4025: Proposed Standard]`  `[OK]`
**IPSECKEY RR（45）：存储 IPsec 网关信息与密钥材料。**

### 我们的实现

- miekg/dns 类型支持——已验证

---

## RFC 4033/4034/4035 — DNSSEC  `[RFC 4033: Proposed Standard | RFC 4034: Proposed Standard | RFC 4035: Proposed Standard]`  `[OK]` `[OK]` `[OK]`

**DNS 安全扩展，通过数字签名保证 DNS 数据的完整性和真实性。**

### 信任链

```text
DNSKEY (自签名) → DS (父域授权) → DNSKEY (子域) → RRSIG (签名验证)
```

### 关键要求

- **MUST**: RRSIG 有效期手动验证（`dnssec/crypto.go` — RFC 4034 §3.1.5）
- **MUST**: 信任锚从 DNSKEY RRset 加载，支持过期检测

### 我们的实现

- §3.2.3 跨区 RRset：跳过未验证的跨区集合时响应仍可服务但不置 AD（`adSuppressed`）；§5.2：no-DS 证明在子名存在 exact-match NSEC/NSEC3 时须带 NS 位（`ProvesNoDSAtDelegation`）——Opt-Out 覆盖形状（子名无记录，RFC 5155 §6）直接接受，2026-09 实测回归修正：对覆盖形状强求 NS 位曾断掉所有 .com/.net 相邻的粘胶追踪（dnssec.works→udag.net 一例 3/3 复现）、DS 匹配的密钥须签名整个 DNSKEY RRset 而非集合中任意密钥（`verifyDNSKEYWithDS`，防注入的 rogue key 自签）；§5.3.3：缓存 zone-key TTL 由覆盖 RRSIG 剩余有效期封顶（`CacheZoneKeys`，2026-09）；内部 zone-key memo 存于响应缓存的 TYPE65534 私有命名空间（不与客户端 `(zone, DNSKEY)` 键冲突），条目携带覆盖 RRSIG
- **可归因的验证结论**（`dnssec/errors.go` `ErrorToEDE`）：签名过期/未生效、不支持的算法/摘要、缺 NSEC/RRSIG/DNSKEY、NSEC3 迭代超上限各映射到对应的 RFC 8914 码（签名不成立报 EDE 6 DNSSEC Bogus，缺 RRSIG 报 EDE 10）。验证超出 `DefaultDNSSECValidationTimeout`（5s）或工作预算时报 ZJDNS 私有 EDE 65281——那是验证器的限制，不是对数据的裁决，RFC 8914 没有对应的已分配码。`ValidationEDE` 是裁决码的闭集（`ErrorToEDE` 的输出减去 65281）：`zjdns.stats` 的 `bogus` 只认它——lame delegation 塞进同一字段的 EDE 22、上游自带的任意 EDE 都是可达性问题，不计入 bogus
- **RRSIG Labels 检查**（§5.3.1 第 4 点，`dnssec/crypto.go`）：owner 的标签数必须不少于签名的 Labels 字段——签名声称的标签数多于 owner 实际携带时，会被当成 exact-name 签名验证通过而无 closest-encloser 证明（依赖库的 Verify 不检查 Labels）
- **跨 zone RRset**（§5.3/§5.5，`dnssec/crypto_response.go`）：RRSIG 签名者位于本次链步无法验证的 zone 的应答 RRset 被剥离（连同 RRSIG）；问题自身的 RRset 无法验证则整级失败
- **bogus 应答 fail-closed**（§5.5：验证型解析器对 bogus 应答 MUST 返回 RCODE 2，CD=1 除外）：递归上游默认 `dnssec_enforce` 开启——`config.UpstreamServer.EnforcesDNSSEC`（`dnssec_enforce` 未写时取协议默认：递归 true、转发 false），显式 `false` 是 opt-out。`dnssec_enforce` 只拒绝密码学上可证伪的应答：未签名区内的伪造应答与真实应答不可区分，以未验证数据（AD=0）服务——那种情况只有 `defense` 管道能挡。验证子查询（DS/DNSKEY/CDS/CDNSKEY）继承走查的传输态势：poisonguard 触发 TCP 重启后它们同样走 TCP（`dnssecChain.forceTCP`），否则注入者仍握有信任链所经的 UDP 路径
- **转发路径本地验证**：`dnssec_enforce` 上游的应答不继承上游 AD——`checkForwardDNSSEC` → `ValidateResponse` 以 CD=1 经同一上游取 DS/DNSKEY，对内嵌根锚验证信任链。已证明签名的 zone 却不带 RRSIG 的应答：`dnssec_enforce` 下 fail-closed，否则以未验证状态服务（不进缓存）——两种情况 EDE 文本都给出可执行原因，点名剥离 DNSSEC 记录的上游：区域顶点读作 EDE 10（RRSIGs Missing），区域下的主机名读作 EDE 12（NSEC Missing——该名字的 DS 否定证明所依赖的 NSEC 同样被剥掉）。启动时每个 `dnssec_enforce` 转发上游探测一次（根 DNSKEY，CD=0；`server/resolver/dnssec_probe.go`），剥离 RRSIG 的上游记一条 Warn——探测走正常传输分发，DoH/DoH3/DoT/DoQ/DNSCrypt/TLCP 上游全覆盖
- **算法信号**：出站查询携带客户端 DAU/DHU/N3U 与验证器自身列表的并集（RFC 6975 §4.2.1 MUST，见该条目）
- `server/resolver/dnssec/` 完整实现：签名验证、信任链、NSEC/NSEC3 否定回答
- `dnssec_chain.go`：逐级 DS/DNSKEY/RRSIG 验证
- `trust_anchor.go`：lazy-loaded 根信任锚（RFC 7958 §4 CMS 验签后加载）；RFC 5011 自动化见该条目（`dnssec/anchor_tracker.go`）

---

## RFC 4255 — SSHFP Record  `[RFC 4255: Proposed Standard]`  `[OK]`
**SSHFP RR（44）：SSH 主机密钥指纹，SSH 证书验证用。**

### 我们的实现

- miekg/dns 类型支持；zone 规则可配置——已验证

---

## RFC 4343 — DNS Case Insensitivity Clarification  `[RFC 4343: Proposed Standard]`  `[OK]`
**澄清 DNS 名称大小写不敏感的确切语义：比较时 ASCII 字母的高零位（0x20 位）必须被忽略，但其他位精确匹配。**

### 关键要求

- **MUST**: 名称比较时清除 ASCII 字母的第 5 位（0x20），其他所有位精确匹配
- **MUST**: 响应中 QNAME 的大小写 MUST 原样回显（不能标准化），但比较时大小写不敏感
- 更新 RFC 1034/1035/2181

### 我们的实现

- Go `strings.EqualFold` + miekg/dns `dns.Equal()` 严格执行 DNS 大小写规则——已验证

---

## RFC 4408 — Sender Policy Framework (SPF)  `[RFC 4408: Experimental]`  `[OK]`
**SPF RR（99）：邮件发件人授权验证（后被 RFC 7208 TXT 取代，类型不再推荐使用）。**

### 我们的实现

- miekg/dns 类型支持——已验证

---

## RFC 4509 — SHA-256 in DS RRs  `[RFC 4509: Proposed Standard]`  `[OK]`
\*\*DNSSEC DS 摘要 MUST 支持 SHA-256（更新 RFC 4034）。\*\*

### 我们的实现

- `dnssec/algo.go` 验证器支持 DS 摘要类型 2（SHA-256）——已验证

---

## RFC 4592 — The Role of Wildcards in the DNS  `[RFC 4592: Proposed Standard]`  `[OK]`
**泛域名（`*.example.com`）语义的权威澄清：匹配规则、与显式数据的优先级、委托取消。**

### 关键点

- 泛域名不匹配自身（`*.example.com` 不匹配 `example.com`）
- 显式数据抑制泛域名；委托取消泛域名；ENT（空非终端）匹配泛域名
- CNAME 泛域名链的语义

### 我们的实现

- zone 规则支持 `*.` 通配符条目（`zone/zone.go`），`zone/zone_match.go` 的 `lookupWildcard` 后缀游走匹配（显式名优先、通配符不自匹配）；`middleware/zone.go` 的 `rewriteOwnerNames` 把 `*.<domain>` owner 改写为查询名（RFC 4592 §4.3.3）

---

## RFC 4701 — DHCID Record  `[RFC 4701: Proposed Standard]`  `[OK]`
**DHCID RR（49）：DHCP 客户端身份标识，用于 FQDN 更新冲突检测。**

### 我们的实现

- miekg/dns 类型支持——已验证

---

## RFC 4892 — Requirements for a Mechanism Identifying a Name Server Instance  `[RFC 4892: Informational]`  `[OK]`
**NSID 的需求文档（`id.server`/`hostname.bind` CHAOS 查询作为临时方案），RFC 5001 的动机。**

### 我们的实现

- CHAOS 类查询已放行（Validation 中间件允许 ClassCHAOS），内省支持在 handler 层：`id.server`/`hostname.bind` 返回本机主机名，`version.bind`/`version.server` 返回版本（均 CH TXT）——已验证
- CHAOS 只由 zone 规则应答：未命中任何规则的 CH 类查询走到 Resolution 终端即被 REFUSED + EDE 18（RFC 8914 §4.19），不会转发给上游

---

## RFC 5001 — DNS Name Server Identifier (NSID)  `[RFC 5001: Proposed Standard]`  `[OK]`
**EDNS0 选项（OPTION-CODE 3）：响应中携带服务器实例标识，用于 anycast/负载均衡环境识别应答者。**

- 载荷为服务器自选的字节串（通常含主机名）
- 请求方在查询中带空 NSID 选项，响应方回填

### 我们的实现

- done: EDNS 请求携带 NSID 选项 → 响应回填本机标识（OS 主机名，sync.Once 缓存，≤128 字节，`edns/nsid.go`）；仅请求带 NSID 时回显（§2.2 门）；请求载荷按 §2.2 MUST-ignore 处理
- 备选保留：`id.server` CHAOS 查询（等价内省信息）

---

## RFC 5011 — Trust Anchor 自动化  `[RFC 5011: Proposed Standard]`  `[OK]`
**DNSSEC 信任锚的自动化管理（Add Hold-Down、定时重查、REVOKE 状态机）。**

### 我们的实现

- `dnssec/anchor_tracker.go` `AnchorTracker`（2026-12）：§4 状态机逐态实现（Start/AddPend/Valid/Missing/Revoked/Removed）——配置锚（内嵌 + root-anchors.xml）以 Valid 入店，之后每个锚（配置或学习所得）走同一状态表；回归 `TestAnchorTracker*` + `TestCryptoValidatorAnchorTrackerIntegration`（注入时钟 + 真实 ECDSA 自签吊销）
- **§2.2 Add Hold-Down**（30 天或首见 RRset TTL 的过期时间取大者，§2.4.1）：新 SEP 键入 AddPend；有效 RRset 不含它（KeyRem）或原验证者全部失效 → 重置；hold-down 过期后**下一次**含它的已验证 RRset 到达才转 Valid（§2.2 原文语义）
- **§2.1 REVOKE 即时且永久**：REVOKE 位变体以不同 key tag 出现（§3），必须有该变体自身的 RRSIG 验证通过（私钥持有是唯一吊销权限）——无自签的 REVOKE 变体不吊销（测试钉住）；重启不复活已吊销键（持久化状态优先于 stale bootstrap）
- **§2.3 活跃刷新**：queryInterval = MAX(1h, MIN(15d, ½OrigTTL, ½RRSIG 过期间隔))，失败重试 retryTime = MAX(1h, MIN(1d, 10%TTL, 10%间隔))——服务端每小时 tick 检查到期，经常规解析管道发 `. DNSKEY`（`Resolver.RefreshRootAnchors`），递归 walk 与转发验证的根钩子（`ObserveRootDNSKEY`）喂状态机；管道未喂到则按重试节奏调度
- **§4.2 Missing 仍受信**（异常态 ≠ 失信）；**§2.4.2** revoked 键 30 天未见后清除；**§5** 全部锚吊销/移除 → 信任点删除、根区按 insecure 处理（Warn 一次）
- **持久化**：`internal/statestore` 新 namespace `trustanchor`（单记录 JSON，版本字段拒绝外来格式），压缩 keep-all——吊销状态必须在重写中存活；观察即写（异步 writer）
- 观察入口三处（递归 walk 根分支 `dnssec_trust.go` / 链构建 `dnssec_chain.go` / 转发验证 `dnssec/chain_trust.go` `rootZoneKeys`），都以"该 RRset 已对当前受信集验证成功"为前提传入验证者键集

---

## RFC 9077 — NSEC/NSEC3 TTLs and Aggressive Use  `[RFC 9077: Proposed Standard]`  `[OK]`
**Updates 4034/4035/5155/8198——NSEC/NSEC3 的 TTL 语义与验证器的激进否定缓存使用（与信任锚无关；旧条目误归入 5011，已拆分）。**

- 验证器侧：NSEC/NSEC3 有效 TTL = min(SOA TTL, MINIMUM)（§3.2），负 TTL ≤ 10800 封顶（§3.4 RECOMMENDED）——`cache/nsec.go` 与负缓存条目实现——已验证
- 激进使用：经 RFC 8198 缓存合成 NXDOMAIN/NODATA ——已验证（§3.3，见 RFC 8198 条目）
- 权威侧 MUST（签名区 TTL 处理）与 ZJDNS 无关（非权威）

---

## RFC 5077 — TLS Session Resumption (Session Tickets)  `[RFC 5077: Proposed Standard, 已被 RFC 9846 废弃]`  `[OK]`
**通过 Session Ticket 恢复 TLS 会话，避免完整握手（减少 1 RTT）。**

### 关键常量

- Ticket 由服务端加密（仅服务端可解密）
- Ticket lifetime 建议 ≤ 24h

### 我们的实现

- `DefaultTLSSessionCacheSize = 128`
- `DefaultDTLSSessionCacheSize = 128`
- TLCP/DTLCP 各自独立的 session cache
- DNSCrypt PQ ticket 会话恢复（类似概念，独立实现）

---

## RFC 5155 — NSEC3（哈希认证的否定存在证明）  `[RFC 5155: Proposed Standard]`  `[OK]`
**NSEC3 替代 NSEC 提供否定存在证明，同时防止区域枚举（zone walking）。**

### 关键常量

| 参数               | 值                                         | 说明                                     |
| ------------------ | ------------------------------------------ | ---------------------------------------- |
| NSEC3 RR TYPE      | **50**                                     | Hashed Authenticated Denial of Existence |
| NSEC3PARAM RR TYPE | **51**                                     | 区域顶端的参数信号                       |
| 哈希算法           | **1**（SHA-1）                             | 唯一标准算法                             |
| DNSKEY 算法别名    | **6**（DSA-NSEC3）、**7**（RSASHA1-NSEC3） | 表示区域使用 NSEC3                       |

### 迭代上限（§10.3）

| 密钥大小 | 最大迭代次数 |
| -------- | ------------ |
| 1024 位  | **150**      |
| 2048 位  | **500**      |
| 4096 位  | **2500**     |

### 哈希计算（§5）

```text
IH(salt, x, 0) = H(x || salt)
IH(salt, x, k) = H(IH(salt, x, k-1) || salt), k > 0
Owner Name = Base32(IH(salt, canonical_name, iterations)).zone
```

### Opt-Out（§6）

- Opt-Out NSEC3 RR 不对其所覆盖的不安全委托做出存在/不存在的断言
- 设置 Opt-Out 后 AD 位 **MUST NOT** 设置（§9.2）

### 验证器算法（§8）

- **MUST**: 忽略未知哈希类型的 NSEC3（§8.1）
- **MUST**: 忽略 Flags 非 0/1 的 NSEC3（§8.2）
- 最近可证明包围体（Closest Encloser）证明需要至多 2 个 NSEC3 RR
- Name Error 需要至多 3 个 NSEC3（最近包围体证明 + 覆盖泛域名）
- No Data (DS)：若无匹配 NSEC3，需要最近可证明包围体证明（Opt-Out 位覆盖）——§8.6 的 Opt-Out 位检查落在 **next-closer** 名（CE 朝 qname 方向的子名，§8.3）上，不是 H(qname)：CE 是更高祖先时两者分叉（2026-12 审计修正，`TestMatchesNSEC3Denial_DSOptOutNextCloser`）

### 我们的实现

- §8.2：flags 非 0/1 的 NSEC3 一律忽略（`filterVerifiedNSEC3`）；§9.2：Opt-Out 证明有效但不置 AD——`IsResponseValid` 第三返回值 `adSuppressed` 贯穿到响应层（2026-09，`TestNSEC3OptOutSuppressesAD`/`TestNSEC3ForeignFlagsIgnored`）
- `DefaultMaxNSEC3Iterations = 150`（对应 1024 位密钥）
- `dnssec/nsec3.go`：NSEC3 验证逻辑

---

## RFC 5205 — HIP Record  `[RFC 5205: Experimental]`  `[OK]`
**HIP RR（55）：Host Identity Protocol 的 DNS 扩展（HIT、RVS 服务器）。**

### 我们的实现

- miekg/dns 类型支持——已验证

---

## RFC 5652 — Cryptographic Message Syntax (CMS)  `[RFC 5652: Proposed Standard (Obsoletes RFC 3852)]`  `[PARTIAL]`
**通用密码消息语法（RFC 2315 → RFC 2630 → RFC 3369 → RFC 3852 → 本文档）。本项目只实现 detached signed-data 的验签，供 RFC 7958 §4 使用（IANA 的 root-anchors.p7s）。**

### 关键要求

- §5.1 SignedData：`{version, digestAlgorithms, encapContentInfo, certificates [0], crls [1], signerInfos}`；version 规则——证书集合或 CRL 含 "other" 值为 5，含 v2 属性证书为 4，含 v1 属性证书、任一 version 3 的 SignerInfo 或非 `id-data` 的 eContentType 为 3，否则为 1
- §5.2 encapContentInfo：`{eContentType, eContent [0] EXPLICIT OPTIONAL}`——eContent 缺席即 detached（外部）签名
- §5.3 SignerInfo：`{version, sid, digestAlgorithm, signedAttrs [0] IMPLICIT, signatureAlgorithm, signature, unsignedAttrs [1] IMPLICIT}`；`SignerIdentifier ::= CHOICE { issuerAndSerialNumber, subjectKeyIdentifier [0] }`，两种形式接收方都必须支持，version 分别为 1 / 3；有 signedAttrs 时必须含 content-type 与 message-digest，且 SignedAttributes 必须是 DER 编码
- §5.4/§5.6：无属性时签名覆盖 eContent；有属性时覆盖 SignedAttrs 的完整 DER 编码（把 IMPLICIT [0] 换回 SET OF 标签）；接收方必须重算 message-digest 并比对，content-type 必须等于 eContentType
- §10.2：`CertificateChoices`（certificate / `[0]` 扩展证书 / `[1]` v1 属性证书 / `[2]` v2 属性证书 / `[3]` other）、`RevocationInfoChoice`（crl / `[1]` other）
- §11.1–§11.3：content-type、message-digest 必须存在、单值、不得重复；signing-time 单值且不得出现两次，1950–2049 必须用 UTCTime（50–99 → 19xx，00–49 → 20xx）

### 我们的实现

- 只验不签（`internal/cms`，2026-12）：`VerifyDetached(der, content, Options{Roots, SM2Roots})` 验 detached 的 signed-data——eContent 必须缺席，所有签名者都必须验过并链到给定信任池（nil 信任池拒绝——`x509.VerifyOptions` 否则会退回系统根）；消息里的其余证书作为中间证书
- 结构：§5.1 version 规则、两种 `SignerIdentifier`（匹配到两张不同证书即拒绝）、`CertificateChoices` 中非 X.509 证书的项跳过但计入 version 规则、其余元素类型拒绝；digestAlgorithms 仅供参考，各 SignerInfo 以自身 digestAlgorithm 为准
- 属性：§11.1–§11.3 逐条执行；签名覆盖属性集合的 DER 编码且先验签后信属性——传输字节必须等于规范编码，乱序或非 DER 直接拒绝；证书链按已认证的 signing-time 对应的时刻验证（签名比证书活得久），无该属性时按当前时钟；`ExtKeyUsageAny`
- 算法（`algorithms.go`）：RSA PKCS #1 v1.5（`rsaEncryption` 与 RFC 5754 的 `shaNNNWithRSAEncryption`）、RSASSA-PSS（RFC 4056：hashAlgorithm 即 digestAlgorithm、MGF1 同摘要、trailerField 1；saltLength 按声明精确校验，0 即空盐；id-RSASSA-PSS 主题公钥做 §3 四项核对——同摘要、同 MGF1、签名盐长不短于密钥的、同 trailerField）、ECDSA（RFC 5753）、Ed25519 / Ed448（RFC 8419，纯模式无 context）、ML-DSA-44/65/87（RFC 9882 表 1 的摘要强度）、SLH-DSA 十二个参数集（RFC 9814 各配其摘要）——纯模式算法无属性时直接签内容本身，ML-DSA / SLH-DSA 此时按各自 RFC 忽略 digestAlgorithm；SHA-1、DSA、SHA-3 摘要按名拒绝
- 只收 DER：不定长/非最短编码由解码器直接拒绝；解析按固定 Go 类型递归，嵌套深度由类型决定（`TestVerifyDetachedDeepNesting`）
- 未实现（故标 `[PARTIAL]`）：签名生成、enveloped / signed-and-enveloped / digested / encrypted 内容类型、带内 eContent（非 detached）、unsignedAttrs 语义（counterSignature 等）、CRL 吊销检查、属性证书作为链的一环
- 国密侧：同一结构叠加 SM2 profile（GB/T 35275-2026 §8），SM2-1 与 SM3 作为普通算法标识符加入算法表——详见下文「GB/T 35275-2026 — SM2 加密签名消息格式」

---

## RFC 5702 — SHA-2 in DNSSEC  `[RFC 5702: Proposed Standard]`  `[OK]`
**SHA-256/SHA-512 的 DNSSEC 支持：算法 8（RSASHA256）/10（RSASHA512）、DS 摘要 2（SHA-256）/4（SHA-384）。**

### 我们的实现

- `dnssec/algo.go` 验证器支持 RSASHA256(8)/RSASHA512(10) + SHA-256 DS——已验证

---

## RFC 5936 — Zone Transfer Protocol (AXFR)  `[RFC 5936: Proposed Standard]`  `[REF]`
**完整区域传输协议：序列化传输整个 zone（SOA 起始与结束）。**

### 我们的实现

- `[REF]` 参考：AXFR 查询被拒绝（REFUSED）；加密传输变体见 RFC 9103 条目

---

## RFC 5966 — DNS Transport over TCP  `[RFC 5966: Historic (Obsoleted by RFC 7766)]`  `[REF]`
**TCP 传输要求（RFC 7766 的前身与基础）：所有实现 MUST 同时支持 UDP 与 TCP。**

- TCP 帧 = 2 字节长度前缀 + 消息
- 支持连接复用；解析器不应因 TCP 开销回避 TCP 重试
- 截断（TC）响应 MUST 触发 TCP 重试

### 我们的实现

- 已实现（与 RFC 7766 条目合并）：TCP 管线化连接池、TC → TCP 自动重试——已验证

---

## RFC 6052/6147 — DNS64  `[RFC 6052: Proposed Standard | RFC 6147: Proposed Standard]`  `[OK]` `[OK]`

**IPv6-only 客户端访问 IPv4-only 服务器的 NAT64 过渡技术。**

### 关键常量

- Well-Known Prefix: **`64:ff9b::/96`**（RFC 6052 §2.1）

### 协议流程

```text
客户端查询 AAAA → 无 AAAA 记录
  → 查询 A 记录（IPv4 地址）
  → 合成 AAAA = Prefix + IPv4
  → 返回合成 AAAA
```

### 我们的实现

- §5.1.4：默认排除表将 IPv4-mapped AAAA（::ffff:0:0/96）视为"无 AAAA"，仅含映射地址的答案继续走合成（`hasUsableAAAA`，2026-09；可配置排除表未做——无配置面需求）
- `config.DefaultDNS64Prefix = "64:ff9b::/96"` ——已验证；§3.1：WKP 下非全球 IPv4（RFC1918/CGNAT/保留段）不合成，自定义前缀不受限（2026-09 修复）
- `middleware/dns64.go`：AAAA 合成逻辑

---

## RFC 6125 — TLS 证书名验证  `[RFC 6125: Proposed Standard]`  `[OK]`
**TLS 客户端如何验证服务端证书中的标识名（SAN/CN）。**

### 关键要求

- **MUST**: 验证 `subjectAltName` (SAN) dNSName
- **MUST NOT**: 仅依赖 CN（Common Name）
- 支持通配符：`*.example.com` 匹配 `foo.example.com`

### 我们的实现

- Go `crypto/tls` 库默认执行 RFC 6125 验证
- `ServerName` 字段设置 TLS SNI + 证书验证——已验证

---

## RFC 6303 — Locally Served DNS Zones  `[RFC 6303: Best Current Practice]`  `[OK]`
**特殊用途地址空间的反向映射区域应本地空应答（NXDOMAIN），避免向上游转发永不存在的名字。**

### 我们的实现

- §4 区域清单并入 special.go 的负应答表（与 RFC 6761 registry 同一路径）：`0.in-addr.arpa.`（0/8）、`127.in-addr.arpa.`（loopback）、`254.169.in-addr.arpa.`（link local）、`2.0.192.in-addr.arpa.` / `100.51.198.in-addr.arpa.` / `113.0.203.in-addr.arpa.`（TEST-NET-1/2/3）、`255.255.255.255.in-addr.arpa.`（broadcast）、:: 与 ::1 的完整 ip6.arpa 反向、`d.f.ip6.arpa.`（ULA fc00::/7）、`8.e.f.` / `9.e.f.` / `a.e.f.` / `b.e.f.ip6.arpa.`（fe80::/10）、`8.b.d.0.1.0.0.2.ip6.arpa.`（2001:db8::/32）
- 这些名字在公共递归上同样 NXDOMAIN——本地拒绝是零行为回归的纯快路径；§4.2 明确的 loopback PTR 例外（`1.0.0.127.in-addr.arpa. → localhost`）不内置，operator 经 zone 规则配置（规则优先于 registry 默认）
- 回归 `server/handler/middleware/special_test.go`（TestSpecialDomain_RFC6303Zones）

---

## RFC 6604/6840/7344 — DNSSEC 补充  `[RFC 6604: Proposed Standard | RFC 6840: Proposed Standard | RFC 7344: Informational]`  `[OK]` `[OK]` `[REF]`

**对 DNSSEC 的澄清和自动化更新。**

| RFC      | 关键点                      | 引用位置             |
| -------- | --------------------------- | -------------------- |
| RFC 6604 | NXDOMAIN 可包含 CNAME/DNAME | `ns_concurrent.go`（CNAME/DNAME-in-NXDOMAIN 处理，206-233）   |
| RFC 6840 | §4.1 祖先委托排除           | `dnssec/nsec.go:451`  |
| RFC 7344 | CDS/CDNSKEY：子区向父区自动发布 DS 的协议，§6 明示由 Parental Agent 的工具消费；对验证器无规范要求——验证器按 RFC 4035 §5.2 要求 DS 匹配的密钥签名整个 DNSKEY RRset；经 RFC 8078 §6.1 提升为 Standards Track | 不适用：KSK 离线保管但发布在 RRset 中的部署走标准路径（回归 `TestFetchZoneDNSKEYs_TrustShapes`）；曾有的 CDS/CDNSKEY 回退不改判定结论，已移除 |

---

## RFC 6605 — ECDSA P-256 for DNSSEC  `[RFC 6605: Proposed Standard]`  `[OK]`
**算法 13（ECDSAP256SHA256）：DNSSEC 椭圆曲线签名（含 GOST 与 P-384 的讨论）。**

### 我们的实现

- 验证器支持 ECDSAP256SHA256(13) ——已验证（cloudflare 等主流 zone 默认算法）

---

## RFC 6672 — DNAME  `[RFC 6672: Proposed Standard]`  `[OK]`
**将整个子树重定向到另一个域名的 DNS RR 类型（类似 CNAME 但对整个 zone）。**

### 协议行为

- `x.example.com DNAME y.example.net` → `x.example.com` 的查询被重写为 `x.example.net`
- DNAME 不重写 QNAME 本身，而是对查询名做后缀替换
- **MUST**: DNAME 与其合成的 CNAME 一并置于 answer section（RFC 6672 §3.2/§3.4；authority 说法属旧文 RFC 2672，6672 出版即改）
- DNAME 与 CNAME 同时存在时，CNAME 优先

### 我们的实现

- `ns_concurrent.go`（CNAME/DNAME-in-NXDOMAIN 处理，191-216）：在 NXDOMAIN 响应中处理 `*dns.CNAME` 和 `*dns.DNAME` 记录——已验证

---

## RFC 6725 — DNSKEY Algorithm IANA Registry Updates  `[RFC 6725: Proposed Standard; 后续由 RFC 8624 接替，RFC 8624 已被 RFC 9904 废止（9905/9906 同月更新其注册表条目）]`  `[REF]`
**DNSKEY 算法注册表状态整理（划分 MUST/MAY 支持等）。**

### 我们的实现

- `[REF]` 参考：算法支持状态与验证器一致。接替链：RFC 8624（MUST-verify: RSASHA256/ECDSAP256）→ **RFC 9904**（2025-11 废止 8624：推荐级别权威源移入 IANA 注册表，新增 Use/Implement-for-Signing/Validation 四列，初值转录自 8624——Implement-Validation MUST：5/7/8/10/13；Use-Validation 列禁用 MUST（§2.2）故为 RECOMMENDED：5/7/10/14/15/16）→ **RFC 9905**（同月，updates 4034/5155：弃用 SHA-1 签名——DS 记录 alg 5/7 MUST 按 insecure 处理、无其他可用 DS 则子域 insecure；RRSIG 验证 MUST 继续支持；DS digest SHA-1 条目 Use-Delegation MUST NOT、Implement-Validation MUST）→ **RFC 9906**（同月：ECC-GOST 算法 12 与 GOST-94 digest 3 四列全 MUST NOT，RFC 5933 转 Historic）。我们的支持集覆盖全部 Implement-Validation MUST/RECOMMENDED（算法 5/7/8/10/13/14/15/16 + digest 1/2/4），MUST NOT 全部不支持（算法 1/3/6/12、digest 0/3）；`isSupportedDS` 按 9905 §2 拒绝 DS alg 5/7 作信任链而 RRSIG 验证保留；谓词派生的 DAU/DHU 清单自动对齐

---

## RFC 6742 — ILNP Records  `[RFC 6742: Experimental]`  `[OK]`
**ILNP RR 家族（NID=104、L32=105、L64=106、LP=107）：Identifier-Locator Network Protocol 的 DNS 编码。**

### 我们的实现

- miekg/dns 类型支持——已验证

---

## RFC 6761 — 特殊域名  `[RFC 6761: Proposed Standard]`  `[OK]`
**DNS 中具有特殊含义、不应全局解析的域名。**

### 关键域名

| 域名                  | 用途             |
| --------------------- | ---------------- |
| `localhost.`          | 回环地址         |
| `.local`              | mDNS 本地链路    |
| `.onion`              | Tor 隐藏服务     |
| `test.` / `invalid.`  | 测试 / 无效域名  |
| `10.in-addr.arpa.` 等 | 私有地址反向区域 |

### 我们的实现

- Special 中间件（`server/handler/middleware/special.go`，journal 分类 `special`）做 §6 registry 本地应答，始终挂载于 Zone 之内、Any 之外——**zone 规则优先**：规则命中即按规则响应，未命中才走 registry 默认；zone 规则正是 RFC 要求的"启用上游解析的配置选项"（§6.1.4/§6.2.4）。registry 记录的是 IN 类数据，只应答 IN 类查询；CHAOS 类的 registry 名落到 Resolution 终端被 REFUSED
- `localhost.` / `*.localhost.`（§6.3.4）：A → 127.0.0.1、AAAA → ::1（AA=1，TTL `DefaultSpecialDomainTTL` 86400——协议定义数据不变），其余类型本地 NXDOMAIN
- `test.` / `invalid.`（§6.2.4/§6.4.4）与私有地址反向区域 `10.in-addr.arpa.`、`16–31.172.in-addr.arpa.`、`168.192.in-addr.arpa.`（§6.1.4）：全部类型本地 NXDOMAIN（不设 AA——缓存拒绝而非权威语义），不转发上游
- §6.5 example 域名刻意不做——RFC 明确缓存服务器 SHOULD NOT 特判，正常解析
- 标签边界匹配（`contest.` 不误判 `test.`）；`.onion` 由 RFC 7686 条目单独实现（见该条目）；`.local` 属 RFC 6762（mDNS 单链路语义），本地应答不适用，未含
- 回归 `server/handler/middleware/special_test.go`

---

## RFC 6840 — DNSSEC 澄清与更新  `[RFC 6840: Proposed Standard]`  `[OK]`
**对 RFC 4033–4035 和 5155 的关键澄清，提升 MUST/SHOULD 级别。**

### 算法要求（§2）

- 验证器 **MUST** 支持 NSEC + NSEC3（若支持算法 6/7）
- 验证器 **MUST** 支持 RSASHA256（8）+ RSASHA512（10）+ SHA-256 DS（2）

### BAD Cache（§3.1）

- 从 RFC 4035 的 MAY 提升为 **SHOULD**（安全感知解析器应实现 BAD cache）

### 祖先委托 NSEC/NSEC3（§4.1）

- 祖先域的 NSEC/NSEC3（NS=1、SOA=0、签名者短于 Owner Name）**MUST NOT** 用于证明子域不存在

### CNAME 位检查（§4.3）

- 验证 NOERROR/NODATA 时 **MUST** 检查匹配 NSEC/NSEC3 的 CNAME 位
- 未检查将被攻击者剥离 CNAME 伪装成 NODATA

### 不安全委托证明（§4.4）

- **MUST** 验证 NSEC/NSEC3 的 NS 位存在，或被 Opt-Out NSEC3 覆盖

### CD/AD 位（§5.8–5.9）

- 上游查询 **SHOULD** 每个都设置 **CD 位**（无论传入 CD 位）
- 仅在请求含 **DO 或 AD 位**时设置 AD 位

### 多 RRSIG（§5.4）

- **SHOULD** 接受任意一个有效 RRSIG；仅在所有 RRSIG 都失败时 Bogus

### 我们的实现

- §4.1 祖先委托过滤补第三条件：RRSIG signer 严格高于 owner 才算祖先委托 NSEC（可用性修复，避免有效证明被误判 bogus，`TestIsAncestorDelegation`）
- 祖先委托限制：`dnssec/nsec.go` 检查 NS/SOA 位
- CNAME 位检查：验证逻辑中包含
- §5.8 AD 位门控：仅当请求方设置 DO 或 AD 位时响应才置 AD（`handler.ClientUnderstandsAD`；缓存 wire 不再烘焙 AD——2026-09 修复，此前 DO=0 客户端也能看到 AD）

---

## RFC 6844 / 8659 — Certification Authority Authorization (CAA)  `[RFC 6844: Proposed Standard | RFC 8659: Proposed Standard]`  `[OK]` `[OK]`

**CAA RR（257）：域名所有者声明允许的 CA 列表，控制证书签发。**

### 关键点

- RDATA: `flags` + `tag`（issue/issuewild/iodef）+ `value`
- 签发方 MUST 检查 CAA；递归解析器在应答中透传即可

### 我们的实现

- miekg/dns 支持 CAA 类型；zone 规则可配置 CAA 记录——已验证

---

## RFC 6891 — EDNS(0)  `[RFC 6891: Proposed Standard]`  `[OK]`
**DNS 的扩展机制，支持更大的 UDP 负载、额外的 OPT 选项。**

### 关键常量

- UDP 最小负载: **512** 字节（向后兼容）
- 推荐 UDP 最大: **4096** 字节（适合 DNSSEC 签名响应）
- DNS Flag Day 2020 推荐: **1232** 字节（避免 IPv6 分片）

### 协议要求

- **MUST**: 不支持 EDNS 版本的响应 → BADVERS（RFC 6891 §6.1.3）
- **MUST**: 响应方 UDPSize 反映自身最大负载能力
- 发送方 UDPSize 过大导致响应被截断时，应回退到较小值

### 我们的实现

- 标准查询: `pool.UDPBufferSize = 1232`
- 递归查询: `pool.RecursiveUDPBufferSize = 1400`（RFC 9715 §3.2 R5；更大的签名答案经 TC→TCP 由 transport Fallback 中间件升级）
- `edns/edns.go:ApplyToMessage()` 在响应中设置 UDPSize

---

## RFC 6944 — DNSSEC DNSKEY Algorithm Status  `[RFC 6944: Proposed Standard]`  `[REF]`
**算法状态（撤销/废弃/可选）：RSAMD5、RSASHA1、DSA 等的 MUST/MAY 清单。**

### 我们的实现

- `[REF]` 参考：验证器按 4035/6840 要求支持主流算法

---

## RFC 6975 — Algorithm Understanding in DNSSEC  `[RFC 6975: Proposed Standard]`  `[OK]`
**EDNS0 选项 DAU（5）/DHU（6）/N3U（7）：解析器向权威宣告支持的签名/摘要/NSEC3 哈希算法。**

### 我们的实现

- **并集（§4.2.1 MUST）**：本地验证的解析（递归、`dnssec_enforce` 转发）出站携带「客户端列表 ∪ 验证器自身列表」——`server/resolver/algo_signal.go` 的 `algorithmSignal` 调 `edns.UnionAlgoSignal(客户端列表, dnssec.SupportedAlgorithms)`。自身列表由验证器自己的验证谓词派生（`dnssec/algo.go` `supportedAlgorithms`：DAU = 可验证的签名算法、DHU = 可验证的 DS 摘要、N3U = 可验证的 NSEC3 哈希），三张表不可能与实际支持的算法漂移。权威若对列表之外的算法抑制签名，剥掉的恰好是本解析器要验证的记录，所以并集不是可选项
- **透传（§4.2.2 MUST）**：非验证解析原样复制客户端的列表（`algorithmSignal(false, …)` 原样返回）。链路：`edns.ParseAlgoSignal`（EDNS 中间件解析存 `qctx.AlgoSignal`）→ `Question.Algo` 贯穿解析链 → `forward.go` / `ns_concurrent.go` 按 `dnssec_enforce` 附加（`edns.AttachAlgoSignal`）。singleflight 下共享解析结果取 leader 的列表（多下游的合理近似）
- **从不自发添加**：客户端未带选项时出站不带任何信号——§4.2.1 的自发广告只是 MAY；且实测部分权威（如腾讯 qq.com/tencent-cloud.net NS）会**静默丢弃**同时携带未知 EDNS 选项（如 MQTYPE-Query）与 RFC 6975 选项的查询。ZJDNS 支持 DAU 列表内的全部算法，权威按默认算法签名即可验证，无功能损失
- 响应侧永不设置这些选项，发回 stub 的响应不携带（§4.2.1 / §4.2.2 MUST NOT）
- 回归 `edns/algo_signal_test.go`、`server/resolver/algo_relay_test.go`（`TestAlgoSignalOutbound` / `TestAlgoSignalOutboundRecursive`）、`server/resolver/dnssec/algo_test.go`、`server/handler/middleware/edns_algo_test.go`

---

## RFC 7043 — EUI48/EUI64 Records  `[RFC 7043: Informational]`  `[OK]`
**EUI48（108）/EUI64（109）RR：IEEE EUI 标识符（MAC 地址）的 DNS 发布。**

### 我们的实现

- miekg/dns 类型支持——已验证

---

## RFC 7314 — EDNS EXPIRE Option  `[RFC 7314: Experimental]`  `[REF]`
**EDNS0 选项（OPTION-CODE 9）：辅助服务器通告其 SOA EXPIRE 状态，主服务器可据此调整通知策略。**

### 我们的实现

- `[REF]` 参考：辅助/传输场景，ZJDNS 非权威

---

## RFC 7477 — Child-to-Parent Synchronization (CSYNC)  `[RFC 7477: Proposed Standard]`  `[REF]`
**CSYNC RR（62）：子区向父区宣告应同步的记录（NS/DS 等），父区代理据此更新。**

### 我们的实现

- `[REF]` 参考：父区管理场景；miekg/dns 类型支持

---

## RFC 7553 — URI Record  `[RFC 7553: Informational]`  `[OK]`
**URI RR（256）：URI 元数据发布（带优先级/权重）。**

### 我们的实现

- miekg/dns 类型支持——已验证

---

## RFC 7686 — The ".onion" Special-Use Domain Name  `[RFC 7686: Proposed Standard]`  `[OK]`
**Tor 隐藏服务域名：非 Tor 适配的缓存服务器对 `.onion.` 查询 MUST 生成 NXDOMAIN。**

### 我们的实现

- §2.4：`onion.` / `*.onion.` 并入 special.go 负应答表（MUST NXDOMAIN，不转发上游——Tor 名字只在 Tor 网络内可解析）
- 回归 `server/handler/middleware/special_test.go`（TestSpecialDomain_OnionAndHomeArpa）

---

## RFC 7719 / 8499 — DNS Terminology  `[RFC 7719: Informational (Obsoleted by RFC 8499) | RFC 8499: Best Current Practice (BCP 219)]`  `[OK]` `[OK]`

**DNS 术语标准参考（8499 更新 7719）。**——已验证

---

## RFC 7766 — DNS over TCP  `[RFC 7766: Proposed Standard]`  `[OK]`
**DNS TCP 传输的实现要求，更新 RFC 1035。**

### 关键要求

- **MUST**: 支持 TCP 查询管线化（不等响应即可发送后续查询）
- **RECOMMENDED**: 支持并行准备响应并乱序发送（客户端 **MUST** 能处理乱序响应，用 Message ID 匹配）
- **MUST NOT**: 客户端不得复用同一 TCP 连接上正在进行的查询的 DNS Message ID
- 服务端空闲超时 **RECOMMENDED** 在秒级（RFC 不指定具体值，建议至少几秒）
- 连接复用优于每条查询新建连接

### 协议流程

```text
Client → [2字节长度][DNS消息] → Server
Client → [2字节长度][DNS消息] → Server  (管线化，不等响应)
Client ← [2字节长度][DNS响应] ← Server  (按序)
```

### 我们的实现

- ConnPool 管线化连接池：`server/transport/pool/tcp_conn.go`（单连接交换路径在 `tcp_conn.go`）
- `DefaultTCPPoolIdleTimeout = 60s`（客户端侧，减少重连）

---

## RFC 7828 — EDNS TCP Keepalive  `[RFC 7828: Proposed Standard]`  `[OK]`
**EDNS0 选项，协商 TCP/DoT 连接的保活超时。**

### 关键常量

- 超时单位: **100ms**（值 × 100ms = 实际超时）
- 仅在 TCP 服务端响应中添加

### 我们的实现

- 服务端协商：查询带 TCPKEEPALIVE 选项且传输为流式（tcp/tls/tlcp）时，响应回告真实会话空闲超时（100ms 单位）——plain TCP 1200（`DefaultTCPIdleTimeout` 120s）、DoT/TLCP-DoT 600（`DefaultTCPPoolIdleTimeout` 60s），与监听器的逐消息 read deadline 一致（`edns.QueryTCPKeepalive` + `edns.TCPKeepaliveTimeout`，经 Response/EDNS 中间件接入 `ApplyToMessage`；回归 `TestResponseMiddleware_TCPKeepalive`）
- 非 TCP 传输（UDP/DoQ/DNSCrypt/DTLS/DTLCP）与 DoH：选项被忽略不回告（§3.3.1 MUST ignore；DoH 接受函数自 2026-09 起忽略而非 FORMERR）
- 客户端侧（§3.2.1/§3.2.2）：池化流式出站查询（tcp/tls/tlcp）经 `pool.Conn.Exchange` 附加空 keepalive 选项（§3.2.1 客户端 MUST 省略 TIMEOUT 值，`edns.AttachTCPKeepalive` 幂等）；响应回告经 `edns.AdvertisedKeepalive` 解析——正值只约束**无 inflight 的空闲期**（readLoop 逐轮 arm + `afterExchange` 空闲时立即 re-arm，绝不掐断慢响应的等待），TIMEOUT=0 时该连接被池拒绝新查询（`IsFull`）且在全部 outstanding 交换排空后关闭（`closeWhenDrained`，§3.2.2），无回告保持 RFC 7766 默认（60s 池 idle）；回归 `server/transport/pool/keepalive_test.go`
- 历史：4cefad6 曾完整实现，b8682dc 中间件化重构时调用点硬编码 0 造成静默回归，c6aa391 误信"仍在工作"的注释删掉了残存助手——2026-09 重接
- 探测：`./zjdns --probe --keepalive tcp://host:port`（协商查询 + 无选项对照，显示回告超时）

---

## RFC 7858 — DNS over TLS (DoT)  `[RFC 7858: Proposed Standard]`  `[OK]`
**通过 TLS 加密传输 DNS 查询，防止窃听和篡改。**

### 关键常量

- 端口: **853**
- ALPN: **`"dot"`**
- 消息帧: 2 字节长度前缀（同 TCP）

### 协议流程

```text
Client → TLS 握手 (ALPN="dot") → Server
Client ⇄ [2字节长度][DNS消息] ⇄ Server  (TLS 加密通道内)
连接关闭 → TLS close_notify
```

### 我们的实现

- `DefaultTLSPort = "853"`
- 服务端：`server/protocol/tls/tls.go`
- 客户端：`server/transport/tls/tls.go`（管线化连接池）

---

## RFC 7871 — EDNS Client Subnet (ECS)  `[RFC 7871: Informational]`  `[OK]`
**允许递归解析器向权威服务器传递客户端子网信息（用于 CDN 定位）。**

### 关键常量

| 参数 | RFC 推荐 | 我们的值 |
| ------------- | --------------- | -------- |
| IPv4 源前缀长度 | **/24**（§11） | 默认 `/24`，`features.ecs.ipv4_prefix` 可配 |
| IPv6 源前缀长度 | **/56**（§11） | 默认 `/56`，`features.ecs.ipv6_prefix` 可配 |
| 查询中的 SCOPE | **0**（§7.1.1 MUST） | `0` ——已验证 |

### 关键要求

- **MUST**: 递归→权威方向的查询携带 ECS，源前缀截断到解析器配置的最大前缀与客户端前缀的较小者（§7.1.1——最大可缓存前缀是解析器配置）
- **MUST**: FAMILY、SOURCE PREFIX-LENGTH、ADDRESS 与所发查询不一致的响应整体丢弃（§7.3，防 §11.2 生日攻击式的缓存投毒）
- **MUST NOT**: /0 选项出站——请求把客户端地址写进选项，等价于不带 ECS（§7.1.2）
- **SHOULD**: IPv6 使用 /56（允许站点内子网聚合）
- 应答中的 SCOPE 表示答案适用的网络范围，0 表示对该 FAMILY 全部地址有效（§7.2.1）；应答仅在查询携带 ECS 时回显（§7.3）

### 我们的实现

- `edns/ecs.go`、`config/ecs.go`：`DefaultECSv4Len=24`、`DefaultECSv6Len=56`（§11 推荐值）；`ipv4_prefix` / `ipv6_prefix` 取值 0–32 / 0–128，0 = 取 §11 默认值。`config.SetECSScope` 发布这一对，EDNS 处理器、出站截断（`edns.OutboundECS`）与缓存键共用同一来源，三处不可能不一致
- §7.1.1 出站截断：`OutboundECS` 取 min(客户端前缀, 配置上限) 并按位掩码地址；/0 选项直接返回 nil——不出站，缓存键按无 ECS 记
- ECS 选项格式: FAMILY(2) + SOURCE PREFIX-LENGTH(1) + SCOPE PREFIX-LENGTH(1) + ADDRESS(变长)；§6 合法性：family 1 地址 4 字节、family 2 地址 16 字节，越界前缀长度拒绝
- 缓存按 ECS 地址最长前缀匹配分桶；Additional/Authority Section 记录不绑定网络
- §7.3 echo 校验（`VerifyECSResponse`，比对实际出站的截断副本而非客户端原始前缀）：miss 路径（`middleware/cache_store.go` `buildFreshResponse`）不匹配 → 整个响应丢弃，回 SERVFAIL；后台写入路径（prefetch、stale 刷新、MQTYPE 合并、fallback 回填）在唯一的缓存写入口 `resolver.StoreIfCacheable` 处拒绝写入——没有 QueryContext 的写入者同样过不了这道门。两处 Warn 均按 `DefaultECSMismatchWarnEvery` 采样
- §7.3.2 scope 回显：缓存命中应答回显条目存下的 scope，miss 应答回显权威的 scope
- REFUSED 时去除 ECS 重试（§7.1.2/§7.3 MUST，对 ECS-aware resolver 而言是强制项）：转发 worker（forward.go）与递归权威 worker（ns_concurrent.go）在 REFUSED 且查询携带 SUBNET 时剥除选项以 `DefaultDNSQueryTimeout` 预算重试一次——镜像 MQTYPE optionless fallback 模式（`hasSUBNET`/`removeSUBNET`，`server/resolver/ecs_client.go`）；重试仍 REFUSED 则照旧丢弃（无循环），无 ECS 的 REFUSED 行为不变；剥除重试的成功响应不带 ECS 回显，`VerifyECSResponse(outbound, nil)` 通过不受影响；回归 `server/resolver/ecs_retry_test.go`
- `auto` 检测经首个带代理上游的 SOCKS5 拨号器出网（`Stack.ProxyDial` → `ednsHandler.SetDetectDial`），代理部署时通告的是查询真实出口子网

---

## RFC 7873/9018 — DNS Cookies  `[RFC 7873: Proposed Standard | RFC 9018: Proposed Standard]`  `[OK]` `[OK]`

**轻量级无状态 DNS 事务认证机制，防止放大攻击和缓存投毒。**

### 关键常量（RFC 9018）

| 参数            | 值            | 说明                    |
| --------------- | ------------- | ----------------------- |
| Client Cookie   | **8** 字节    | 客户端生成（随机数）    |
| Server Cookie   | **8–32** 字节 | 服务端 SipHash-2-4 生成 |
| Secret 轮换间隔 | **24 小时**   | RFC 9018 未规定间隔；实现取 RFC 7873 §7.1 默认生命周期 1 天（`DefaultCookieSecretRotationInterval`） |
| Cookie 有效期   | **1 小时**    | 超过后客户端需更新      |
| 续期阈值        | **30 分钟**   | 提前提示客户端续期      |
| 未来容忍        | **5 分钟**    | 容忍时钟偏差            |

### 协议流程（RFC 9018 §4.3）

```text
客户端首次查询 → Client Cookie (8B 随机)
服务端 → BADCOOKIE + 有效 Server Cookie
客户端后续查询 → Client Cookie + Server Cookie
服务端验证 → CookieValid / CookieValidRenew / CookieExpired / CookieFuture
```

### 序列号运算（RFC 1982）

- 使用 32 位序列号空间
- 比较：在 2^31 窗口内判定先后
- 减法：模运算避免溢出

### 我们的实现

- §5.2.3：流式传输（TCP/DoT/TLCP-DoT）上无效/过期 server cookie 直接正常处理，不回 BADCOOKIE（避免同流重试循环，`TestEDNSMiddleware_BadCookieStreamExempt`，2026-09）
- `edns/cookie.go`: `compare1982()`, `subtract1982()` 实现序列号运算——已验证
- `DefaultCookieSecretRotationInterval = 24h`（RFC 7873 §7.1 默认 1 天）——已验证
- Cookie 生命周期常量：1h/30min/5min（硬编码，匹配 RFC 9018 §4.3）——已验证
- `buildBadCookieResponse()`：使用 `RcodeBadCookie(23)`——已验证
- done: `rfc9018MAC()`：IPv4 使用 4 字节，IPv6 使用 16 字节（RFC 9018 §4.4 防替换攻击）
- done: Reserved bytes：接收值包含在 hash 计算中（生成时为零，验证时用接收值）
- RDATA 合法长度（§5.2.2）："valid cookie lengths are 8 and 16 to 40 inclusive"——仅客户端 cookie 时恰 8 字节；带服务端 cookie 时总长 16–40（服务端 cookie 8–32 字节）。RDATA 9–15 与 >40 回 FORMERR（`middleware/edns.go`，`edns.MaxCookieLen = 40`）；合法范围内服务端 cookie ≠ 16 字节按无效 cookie 回 BADCOOKIE（§5.2.4）。RFC 9018 只规定自身构造的 server cookie 尺寸（§4.4），不修订选项长度上限
- `server.certificate.cookie_secret` 种子化 anycast 共享签名密钥（RFC 9018 §4.4）；未配置则启动时随机生成

---

## RFC 7958 — DNSSEC Trust Anchor Publication  `[RFC 7958: Informational]`  `[OK]`
**根信任锚（root-anchors.xml）的发布格式与获取方式（ICANN 发布、RFC 8145 信任锚传送）。**

### 我们的实现

- 根信任锚静态加载（`named.root`/`root-anchors.xml`）——已验证；RFC 5011 自动化见 5011 条目（`dnssec/anchor_tracker.go`，2026-12 实现）
- §2.1 锚条目校验（`dnssec/trust_anchor.go`）：每条锚必须同时带非零 KeyTag 与摘要——缺任一项即跳过并 Warn；XML KeyTag 须与重建的 DNSKEY 算得的 key tag 一致，摘要须与重建公钥的摘要一致，不支持的摘要类型跳过
- §4 detached CMS 验签（`dnssec/cms_verify.go` + `internal/cms`，2026-12）：加载 root-anchors.xml 前必须先验随附的 root-anchors.p7s——自研的只验不签 CMS 验证器 `internal/cms.VerifyDetached`（RFC 5652，见该条目）以 XML 作为 detached 内容，对内嵌 ICANN Root CA（`icannRootCAPEM`，SHA-256 指纹 aee89906…d603d）做签名与链验证；验签失败/p7s 不可得均 fail-closed 回退内嵌 KSK（不会服务未验证的锚）；真实 IANA 文件以 testdata 固定回归（`TestVerifyRootAnchorCMS*`，signer 证书 2029-03-13 到期需换 fixture；`TestVerifyRootAnchorCMSAgreesWithGMSM` 逐字节翻转与 gmsm 交叉比对，`gmsm/pkcs7` 仅留在测试里）。p7s 在验签前仍是未认证输入——验证器只收 DER、按固定 Go 类型解析（递归深度由类型决定而非输入的嵌套深度，不定长编码由解码器直接拒绝），因此不再需要 BER 深度预扫描

- 加载失败后重试（每个失败 streak 一次 Warn），不烧掉唯一一次机会

---

## RFC 8020 — NXDOMAIN Cut  `[RFC 8020: Proposed Standard]`  `[OK]`
**缓存的 NXDOMAIN 否定整个子树:后续查询命中已否认名字的后代时直接回 NXDOMAIN,不再发上游查询。**

### 关键要求

- §2:收到 NXDOMAIN 后缓存之(按 RFC 2308 负 TTL);其后该名字**子树内**的查询 SHOULD 直接回 NXDOMAIN("NXDOMAIN cut")
- 例外:切割点之下的缓存数据可继续服务(精确命中优先)
- RFC 6604:CNAME/DNAME 链的 NXDOMAIN 属于**链尾目标**——链头名字(存在)不得切割其子树
- 附录 A:SOA owner 无法定位切割点 → 实现需精确名字集合
- §5:对 ENT 错误返回 NXDOMAIN 的坏权威明确不支持;§7:未签名区域可被投毒放大切割面(既有风险,防御层兜底)

### 我们的实现

- `cache/nxdomain.go`:`Set()` 记录纯负缓存名(rcode=3、无 CNAME 链、IN 类、可缓存)到
  lrumap 名字索引(`DefaultMaxNXDOMAINEntries`,含负 TTL 过期与 SOA 克隆);`NegativeAncestor`
  零分配向上走标签探测最近祖先切割
- `middleware/cache_lookup.go`:miss 路径在 RFC 8198 合成失败后探测切割,命中即合成
  NXDOMAIN(authority = 祖先 SOA,剩余 TTL)并写穿普通负缓存(子域自动级联进索引)
- **无条件应用**:独立于 `aggressive_nsec` 开关与 CD 位(rcode 语义,无 DNSSEC 断言;
  RFC 6147 对 NXDOMAIN 本就不做 DNS64 合成)
- 回归:`TestNegativeAncestor_*`(cache)、`TestCacheLookup_NXDOMAINCut*`(middleware)

---

## RFC 9558/7091/6986/7836 — GOST 2012 for DNSSEC  `[RFC 9558: Informational | RFC 7091: Informational | RFC 6986: Informational | RFC 7836: Informational]`  `[OK]` `[OK]` `[OK]` `[OK]`

**ECC-GOST12（算法 23）与 GOST R 34.11-2012（Streebog）DS 摘要类型 5：GOST R 34.10-2012 签名、GOST R 34.11-2012 哈希、参数集 A。**

| RFC      | 关键点                      | 引用位置             |
| -------- | --------------------------- | -------------------- |
| RFC 9558 | DNSKEY 公钥 64 字节 = LE(x)‖LE(y)（§2）；`hash = GOSTR3411-2012(signed data)`，签名 wire 格式兼容 RFC 7091（§3）；DS 摘要类型 5，256 位（§4）；密钥/签名 512 位、摘要 256 位 MUST（§5）；支持 OPTIONAL，不支持者按 RFC 6840 §5.2 忽略（§6）；建议双算法 KSK，否则 GOST 签名区会被不支持者视为未签名（§8） | `dnssec/algo_gost2012.go`（`verifyGOST2012`）、`dnssec/crypto_ds.go`（`dsDigest`、`ComputeDS`） |
| RFC 7091 | §6.1 签名、§6.2 验证七步（`0<r,s<q`、`e = α mod q`、`v = e⁻¹`、`z1 = s·v`、`z2 = −r·v`、`C = z1·P + z2·Q`、`R = x_C mod q = r`）；§5.3 向量与整数的映射 | `dnssec/algo_gost2012.go`（`verifyGOST2012` → 库的 `VerifyDigest`） |
| RFC 6986 | Streebog 哈希，256 位与 512 位两种输出；§10 测试向量 | `dnssec/crypto_ds.go`（`dsDigest`）、`dnssec/algo_gost2012.go`（`gost2012Digest`） |
| RFC 7836 | §4.1 / 附录 A：`id-tc26-gost-3410-2012-256-paramSetA`（OID `1.2.643.7.1.2.1.1.1`），RFC 9558 §2 为算法 23 选定的唯一参数集 | `dnssec/algo_gost2012.go`（`gost2012CurveOID`、`gost2012Curve`） |

### 我们的实现

- **验签**：miekg/dns 没有算法 23 的原生路径，`SignOption.VerifyFunc` → `verifyDelegated` → `verifyGOST2012`，密码运算交给 `github.com/tarantool/go-gostcrypto`（BSD-2-Clause，纯 Go，零依赖；只用 `gost3410sign`、`gost3410curves`、`streebog` 三个子包）。形状守卫：算法、签名 64 字节、公钥 64 字节；库再拒绝不在曲线上的公钥点与 `[1, q−1]` 之外的 r、s（RFC 7091 §6.2 步骤 1）。验证按 RFC 7091 §6.2 原文不做 cofactor 子群检查——参数集 A 的 cofactor 为 4，但参与验签的公钥点先经 DS 或信任锚认证，合规签名方产出的公钥都在基点生成的子群里
- **签名字段布局**：`s ‖ r`，每半大端。RFC 7091 §6.1 步骤 6 字面写的是 `R ‖ S`，而 RFC 9558 §3.1 示例的字节是 s 在前——验证器以示例为准，因为那是签名方实际产出的形态
- **字节序**（接入时由外部向量抓出）：Streebog 输出的字节序是各实现通用的约定（与独立实现 gogost 逐字节一致，也与库自带的 gost-engine 测试向量一致），与 RFC 6986 §10 文本的印法相反——文本向量要消息反转进、摘要反转出才对得上。DS 摘要类型 5 直接取该输出（RFC 9558 §4.1 示例吻合）。验签时摘要作为 GOST R 34.10-2012 的小端整数 α 读入（RFC 7091 §6.1 步骤 2），而库的 `VerifyDigest` 按大端读 digest 参数，所以 `gost2012Digest` 先整串反转——库自带的 `x509gost` 包对自己的 X.509 路径做的是同一个桥接
- **DS**：`isSupportedDSDigest` 含 `dns.GOST2012`；`ComputeDS` → `dsDigest` 的 Streebog-256 分支，委派匹配（`verifyDelegationDSAll`）与 RFC 7958 信任锚加载共用这一个摘要站点
- **RFC 6975**：DAU 含 23、DHU 含 5（由谓词派生，`TestSupportedAlgorithms` 钉住具体集合）
- **EDE 分类**：23 属于 delegated-verified，签名被篡改是 EDE 6（DNSSEC Bogus），不再是 EDE 1
- **依赖尽调**：Streebog 与独立实现 gogost 在 6 个输入上逐字节一致；用 RFC 9558 §3.1 披露的私钥 d 与 nonce k 经 `big.Int` 独立重算 r、s，与示例签名吻合，库的签名器以同一 d、k 复现出逐字节相同的签名；验签实现逐行对照 RFC 7091 §6.2；库的 CryptoPro-A 参数与 RFC 4357 §11.4 一致。RFC 7091 §7 的官方便例用的是 2001 年的 `id-GostR3410-2001-TestParamSet`，库未收录该测试曲线，故该示例不在覆盖内——与 DNSSEC 无关，RFC 9558 只用参数集 A
- **部署现状**：IANA 状态 MAY；2026-12 实测 .ru / .рф / .su / .moscow 均用 RSA/SHA-256 签名，未见算法 23 的在线签名区，回归覆盖全部来自 RFC 冻结向量与库的往返
- 回归：`TestVerifyRRsetGOST2012RFC9558Vector`（§3.1 真实签名经生产验签路径，篡改后拒绝）、`TestGOST2012SignerMatchesRFC9558Example`（公钥与签名由披露的 d、k 重建）、`TestComputeDSGOST2012RFC9558Vector`（§4.1 DS 摘要与委派匹配）、`TestStreebog256RFC6986Vectors`（§10 两条向量）、`TestVerifyRRsetGOST2012Roundtrip`、`TestVerifyGOST2012ShapeGuards`、`TestValidateResponse_GOST2012Chain`（digest 5 的 DS + GOST 自签的 DNSKEY RRset + GOST 签名的 A，全链）

---

## RFC 8078 — Managing DS Records from the Parent via CDS/CDNSKEY  `[RFC 8078: Proposed Standard]`  `[REF]`
**CDS/CDNSKEY 的三种用途（初始登记、KSK 轮换、删除 DS）与父区的接受策略；§6.1 把 RFC 7344 从 Informational 提升为 Standards Track。**

### 关键点

- §2：发布 CDS/CDNSKEY 即指令父区把 DS RRset 同步成其内容——初始发布、轮换（RFC 7344）或全部删除；接受策略由父区（parental agent）制定
- §3：初始登记的五种接受策略（认证通道、附加检查、延迟接受、挑战、注册即签），均为父区职责
- §4：删除信号——CDS/CDNSKEY RRset MUST 只含一条记录：`CDS 0 0 0 0` / `CDNSKEY 0 3 0 0`；父区验证并通过其它接受检查后 MUST 移除 DS RRset。算法 0 只在 CDS/CDNSKEY 中表示「删除」，对 DS 与 DNSKEY 仍是保留值（IANA：0 = Delete DS，不可用于签名）
- §4（全文唯一约束验证器的条款）：验证器不得把算法 0 当作有效签名算法——见到算法 0 的 DNSKEY 或 DS 按未知处理，该区视为未签名，除非还有其它算法

### 我们的实现

- `[REF]` DS 的增删与接受策略：父区职责，非递归解析器的事；验证器只看到结果（DS 出现 → 安全委派，DS 消失 → insecure 委派）
- §4 验证器条款：算法 0 既不在 `isVerifiedAlgorithm` 也不在 `isSupportedDSDigest` 之内，`isSupportedDS` 将其过滤；DS RRset 只剩算法 0 时降级为 insecure（RFC 4035 §5.2），与受支持的 DS 并存时照常走受支持的算法，已签名 RRset 里混入算法 0 的 DNSKEY 不影响验证（RFC 6840 §5.11）——回归 `TestValidateResponse_RFC8078AlgorithmZero`
- 两种删除信号作为普通记录类型原样透传（RR 59/60；RFC 7344 §3.1：解析器不做特殊处理）——回归 `TestRFC8078DeleteSignalsRoundTrip`

---

## RFC 8080 — EdDSA for DNSSEC  `[RFC 8080: Proposed Standard]`  `[OK]`
**算法 15（ED25519）/16（ED448）：EdDSA 签名，DNSSEC 的最优现代算法。**

### 我们的实现

- ED25519(15)：miekg/dns 原生验证
- ED448(16)：miekg 无原生路径（其 VerifyFunc 文档恰以 Ed448 为示例钩子），经 `SignOption.VerifyFunc` → `verifyDelegated` → `verifyED448` 用 circl/sign/ed448 验证——PureEdDSA、空 context；DNSKEY 公钥 57 字节、RRSIG 签名 114 字节裸线格式。circl 本就是 DNSCrypt X-Wing 的既有依赖，零新增
- 冻结向量：勘误 4935（Verified，Tom Thorogood 2017）修正后的 §6.2 双向量（key tag 9713/38353）——原文 §6 的 RRSIG 缺算法字段且 labels 把根标签计入（3≠2），勘误以 Labels=2 重算了签名，修正向量并经 miekg/dns 独立实现交叉验证。往返回归：`TestVerifyRRsetED448Roundtrip`（含过期 → ErrSignatureExpired、篡改 → ErrBogusSignature 分类）

---

## RFC 8094 — DNS over DTLS  `[RFC 8094: Experimental]`  `[OK]`
**通过 DTLS（UDP 上的 TLS）加密传输 DNS。**

### 关键常量

- 端口: **853**
- 空闲超时: 建议 **几秒到几十秒**（无硬性值）
- 消息帧: **DTLS 记录本身提供分帧**，无需额外长度前缀

### 关键要求

- **MUST**: 空闲超时后发送 DTLS fatal alert 并销毁 DTLS 状态
- DTLS 1.2+ 必须支持
- DTLS 记录层已提供数据报边界，不需要内层长度前缀
- 响应过大（>PMTU）：服务器 **MUST** 设置 TC 位并返回截断响应
- **客户端识别到 DTLS 超时/失败后应回退到 DoT**（§5）：大响应超过 PMTU 时服务器设 TC，客户端在 Strict 模式下 MUST 回退到 DoT

### 协议流程

```text
Client → DTLS 握手 (UDP) → Server
Client ⇄ DTLS 记录 [DNS消息] ⇄ Server  (UDP 数据报)
空闲超时 → Server 发送 fatal alert → 关闭
```

### 我们的实现

- 端口 **853**（RFC 8094 §7，与 DoQ 共享 UDP 853）
- `DefaultDTLSIdleTimeout = 30s`
- done: 空闲超时按 §3 发送 fatal close_notify——构建期补丁（`third_party/patches/dtls`）导出 pion 未导出的 `Conn.notify`（`Notify(ctx, alert.Fatal, alert.CloseNotify)`），会话结束时 `dtlsFatalIdleAlert` 先发 fatal alert 再销毁状态；对端异常断开时多发一个无人读取的 datagram，无协议危害
- done: DTLS 失败时自动 fallback 到 DoT（RFC 8094 §5 PMTU 场景）
- 上游 DTLS 线按 §3.3 发送裸 record（不加 2 字节长度前缀），响应接受裸 record 与 2 字节前缀帧两种形式

---

## RFC 8198 — Aggressive NSEC Caching  `[RFC 8198: Proposed Standard]`  `[OK]`
**利用缓存的 NSEC/NSEC3 范围推导否定回答（2026-09 实现缓存侧合成）。**

- 范围覆盖/通配符证明已在 `dnssec/nsec.go`/`nsec3.go` 实现并用于响应验证（含 RFC 4035 §5.4 通配符不存在证明，2026-09 补齐 NSEC 侧）
- **缓存侧合成**（`cache/nsec.go` 区间索引与合成、`cache/nsec3.go` NSEC3 哈希与 closest-encloser 步进）：递归验证过的应答把 RRSIG 验证过的 NSEC/NSEC3 记录喂入 per-zone 区间索引（copy-on-write 排序表，RLock 读）——否定应答走 `QueryResult.DenialProof`（经 CNAME 链 `cname.go` 透传），正向应答（通配符展开所附带的 covering 证明）由 `harvestDenialProof` 收割；CacheLookup miss 命中区间直接合成 NXDOMAIN/NODATA（authority = SOA + 证明 RRset），并写入普通负缓存使后续同查询走快路径
- **通配符合成**（§5.3，2026-09 补齐）：验证器按 RFC 4035 §5.3.4（owner 标签数 > RRSIG Labels）从验证过的正向应答中收割通配符展开，缓存到 per-apex 通配符表（`cache/wildcard_index.go`）；后续查询被区间证明不存在且 `*.closest-encloser` 命中通配符表时，正向应答（owner 改写至查询名，RRSIG Labels 不变——RFC 4035 §5.3.2）或通配符 NODATA（NSEC bitmap / RFC 5155 §8.7 `H(*.CE)` exact）直接本地合成；NSEC3 按 §8.8 要求 next-closer 覆盖非 Opt-Out
- **通配索引只收通用应答**（`resolver.StoreIfCacheable`）：索引不按客户端子网分键，所以只有新鲜密码学验证（`qr.CryptoValidated`）且通用的正向应答才进通配表。通用 = 权威回显 SCOPE 0（RFC 7871 §7.2.1：对该 FAMILY 全部地址有效）或两侧均无 ECS；查询带了 ECS 而权威沉默的应答视为限定在所查前缀内（§7.3.1），不进索引。ECS 默认开启时每个公网客户端的查询都带选项——按"客户端无 ECS"判定会让索引在默认配置下恒空
- **安全门控**：递归与 forward 密码学验证路径的验证结果参与（原 AD 启发式已随 forward 密码学验证废除，§9）；NSEC3 Opt-Out 区间一律不合成（§5.2）；NSEC 按附录 B 判定 NXDOMAIN vs ENT（parent-zone NS-bit 丢弃）；NXDOMAIN 需通配符不存在证明（`*.closest-encloser` 被覆盖）；CD 位查询不合成（附录 A）；RFC 9824 NXNAME 压缩形式（exact-match NSEC 带 TYPE128）合成 NXDOMAIN
- **TTL**（§5.4）：合成/索引 TTL = min(SOA TTL, MINIMUM, 10800, 配对 RRSIG 剩余有效期)，响应 TTL 随时间扣减
- **RFC 6840 §4.1 守卫**：NS 位无 SOA 的委派点记录不参与除 DS 外的 exact-match NODATA 合成——委派名下的类型由子域声明；DS 是父侧例外：无 DS 位的委派 NSEC/NSEC3 即认证的 no-DS NODATA 证明（RFC 4035 §5.2 / RFC 5155 §8.6，2026-09 补齐，DS 查询同样可合成）
- **已知限制**：索引仅内存不持久化，重启后随查询重建
- **配置**：`features.cache.aggressive_nsec`（默认 true）；DNS64 启用时 AAAA 查询跳过合成（保 RFC 6147 §5.1.2 的 A 兜底合成）
- 回归：`TestSynthesizeNegative_*` / `TestSynthesizeWildcard_*`（`cache/nsec_test.go`）、`TestCacheLookup_SynthesizesNegative` / `TestCacheLookup_SynthesizesWildcardPositive` / `TestCacheLookup_AggressiveNSECGates`（middleware）

---

## RFC 8310 — DoT/DTLS Privacy Profiles  `[RFC 8310: Proposed Standard]`  `[OK]`
**定义了 Strict 和 Opportunistic 两种隐私配置模式。**

### 两种 Profile

| 要求       | Strict                | Opportunistic      |
| ---------- | --------------------- | ------------------ |
| 加密       | MUST                  | SHOULD             |
| 证书验证   | MUST (SPKI pin 或 CA) | MAY                |
| 回退到明文 | MUST NOT              | 允许（加密失败后） |
| 认证域名   | MUST                  | MAY                |

### 关键要求

- **MAY**: SPKI pin set / Raw Public Keys (RFC 7250)——原文非 MUST，Strict 档靠 ADN+PKIX 已满足 §9
- **SHOULD**: 实现 TLS False Start (RFC 7918)
- **SHOULD**: 实现 Cached Info Extension (RFC 7924)
- **MUST**: TLS 1.2+，禁用压缩，支持会话复用

### 我们的实现

- done: `PrivacyProfile` 配置字段：`"strict"`（默认，PKIX 验证）和 `"opportunistic"`（允许 `SkipTLSVerify`）
- done: 默认为 Strict Privacy（RFC 8310 §6）：TLS + PKIX 证书验证
- TLS 1.3 服务端 / TLS 1.2+ 客户端——已验证
- 会话缓存已实现——已验证

---

## RFC 8375 — Special-Use Domain 'home.arpa.'  `[RFC 8375: Proposed Standard]`  `[OK]`
**家庭网络管理域：`home.arpa.` 及其子域 MUST NOT 被递归解析器转发。**

### 我们的实现

- §4.4-B：`home.arpa.` / `*.home.arpa.` 并入 special.go 负应答表（本地 NXDOMAIN，按 RFC 6303 方式）
- §4.4-B 唯一例外已实现：**DS 查询且 DO=1 时放行转发**——DS 不存在的权威证明无法本地合成；无 DO 的 DS 查询无证明要求，照常本地拒绝
- 运营者经 zone 规则为家庭网络提供 `home.arpa.` 本地数据（规则优先于 registry 默认）
- 回归 `server/handler/middleware/special_test.go`（TestSpecialDomain_OnionAndHomeArpa）

---

## RFC 8427 — Representing DNS Messages in JSON  `[RFC 8427: Informational]`  `[REF]`
**DNS 消息（或其组成部分）的通用 JSON 表示格式，用于数据交换（查询日志、被动 DNS、消息组装）。**

### 关键成员（均可选，profile 可自定义必需项）

- 消息级: `ID`、`QR`、`Opcode`、`AA/TC/RD/RA/AD/CD`、`RCODE`、`QDCOUNT/ANCOUNT/NSCOUNT/ARCOUNT`（整数）、`QNAME/QTYPE/QCLASS`、`QTYPEname/QCLASSname`、`questionRRs/answerRRs/authorityRRs/additionalRRs`（数组）
- 记录级: `NAME`、`TYPE`、`CLASS`、`TTL`、`RDLENGTH`、`RDATAHEX`（base16）、`rrSet`（列表）、`compressedNAME`（isCompressed/length）
- 常用 RDATA 具名成员: `rdataA`、`rdataAAAA`、`rdataCNAME/DNAME/NS/PTR`、`rdataTXT`，及 `rdataCDNSKEY/rdataDNSKEY/rdataMX/rdataNSEC/rdataNSEC3/rdataRRSIG/rdataSRV/rdataTLSA` 等（RFC 显示格式的字符串）
- 原始字节: `messageOctetsHEX/headerOctetsHEX/questionOctetsHEX/answerOctetsHEX/authorityOctetsHEX/additionalOctetsHEX`、`rrOctetsHEX`
- 附加: `dateString`（RFC 3339）、`dateSeconds`（可小数）、`comment`
- 查询-响应配对: `{"queryMessage": {...}, "responseMessage": {...}}`
- 流式: JSON Text Sequences（RFC 7464）

### 关键要求

- 名称限制在 U+0000–U+007F；`HEX` 后缀成员用大写 base16；名称一律非压缩表示
- 同一数据允许多种成员重复表示（可能不一致——读者不得假设一致性）
- 明确允许描述畸形消息（用于攻击日志分析）
- Media Type: `application/dns+json`

### 我们的实现

- `[REF]` **参考级**：纯数据交换格式，无协议交互，ZJDNS 无明确的集成面（Google 的 `/json` DoH 格式非此标准）。miekg/dns 已提供 `dns.MarshalJSON/UnmarshalJSON` + `dnsjson` 子包，需要时可调用

---

## RFC 9846 — TLS 1.3 (revised)  `[RFC 9846: Proposed Standard]`  `[OK]`
**TLS 1.3 的 bis 修订版（2026-07），废弃 RFC 8446、RFC 5246（TLS 1.2）、RFC 5077/6961/7627/8422，updates RFC 5705/6066。版本号保持 0x0304、向后兼容——现有实现无需改动即可互操作。**

### 关键要点

- client authentication：修正 CertificateRequest.extensions 下界为 0 字节（原文法错误）；客户端认证语义与 RFC 8446 §4.3.2/§4.4.2 一致
- 0-RTT（§2/E.5）：语义不变——无前向保密、无跨连接防重放保证；HelloRetryRequest 之后禁止 early data
- 会话票据（RFC 5077 的 session ID 机制）被彻底废弃，统一为单一 PSK 交换；不支持 resumption 的客户端必须忽略 NewSessionTicket
- 禁止连接间复用 KeyShare；TLS 1.0/1.1 协商禁止（RFC 8996）；密钥用量上限前 key update 升级为 MUST
- 密钥交换语言泛化以支持 KEM（post-quantum）

### 我们的实现

- 版本号与握手形状不变（0x0304）——eTLS/stdlib QUIC 栈的 TLS 1.3 实现天然兼容，无代码改动
- 入站 mTLS 的 CertificateRequest/Certificate 语义由 RFC 8446 条目继承（§4.3.2/§4.4.2 在 bis 中仅修 extensions 下界），`certificate.tls.client_ca_file` → RequireAndVerifyClientCert 继续有效——已验证
- 0-RTT 与客户端认证的互斥（bis §E.5 语义未变，重放无解）落在 RFC 9001 条目的实现小节——已验证

---

## RFC 8446 — TLS 1.3  `[RFC 8446: Proposed Standard, 已被 RFC 9846 废弃]`  `[OK]`
**TLS 协议的当前版本，废弃不安全的旧算法，强制前向安全性。**

### 关键要点

- 移除 RSA 密钥交换、RC4、3DES、CBC 模式
- 仅保留 AEAD 密码套件（AES-GCM、Chacha20-Poly1305）
- 0-RTT 握手（通过 `pre_shared_key` 扩展）
- 强制 Perfect Forward Secrecy

### 我们的实现

- 服务端：`MinVersion = eTLS.VersionTLS12`（DoT/DoH 双栈刻意兼容 1.2+，RFC 8310 要求 1.2+；QUIC 路径强制 1.3——RFC 9001 要求）——已验证
- 客户端：`MinVersion = eTLS.VersionTLS12`（允许 TLS 1.2 兼容）

- 入站 mTLS（客户端认证 §4.3.2/§4.4.2）：`certificate.tls.client_ca_file` → RequireAndVerifyClientCert，1.2/1.3 双栈同时生效；恢复连接的证书链随 ticket 携带并重验（详见 RFC 5246 条目）——已验证
---

## RFC 8467/7830 — EDNS Padding  `[RFC 8467: Experimental | RFC 7830: Proposed Standard]`  `[OK]` `[OK]`

**DNS 响应的填充策略，防止流量分析推断查询内容。**

### 关键常量

| 参数       | 值                | 说明                  |
| ---------- | ----------------- | --------------------- |
| 请求块大小 | **128**           | 查询填充到 128 的倍数 |
| 响应块大小 | **468**           | 响应填充到 468 的倍数 |
| 客户端退出 | `+nopadding` 标记 | 通过 OPT 选项禁用填充 |

### 我们的实现

- `DefaultPaddingRequestBlockSize = 128`——已验证
- `DefaultPaddingResponseBlockSize = 468`——已验证
- `edns/padding.go:HasPaddingOption()` 检测客户端退出请求——已验证

---

## RFC 8482 — Minimal-Sized Responses to DNS Queries That Have QTYPE=ANY  `[RFC 8482: Proposed Standard]`  `[OK]`
**对 ANY 查询返回最小化响应（空 ANSWER + HINFO 或最小记录），避免 ANY 被滥用放大。**

### 关键要求

- 权威对 ANY 查询：可以返回最小响应（HINFO）替代完整区域数据
- 解析器不必转发 ANY（RFC 8482 建议权威直接响应）

### 我们的实现

- done: ANY 查询由 Any 中间件（`middleware/any.go`，位于 Zone 之后）应答 `HINFO "RFC8482" ""`（TTL 3600）；zone 规则优先；仅 IN 类——CHAOS 类的 ANY 不应答，落到 Resolution 终端被 REFUSED
- done: NXNAME(128) 查询在 Validation 中间件拒绝（FORMERR + EDE 30，RFC 9824 §3.5 MUST），不转发

---

## RFC 8484 — DNS over HTTPS (DoH)  `[RFC 8484: Proposed Standard]`  `[OK]`
**通过 HTTPS 传输 DNS 查询。**

### 关键常量

- 端口: **443**
- Content-Type: **`application/dns-message`**
- 路径: **`/dns-query`**（推荐但非强制）
- 方法: **POST** + GET（服务端 **MUST** 两者都实现；GET 使用 Base64url 无填充编码）
- DoH 使用 **UDP 线格式**（无 2 字节长度前缀），与 DoT 的 TCP 线格式不同
- **MUST**: DoH 服务器忽略 DNS 请求中的 EDNS UDP 负载大小
- 最大消息: **65535** 字节（RFC 8484 §6）

### 协议流程

```text
POST /dns-query HTTP/2
Content-Type: application/dns-message
Accept: application/dns-message
Body: [DNS 线格式消息]

→ 200 OK
Content-Type: application/dns-message
Body: [DNS 线格式消息]
```

### 我们的实现

- `DefaultHTTPSPort = "443"`，`DefaultHTTP3Port = "443"`
- `DefaultQueryPath = "/dns-query"`
- **§5.1 缓存双向**：服务端 `Cache-Control: max-age` 由 `dnsutil.DOHCacheControl` 计算（TLS/TLCP DoH 共用）——Answer 最小 TTL（含 0，零 TTL 记录钳制 max-age=0，满足 §5.1 MUST），空 Answer 时取 Authority SOA 的 MINIMUM（RFC 2308 负缓存），否则 0；上游客户端（DoH/DoH3/TLCP DoH 共用 `ExecuteDoHRequest`）从 TTL 扣减 `Age` 头——本 fork 的 Unpack 会剥除 OPT RR 并把标志提升为消息字段（Security/Rcode），EDNS 元数据结构上不受扣减影响
- 回归：`TestDOHCacheControl`（8 例含零 TTL 混合与 SOA MINIMUM）、`TestExecuteDoHRequestAgeTTL`（300−60=240 + DO 位存活）
- `DefaultDOHMaxRequestSize = 65535`
- 服务端：`server/protocol/tls/https.go`（HTTP/2+HTTP/3）
- 客户端：`server/transport/tls/https.go`（连接池 + 会话复用）

---

## RFC 8499 — DNS Terminology  `[RFC 8499: Best Current Practice (BCP 219)]`  `[OK]`
**DNS 标准术语参考。**——已验证

---

## RFC 8767 — Serving Stale Data  `[RFC 8767: Proposed Standard]`  `[OK]`
**通过提供过期缓存数据来提高 DNS 可用性（当权威服务器不可达时）。**

### 关键常量

- TTL 上限（入站记录）: **SHOULD ≤ 604,800 秒（7 天）** — §4
- Stale 保留期: 建议 **1–3 天** — §6
- 客户端等待超时: **SHOULD 短于查询超时** — §5.2

### 协议流程

```text
查询到达 → 缓存命中（已过期）
  → 后台刷新（异步查询权威）
  → 立即返回过期数据（stale-while-revalidate）
  → 刷新成功 → 更新缓存
  → 刷新失败 → 保留过期数据直到超过 stale 保留期
```

### 我们的实现

- `DefaultStaleMaxAge = 3 * 86400`（3 天，匹配 RFC 8767 §6 建议 1–3 天）
- `DefaultServeExpiredClientTimeout = 600ms`
- done: 入站记录 TTL 上限 `DefaultMaxCacheableTTL = 7 * 86400`（`minTTL()` 中 clamp）

---

## RFC 8777 — AMTRELAY Record  `[RFC 8777: Proposed Standard]`  `[OK]`
**AMTRELAY RR（260）：AMT（Automatic Multicast Tunneling）中继发现，更新 RFC 7450。反向 IP zone 发布。**

### 我们的实现

- miekg/dns 类型声明（未实现 pack/unpack）；ZJDNS 仅透传——已验证

---

## RFC 8879 — Certificate Compression in TLS  `[RFC 8879: Proposed Standard]`  `[OK]`
**TLS 握手证书链压缩：ClientHello `compress_certificate` 扩展协商 zlib/brotli/zstd，服务端以 CompressedCertificate 消息（类型 25）回传压缩链。**

### 关键点

- 扩展号 27（0x001B）；算法 zlib=1 / brotli=2 / zstd=3；扩展数据 = 1 字节**字节长度**前缀 + 算法列表（每项 2 字节）
- 压缩对象是 Certificate 消息全文（含整条链）；仅 TLS 1.3；解压输出长度上限防炸弹
- 压缩的是公开证书数据、不含密钥材料，无 CRIME 类压缩侧信道

### 我们的实现

- eTLS 默认开启：`AllSupportedExtensions` 把 `CompressedCertificateExtension` 放上线（默认扩展表不含它）；未设 `CertificateCompressionPreferences` 时 eTLS 兜底宣告全部三种算法——服务端 DoT/DoH（`baseTLSConfig`）与上游 DoT/DoH 客户端（`eTLSClientConfig`）双向生效
- 服务端方向回归：`TestServerCompressesCertificateRFC8879`（96-SAN 证书 server flight 3936→2053 B）；客户端方向字节级：`TestUpstreamClientOffersCertCompression`（ClientHello 含 zlib/brotli/zstd）
- 不适用路径：DoQ/DoH3（stdlib crypto/tls 经 quic-go，无 RFC 8879）、TLCP/DTLCP（gotlcp 无此扩展）

---

## RFC 8914 — Extended DNS Errors (EDE)  `[RFC 8914: Proposed Standard]`  `[OK]`
**在 DNS 响应中携带额外的错误信息（如 DNSSEC 验证失败原因）。**

### 关键 EDE 码（OPTION-CODE=15，INFO-CODE 为 16 位）

| 码  | 含义                         | 使用                           |
| --- | ---------------------------- | ------------------------------ |
| 0   | Other                        | 通用                           |
| 1   | Unsupported DNSKEY Algorithm | 不支持的 DNSSEC 算法           |
| 3   | Stale Answer                 | stale-while-revalidate         |
| 6   | DNSSEC Bogus                 | 签名验证失败                   |
| 7   | Signature Expired            | RRSIG 过期                     |
| 9   | DNSKEY Missing               | 缺少密钥                       |
| 10  | RRSIGs Missing               | 已证明签名的 zone 应答无 RRSIG（上游剥离） |
| 12  | NSEC Missing                 | 缺否定证明（剥离上游下主机名的 DS 否定同此） |
| 15  | Blocked                      | 被策略阻止（CIDR 规则拒绝）    |
| 18  | Prohibited                   | 被禁止（ACL 未授权客户端；未命中 zone 规则的 CH 类查询） |
| 22  | No Reachable Authority       | 权威不可达                     |
| 23  | Network Error                | 网络错误                       |
| 30  | Invalid Query Type           | NXNAME/AXFR/IXFR 拒绝          |

### 协议要求

- **MUST NOT**: EDE 不能改变 RCODE 的处理逻辑
- 空间紧张时 **SHOULD** 先丢弃 EDE 选项再丢弃其他数据
- EDE 是未认证的诊断信息，不能仅依赖 EDE 做安全决策

### 我们的实现

- `handler/response.go`：透传 EDE 到客户端
- `middleware/cache_lookup.go`：stale 响应附加 EDE 3
- 前向验证失败携带可执行 extra text，点名剥离 DNSSEC 记录的上游：区域顶点 EDE 10（"upstream returned no RRSIGs…"），区域下主机名与否定应答 EDE 12（"upstream returned no NSEC/NSEC3 proof…"）；无论该应答以未验证状态被服务还是 fail-closed 都带。启动时对每个 `dnssec_enforce` 转发上游做一次 `. DNSKEY` 能力探测（CD=0，DoH/DNSCrypt 等全部线路覆盖，`dnssec_probe.go`）

---

## RFC 8976 — Message Digest for DNS Zones (ZONEMD)  `[RFC 8976: Proposed Standard]`  `[OK]`
**ZONEMD RR（63）：区域数据静态摘要（SHA-384 等），防区域数据篡改（配合 DNSSEC 或独立）。**

### 关键点

- RDATA: serial、scheme、hash algorithm、digest
- 验证器/辅助服务器可校验区域传输完整性

### 我们的实现

- miekg/dns 类型支持；解析器不校验（权威/辅助侧特性）——已验证

---

## RFC 8998 — ShangMi (SM) Cipher Suites for TLS 1.3  `[RFC 8998: Informational]`  `[PARTIAL]`
**TLS 1.3 国密套件：TLS_SM4_GCM_SM3 / TLS_SM4_CCM_SM3（SM4 记录保护 + SM3 哈希/HKDF）+ CurveSM2 密钥交换 + sm2sig_sm3 签名。**

### 关键常量

| 常量 | 值 | 说明 |
|------|-----|------|
| TLS_SM4_GCM_SM3 | 0x00C6 | SM4-GCM 128 AEAD + SM3 |
| TLS_SM4_CCM_SM3 | 0x00C7 | SM4-CCM 128 AEAD + SM3 |
| curveSM2 | 41 (0x0029) | [GB/T 32918.5-2017](gb-t-32918-5-2017.md) 曲线（密钥交换 + 签名共用，MUST NOT 换曲线） |
| sm2sig_sm3 | 0x0708 | SM2/SM3 签名方案（SM2 用户 ID = "1234567812345678"） |

### 关键要求

- 仅适用 TLS 1.3（§3.1 MUST NOT 用于更低版本）
- 使用 SM 套件时：supported_groups/ key_share 必须含 curveSM2，signature_algorithms 必须含 sm2sig_sm3（§4）
- 服务器证书公钥 MUST 为有效 SM2 公钥（完整国密认证链）

### 我们的实现

- eTLS（go-extension/tls）已实现 SM4 套件 + CurveSM2（含 CurveSM2MLKEM768 混合），但按其"扩展算法"策略默认关闭
- 默认开启：所有 `eTLS.Config` 构造点设置 `Defaults{AllSecureCipherSuites, AllSecureCurves, AllSupportedExtensions}`——服务端 DoT/DoH（`server/protocol/tls` baseConfig，含共享端口 demux 克隆）、上游 DoT/DoH 客户端（`server/transport/tls` eTLSClientConfig）、`--probe` 探测。`AllSupportedExtensions` 与本 RFC 无关，是为 ECH/证书压缩/委托凭证等扩展特性预解锁（eTLS 仅在对应功能配置后才真正发送）
- 非 SM 对端不受影响：eTLS 偏好序中 SM 套件/曲线排最后，标准客户端照常协商 AES/ChaCha（`TestServerStandardClientUnchangedByRFC8998`）
- 上游侧可选浏览器指纹：`upstreams[].tls_fingerprint` 设为 `firefox` / `chrome` / `edge` / `safari` / `go` 时，该上游的 ClientHello 不再携带 SM 套件——浏览器预设的 cipher 列表是固定的，没有浏览器提供 RFC 8998 套件；默认值 `all` 保持本节所述的全部能力。SM-only 上游不要设置浏览器指纹（`TestFingerprintBrowserMatchesPreset`）
- `[PARTIAL]` 已知差距：eTLS 未实现 sm2sig_sm3（0x0708）签名方案 —— SM 套件可与 ECDSA/RSA 证书协商（记录层全 SM4/SM3），但不能以 SM2 签名完成证书认证；QUIC 路径（DoQ/DoH3 走 stdlib crypto/tls）不适用本 RFC
- 握手回归：`rfc8998_test.go` 双向（服务端/上游客户端对 SM-only 对端各验 GCM/CCM 两套件 + CurveSM2）

---

## RFC 9000 — QUIC  `[RFC 9000: Proposed Standard]`  `[OK]`
**UDP 上的多路复用安全传输协议（QUIC v1）。**

### 关键常量

- 空闲超时: **30s**（默认）
- Keep-Alive: **20s**（防中间盒超时）
- 地址验证 Token 缓存: 128 条目（LRU）

### 我们的实现

- `DefaultQUICServerIdleTimeout = 30s`——已验证
- `DefaultQUICClientIdleTimeout = 60s`
- `DefaultQUICKeepAlive = 20s`——已验证
- Retry 白名单缓存 128 项（`DefaultQUICAddrCacheSize`），已验证地址 5 分钟内免 Retry（私有 `addrCacheTTL`）；地址仅在握手完成（DoQ Accept）/ 首个 h3 请求后入列，回调极性 = true 触发 Retry（quic-go 语义，2026-09 修正反转）
- 地址验证器：`server/protocol/tls/addr_validator.go` — LRU cache, 128 entries——已验证

---

## RFC 9443 — Multiplexing Scheme Updates for QUIC  `[RFC 9443: Proposed Standard]`  `[OK]`
**QUIC 与其他 UDP 协议共享接收 socket 的首字节分路规则（更新 RFC 7983/5764）。**

- 首字节范围：0-3 STUN、20-63 DTLS、64-127 TURN/QUIC（源端口消歧）、128-191 RTP、192-255 QUIC
- 与 QUIC v2（RFC 9369）兼容；不得发送 `grease_quic_bit`（RFC 9287）
- 引用：`internal/dnscryptcrypto/pq.go` — DNSCrypt PQ client-magic 避开 QUIC 首字节范围（RFC 9443 §2）

---

## RFC 9103 — DNS Zone Transfer over TLS (XoT)  `[RFC 9103: Proposed Standard]`  `[REF]`
**通过 TLS 加密 AXFR/IXFR 区域传输，更新 RFC 1995/5936/7766。**

### 关键常量

- 端口: **853**（同 DoT）
- ALPN: **`"dot"`**

### 关键要求

- **MUST**: 仅使用 **TLS 1.3+**
- **MUST**: ALPN `"dot"` 在 TLS 握手中
- **MUST**: 客户端通过 Strict Privacy + ADN 认证服务器
- **MUST**: 服务端验证客户端（mTLS 或 IP ACL + TSIG/SIG(0)）
- **MUST**: 单连接支持多个并发 IXFR/AXFR
- **MUST**: 最后一个 AXoT 响应的 SOA 与第一个相同
- **MUST**: Secondary 容忍填充过的 AXoT 响应（包括"空"填充）
- **MUST**: 整个传输组 XoT 策略一致
- **SHOULD**: XoT 连接上对非 XFR 流量返回 REFUSED + EDE 21
- **SHOULD**: 使用 edns-tcp-keepalive 维持持久连接

### 我们的实现

- XoT 是 zone transfer 加密机制，非通用 DoT 运维指南
- ZJDNS 不实现 zone transfer（不是权威服务器），此 RFC 仅供参考

---

## RFC 9114 — HTTP/3  `[RFC 9114: Proposed Standard]`  `[OK]`
**QUIC 上的 HTTP 协议，DoH3 的基础传输层。**

### 关键点

- HTTP/3 使用 QUIC 流替代 TCP 连接
- DoH3：`POST /dns-query` + `application/dns-message`

### 我们的实现

- `server/protocol/tls/http3.go`：quic-go/http3 实现——已验证

---

## RFC 9156 — QNAME Minimisation  `[RFC 9156: Proposed Standard]`  `[OK]`
**通过逐步暴露查询名的最小标签数来增强 DNS 隐私。**

### 关键常量

- 最大迭代数 `MAX_MINIMISE_COUNT`: 推荐 **10**
- 逐一标签阶段 `MINIMISE_ONE_LAB`: 推荐 **4**

### 算法（§2.3）

```text
第 1–4 次迭代: 每次多加 1 个标签（逐一暴露）
第 5–10 次迭代: 按比例分配剩余标签
  perStep = labelsLeft / remainingSteps
  remainder = labelsLeft % remainingSteps
  最后 remainder 次迭代各多加 1 个标签
超过 10 次: 暴露全部剩余标签
```

### 我们的实现

- `DefaultQnameMinimiseCount = 10`，`DefaultMinimiseOneLabel = 4`——已验证
- `qname_minimise.go:labelsToAdd()` 精确实现比例分配算法——已验证

---

## RFC 9230 — Oblivious DNS over HTTPS (ODoH)  `[RFC 9230: Proposed Standard]`  `[OK]`
**客户端与 target 之间的 HPKE 代理查询，配合 relay 隐藏客户端 IP——客户端对 target 不可见，明文对 relay 不可见。**

### 关键常量

- 配置版本: **0x0001**（§5；odoh-go 草案时代的 0xff06 是更早草案值——客户端按 §5 MUST 忽略，不作为别名接受）
- 强制 HPKE 套件: **X25519 (0x0020) / HKDF-SHA256 (0x0001) / AES-128-GCM (0x0001)**（§9 MUST）
- `key_id` = `Expand(Extract("", config), "odoh key id", Nh)`，不截断（§6.1）
- 响应 nonce = `random(max(Nn, Nk))`——AES-128-GCM 下 16 字节纯随机（§8）
- 媒体类型: `application/oblivious-dns-message`（§12 唯一注册）

### 协议要点

```text
Client --SealQuery(HPKE base, aad=0x01||len||key_id)--> Relay --重建转发--> Target
Target --OpenQuery→ServeDNS→SealResponse(aad=0x02||len||resp_nonce)--> Relay --> Client
```

- 明文结构: `query/response tag(1B) || key_id/resp_nonce(2B len + bytes) || dns_message(2B len + bytes) || padding(2B len + 全零)`（§6.1；padding 非全零即拒）
- 密钥派生: `secret = context.Export("odoh response", Nk)`；`derive_secrets` salt=`Q_plain||len||nonce`（§6.2）
- HTTP 失败语义: DNS 失败（SERVFAIL/NXDOMAIN）留在加密 2xx 内；未知 key_id → 401；解密/解析失败 → 400（§4.3）；媒体类型错误 → 415；非 POST → 405（§4.1 允许 4xx）
- 发现机制（`/.well-known/odohconfigs`）**out of scope**（§3/§5）

### 我们的实现

- `internal/odoh/`（wire + HPKE）、`server/protocol/odoh/`（服务端 Service：三家族 TLS / QUIC / TLCP，各自独立的 target/relay/dual 站点，共用一个 HPKE 密钥身份；Service 不依赖任何记录层——装配层把三个 `func(http.Handler) http.Handler`（`DOHMiddleware` / `H3Middleware` / `TLCPMiddleware`）交给各监听器作 rider，TLS 族没有 DoH 监听可骑时绑定 `Standalone` 监听器）、`server/transport/odoh/`（客户端，协议名 `odoh`/`odoh-tlcp`/`odoh3`；`odoh.Client` 自持 seal/open、发现与端点/配置缓存，记录层经 `HopBuilder` 注入）
- 全部 MUST 合规（2026-12 首轮逐条审计）: 套件钉死 §9、key_id/AAD/nonce 派生逐字节对齐 odoh-go/odoh-rs、§4.1 relay 无客户端头转发、§4.3 状态码路径、§6.1 padding 全零校验——已验证
- **配置列表严格定长**（§5）：`ObliviousDoHConfigs` 恰为 `2 + total_length` 字节——短于即截断，长于即尾随字节，均拒绝（`internal/odoh/config.go` `ParseConfigs`）；多出或缺失的字节不会被静默忽略
- `TestODoHGoInterop` + `TestCrossImplementationVectors`（odoh-go 与 odoh-rs 字节级相同向量）钉死全链路；`TestRefSealsQueryZJDNSOpens` 用 stdlib 独立重写 RFC 9180 双向钉住——已验证
- **查询填充**（§11 SHOULD→RFC 8467）: 客户端将查询明文 pad 至 128B 倍数（padding 字段全零）；响应不做明文层填充（EDNS 层 128/468 块负责）——已验证
- **模板校验**（§4.1 MUST）: relay URI template 结构校验——targethost/targetpath 各恰好一次、无其他变量、仅限 path/query 分量——已验证
- **密钥轮换**（§5 RECOMMENDED 每日）: `key_rotation_period` 默认 24h（`"off"` 显式关闭），overlap 默认 24h——已验证
- 中继连接池（§11.2 RECOMMENDED）——已验证
- 刻意偏离见"已知偏离"表（非 443 targethost、relay IP host、错误 body 丢弃、502、24h TTL）

---

## RFC 9250 — DNS over QUIC (DoQ)  `[RFC 9250: Proposed Standard]`  `[OK]`
**通过 QUIC 传输 DNS，利用 QUIC 的 0-RTT 和多路复用能力。**

### 关键常量

- 端口: **853**
- ALPN: **`"doq"`**
- 流映射: **每个查询一个双向流**

### 关键要求

- **MUST**: DNS Message ID 设为 **0**
- **MUST**: 发送 STREAM FIN 标记查询结束
- **MUST NOT**: 在 DoQ 连接上发送 edns-tcp-keepalive (RFC 7828)
- **MUST**: 每流一个查询（多查询 → `DOQ_PROTOCOL_ERROR`）
- **MUST**: 非零 Message ID → `DOQ_PROTOCOL_ERROR`

### 协议流程

```text
Client → QUIC 握手 (ALPN="doq") → Server
Client → STREAM[0]: [2字节长度][DNS消息(ID=0)] → FIN → Server
Client ← STREAM[0]: [2字节长度][DNS响应(ID=0)] ← Server
```

### 我们的实现

- `DefaultQUICPort = "853"`，ALPN `"doq"`——已验证
- 客户端：`server/transport/tls/quic.go` — 正确设置 `msg.ID = 0`
- done: §5.4 查询填充（2026-12 补齐）: 未配置 QUIC 包级 padding 时 MUST 用 EDNS(0) PADDING——客户端每查询按 RFC 8467 §4.1 的 128B 块对齐（`edns.PadQuery`；目标是 wire+4 的倍数，负边缘——对齐线与差 1-3 字节到边界——都补到下一个倍数，全偏移扫描钉住 `TestPadQuery_PadsEveryOffset`（128 探针经 EDE ExtraText 逐字节落位，覆盖断言机器钉住 128/128）；无 option 重试的重排先剥旧 PADDING，线上不出现双 option）；响应侧填充是对端服务器的同条义务
- done: 服务端验证 Message ID = 0（非零 → `DOQ_PROTOCOL_ERROR`）
- done: 全部 7 个 DoQ 错误码已定义（`QUICCode*`）

---

## RFC 9276 — NSEC3 Preparation and Validation Requirements  `[RFC 9276: Best Current Practice]`  `[OK]`
**NSEC3 参数使用指引（更新 RFC 5155）：权威侧应使用 iterations=0、无 salt、保留 ENT 记录；resolver 侧的验证与激进负缓存要求。**

### 关键要求（resolver 侧）

- §3.1: 激进 NSEC 缓存（与 RFC 8198 一致）减少 authoritative 负载
- §3.2: 接受 iterations=0 的 NSEC3（不再按 RFC 5155 §10.3 的 iteration 上限拒绝）；拒绝超出上限的参数
- Opt-Out 区间不证明不存在性（与 RFC 8198 §5.2 一致）

### 我们的实现

- `cache/nsec.go` / `cache/nsec3.go`：iterations ≤ `DefaultMaxNSEC3Iterations` 才可索引/合成；参数变更（re-sign 过渡）隔离到新表——已验证
- 激进负缓存（RFC 8198 全套：区间合成 + 通配符 + DS 例外）——已验证
- Opt-Out 一律不合成——已验证
- 验证器迭代上限：`dnssec/nsec3.go`（含上限内全部 iterations 接受）——已验证
- 超上限参数 fail-closed：NSEC3 迭代次数超过验证器上限的证明报 **EDE 27（Unsupported NSEC3 Iterations）**，不笼统地报 Bogus（EDE 6）。EDE 27 只在覆盖该 NSEC3 的 RRSIG 验证通过之后才报（`filterVerifiedNSEC3` 先验签、再用已验证记录的参数做哈希）——未验签就忽略应答的解析器 MUST NOT 返回该 EDE（§3.2）

---

## RFC 9460 — Service Binding and Parameter Specification (SVCB and HTTPS)  `[RFC 9460: Proposed Standard]`  `[OK]`
**SVCB（64）/HTTPS（65）RR：服务绑定 + 参数（alpn、port、ech、dohpath…），替代 SRV 的更优方案。**

### 关键点

- `Priority`（0 = alias mode）、`TargetName`、`SvcParams`（key=value 列表）
- AliasMode 与 ServiceMode 的解析规则；HTTPS = SVCB 的子集语义
- DoH/DoT 端点发现（9461/9462）、ECH 配置传递

### 我们的实现

- 上游查询/zone 规则可配置 SVCB/HTTPS 记录（miekg/dns 类型）；DDR 场景使用 `dohpath` 等参数——已验证

---

## RFC 9461 — Service Binding Mapping for DNS Servers (SVCB for DNS)  `[RFC 9461: Proposed Standard]`  `[OK]`
**SVCB/HTTPS 记录在 DNS 服务器发现上的映射：如何用 SVCB 参数描述 DoH/DoT/DoQ 端点。**

- 定义 `alpn`、`port`、`dohpath` 等参数在 DNS 服务场景的语义（与 9462 DDR 配合）
- DoQ 的 `alpn="doq"`、DoT 的 `alpn="dot"`

### 我们的实现

- 与 9462 一并支持（DDR 的 SVCB 应答）——已验证

---

## RFC 9462 — Discovery of Designated Resolvers (DDR)  `[RFC 9462: Proposed Standard]`  `[OK]`
**客户端通过 `_dns.resolver.arpa` 的 SVCB/HTTPS 记录发现加密 DNS 解析器（DoH/DoT/DoQ）。**

### 关键点

- QNAME: `_dns.resolver.arpa`（Special-Use，不递归解析）
- SVCB 参数: `alpn`、`port`、`dohpath`、`ech`；服务端应答须 AA=1 且不转发
- 加密传输必须验证（TLS 证书/ECH），防降级攻击
- 定义 `resolver.arpa` 作为解析器信息查询点（与 RFC 9606 RESINFO 配合）

### 我们的实现

- §6.4：resolver.arpa 的 A/AAAA 以权威 NODATA 本地应答（records-less zone 规则现已注册并短路，`TestZone_RecordsLessNODATA`，2026-09 修复哨兵死代码）
- 已实现（`config/ddr.go`）：DoH/DoT 端点经 SVCB 公布；9606 RESINFO 计划在其上延伸

---

## RFC 9471 — DNS Glue Authority  `[RFC 9471: Proposed Standard]`  `[OK]`
**澄清委派 glue 的可信度分级：in-domain glue（NS 名字在受委派区域之下）可信，sibling glue（兄弟区域的 NS 名字）仅为提示，必须独立验证后才能进入缓存。**

### 关键要求

- §5.1: 服务器 MUST 在 referral 中携带全部 in-domain glue（放不下则 TC=1）
- §5.2: resolver 对 in-domain glue 可直接信任；sibling glue 只是 hint——resolver 必须经完整解析独立确认
- §6: Sibling glue 风险场景（父区域被入侵、恶意注册商）与缓解（只把 glue 当地址提示，不当权威数据）

### 我们的实现

- 语义上已超出 §5.2 要求（`resolver/recursive_ns.go`）：glue 仅作地址提示参与本轮 fan-out（bailiwick 门 + 家族过滤），不受信数据一律不进入"可信 NS 地址"通道；NS 地址可信缓存由独立解析（`resolveNSAddressesConcurrent`，带 RFC 5452 校验的完整递归）写入，glue-only 记录走 cache.Set 标记的普通缓存并在后台重新解析精化（glue-first + background refinement）
- bailiwick 门（RFC 1034 §4.3.2）：out-of-bailiwick glue 拒绝；in-bailiwick 无 glue/cache 的循环 NS 名跳过（自引用守卫）
- 回归：`TestResolveNextNameservers_*`（resolver）

---

## RFC 9520 — Negative Caching of DNS Resolution Failures  `[RFC 9520: Proposed Standard]`  `[OK]`
**解析失败（SERVFAIL、权威全部不可达、DNSSEC 验证失败等）必须负缓存：消除对死名字的重复上游查询，同时防止失败重试风暴放大（更新 RFC 4697 §2.1.1 与 RFC 4035 §4.7）。**

### 关键要求

- §3.2: MUST 实现失败缓存；命中缓存时**不发出任何对应上游查询**；TTL ≥ 1s 且 ≤ 5min（RFC 2308）
- §3.2: SHOULD 指数/线性退避（持续性失败逐次加长，如 5s 起）；SHOULD 限制失败缓存的内存/处理时间（抗资源耗尽）
- §3.3: 权威全部无响应的区域 MUST 缓存失败，且同样限制对其父区域（及更浅祖先）的查询
- §3.4: MUST 缓存 DNSSEC 验证失败（小 TTL；提供的 TTL 不可信）
- §5: 失败消息不可签名 → 缓存投毒只能造成有界 DoS（5min 上限兜底）

### 我们的实现

- `resolver/failure_cache.go`：`Resolver.Query` 入口短路——LRU（`DefaultResolutionFailureCache`=4096，§5 内存上界）按 canonical (qname, qtype, qclass) 缓存失败；命中即返回 sentinel 错误（不发起任何 walk/上游查询），走既有 buildError → SERVFAIL + EDE 管道（过期时 middleware 的 stale 回退仍生效）
- TTL：首次 5s（§3.2 示例值），每次过期后重试再失败按 `<<` 指数翻倍，封顶 5min（§3.2 MUST 上限 + RFC 2308）
- DNSSEC 失败：`QueryResult.DNSSECEDE` 随条目携带（§3.4），命中响应带 RFC 8914 EDE
- 不缓存：客户端取消/超时（失败未经证实）、CIDR 策略拒绝（policy ≠ 失败）；ECS 查询不参与（读写双向——同名字不同 ECS 的成败可能不同）
- 父区域限速：委托缓存 + NS 地址 singleflight + in-flight 上限已有（§3.3 的既有防线）；失败缓存补齐 qname 粒度
- 回归：`TestFailureCache_*`（resolver/failure_cache_test.go——短路、退避封顶、过期重查、策略/取消不缓存、ECS 双向绕过、EDE 携带、LRU 容量）

---

## RFC 9563 — SM3 Digest Algorithm in DS/CDS  `[RFC 9563: Informational]`  `[OK]`
**DS/CDS 记录的摘要算法 6 = SM3（GM/T 0004，256-bit），摘要构造与 RFC 4509 SHA-256 完全一致。**

### 关键点

- 摘要输入：canonical owner name（小写 wire 格式）| DNSKEY RDATA（Flags|Protocol|Algorithm|PublicKey）
- digest type 6（IANA 注册，状态 OPTIONAL）；签名算法侧配套 SM2SM3 = 17
- Independent Submission（无 IETF 共识），国内国密 DNSSEC 部署使用

### 我们的实现

- `crypto_ds.go` `ComputeDS` 是唯一的 DS 摘要计算入口：`ToDS` 不能计算 SM3（库无 gmsm 依赖），digest type 6（SM3）与 5（GOST R 34.11-2012）回退到 `dsDigest` 本地计算；委派匹配 `VerifyDelegationDS` 与 RFC 7958 信任锚装载两处共用——后者曾直接调用 `ToDS`，SM3 条目被当作不支持的摘要跳过；构造正确性经 `TestSM3DSDigestConstruction` 与 ToDS(SHA-256) 交叉验证 + 冻结回归向量，`TestComputeDS` 钉住"可计算的摘要类型"与 `isSupportedDSDigest` 一致，`TestLoadTrustAnchorsFromFile_SM3Digest` 覆盖信任锚装载
- `VerifyRRset` → `SignOption.VerifyFunc` → `verifySM2SM3`：算法 17 的 RRSIG 经 gmsm 按标准 SM2（[GM/T 0003.2](gm-t-0003-2-2012.md) §6，默认 UID）验签——DNSKEY 公钥 64 字节 "x|y"（补 SEC 1 0x04 前缀构造点）、RRSIG 签名 64 字节 "r|s"（转 ASN.1 DER）；`nativelyVerified` 保持库原生算法外的 GOST/未知算法仍报 EDE 1（Unsupported DNSKEY Algorithm）
- RFC §6 示例 zone 自身不一致（私钥与 DNSKEY 公钥不配对、DS key tag 27215≠65042、NSEC3PARAM 的 RRSIG 截断），无法作冻结向量；回归改用"捕获签名数据 + 签名 + 验签"往返（`TestVerifyRRsetSM2SM3`、`TestVerifyRRsetSM2SM3DNSKEYSelfSignature`）

---

## RFC 9567 — DNS Error Reporting  `[RFC 9567: Proposed Standard]`  `[PARTIAL]`
**通过 EDNS0 Report-Channel 选项（OPTION-CODE 0x12）+ 构造的 QNAME，把验证失败/错误上报给权威运营者。**

### 协议流程

```text
权威响应 → 携带 EDNS0 Report-Channel 选项（agent domain，非请求触发）
验证失败 → 解析器构造报告查询:
  QNAME = "_er.<QTYPE>.<失败QNAME>.<EDE码>._er.<agent-domain>"
  QTYPE = TXT
监控 agent 收到 → 解析出 (zone, qtype, qname, EDE 码) → 通知运营者修复
```

- agent domain 为空/根时权威 MUST NOT 携带该选项
- 报告查询可被缓存（同一问题每 TTL 一条报告）
- RDATA 内容无规范（无指导）

### 我们的实现

- `[MISSING]` **未实现**。ZJDNS 作为验证型递归解析器可选实现上报端（DNSSEC 验证失败 → 发送报告查询）；需要权威配合才有实际价值。miekg/dns 提供 `REPORTING` 选项（`CodeREPORTING=0x12`）

---

## RFC 9606 — DNS Resolver Information (RESINFO)  `[RFC 9606: Proposed Standard]`  `[OK]`
**新 RR 类型 RESINFO（261），让 DNS 客户端查询递归解析器的能力信息（隐私/过滤/透明策略），用于解析器选择。**

### 检索方式

- QNAME = 认证域名（ADN, DDR/DNR 发现）或 Special-Use 名 **`resolver.arpa`**（RFC 9462）
- 客户端 **MUST** 设 RD=0；响应 AA=1 才可接受（解析器本地应答，**不递归**）
- RRset 必须恰好一条记录；无效记录客户端静默忽略
- 解析器家族（anycast/共享 ADN）应暴露一致的 RESINFO

### 格式与键（IANA 注册，未知键忽略；`temp-` 前缀供本地用）

| 键 | 含义 |
|----|------|
| `qnamemin` | 支持 QNAME 最小化（RFC 9156）；无 `=` 时为布尔属性 |
| `exterr` | 可返回的 EDE 码列表：单个、`-` 区间、`,` 分隔 |
| `infourl` | https 诊断信息 URL（仅 text/html，IT 人员用） |

示例: `resolver.example.net. 7200 IN RESINFO qnamemin exterr=15-17 infourl=https://resolver.example.com/guide`

### 我们的实现

- done: `config/resinfo.go`：随 DDR 一起发布（`ddr.infourl` 可选）——DDR 开启时注入 `resolver.arpa`（+ DDR 域名）的 RESINFO zone 规则，本地应答
- 键: `qnamemin`（——已验证 9156 已实现）、`exterr`（从 `internal/ede` 注册表派生——`registry_test.go` AST 扫描生产源码钉住"发射集合=注册集合"，含私有 65280/65281，注册即广告、忘注册即测试红）、可选 `infourl`（`ddr.infourl` 配置）

---

## RFC 9660 — DNS Zone Version (ZONEVERSION)  `[RFC 9660: Proposed Standard]`  `[REF]`
**EDNS0 选项（OPTION-CODE 0x13）：权威服务器在响应中原子性地携带区域版本（SOA SERIAL），类似 NSID 的诊断用途。**

### 格式

- 载荷: `Labels(1) + Type(1) + Version(变长)`；Type 0 = SOA-SERIAL（唯一定义类型），Version 为 4 字节大端序列号
- 用于 anycast/多后端区域诊断：版本与答案原子返回

### 我们的实现

- `[REF]` 仅供参考（权威侧特性）。ZJDNS 非权威服务器，无 SOA 序列号可报。miekg/dns 提供 `ZONEVERSION` 选项（`CodeZONEVERSION=0x13`）

---

## RFC 9715 — IP Fragmentation Avoidance in DNS over UDP  `[RFC 9715: Informational]`  `[OK]`
**避免 DNS/UDP 报文 IP 分片的推荐做法（Informational，原拟 BCP）。**

### 关键要求

- **R1**: UDP 响应方不应使用 IPv6 分片
- **R2**: 响应方应配置系统防止 UDP 响应分片（BSD 用 DF 位；Linux 的 IP_MTU_DISCOVER 对 UDP 有害——主流实现用 `IP_PMTUDISC_OMIT`）
- **R3**: 响应报文大小 ≤ min(请求方 EDNS 载荷、接口 MTU、网络 MTU、**推荐上限 1400**)
- **R4**: EMSGSIZE 时重建 ≤PMTU 的响应或设 TC 位
- **R5**: 请求方 EDNS 载荷 ≤ min(接口 MTU、网络 MTU、**1400**)，允许更小
- **R6**: 请求方应在防火墙丢弃**分片**的 DNS/UDP 响应（非零 FO 或 MF=1；IPv6 Fragment Header）
- **R7**: 重复 UDP 超时后回退到替代传输（TCP）

### 背景与常量

- 最小 IPv6 MTU 1280 → 减去 IPv4/IPv6+UDP 头部 → Flag Day 2020 推荐请求方 **1232**
- RFC 4035 要求 DNSSEC 感知服务器支持 ≥1220 字节
- 主流实现（BIND/Unbound/Knot/PowerDNS）默认 1232，`max-udp-size` 上限 1232–4096
- 分片攻击根源：UDP 端口 + DNS ID 各 16 位熵，且都在首片——RFC 8900 系统性脆弱性

### 我们的实现

- 请求端（上游）: `pool.UDPBufferSize = 1232` ——已验证（≤1400，符合 R5）；递归路径 `RecursiveUDPBufferSize = 1400` ——已验证（2026-12 起同样符合 R5——更大的签名答案经 TC→TCP 由 transport Fallback 中间件升级，R7）
- 响应端 ——已验证: `handler_bridge.go` 按 `min(客户端 EDNS, DefaultMaxUDPResponseSize=1400)` 截断（R3）——超限设 TC 位 + TCP 重试，避免 IP 分片
- 待评估: R6 分片丢弃（防火墙/系统层，非应用可做）

---

## RFC 9824 — Compact Denial of Existence in DNSSEC  `[RFC 9824: Proposed Standard]`  `[OK]`
**紧凑否认证明（Compact Answers，更新 4034/4035）：权威对不存在的名字返回 NODATA + 单条匹配 QNAME 的 NSEC/NSEC3（bitmap 含 NXNAME 信号），替代 NXDOMAIN——响应更小、在线签名开销更低、防 zone 枚举。**

### 关键点

- 不存在名字: NODATA + 动态构造 NSEC（owner=QNAME，Next Domain=QNAME 的字典序后继即加 `\000` 前缀标签，bitmap 仅 RRSIG/NSEC/**NXNAME(128)**）；NSEC3 时 bitmap 仅 NXNAME
- 不存在类型: NODATA + 匹配 NSEC（bitmap 列出该名字现有类型）
- 通配符匹配: 答案 RRSIG 的 label count 等于查询名 label 数（精确匹配证明），省略 closer-match NSEC
- 未签名委托: NSEC 的 Next Domain = owner 首标签 + `\000`（不得落入委托子域）
- **NXNAME 是 Meta-TYPE**: 显式查询 → 权威 MUST 返回 FORMERR；解析器 MUST NOT 转发/迭代
- 解析器无强制处理；可选实现 §5.1 "Signaled Response Code Restoration"：检测 bitmap 的 NXNAME 位 → 把紧凑 NODATA 恢复为 NXDOMAIN 语义
- 协商: EDNS OPT 的 **CO 位**（Compact Answers OK）——解析器设置后权威才返回紧凑答案

### 我们的实现

- done: 上游查询设 CO 位（`edns/edns.go:ApplyToMessage` 请求方向，miekg 已接入 OPT）
- done: 验证器 §5.1: `dnssec.HasCompactNXNAME` 检测 NSEC/NSEC3 bitmap 的 NXNAME 位 → 递归路径（`recursive.go`，仅在 NSEC 证明验证通过后）与转发路径（`forward.go`）均恢复 NXDOMAIN rcode
- done: Validation 中间件拒绝 NXNAME(128) 显式查询（FORMERR + EDE 30，RFC 9824 §3.5 MUST；AXFR/IXFR 仍 REFUSED）
- done: 附带修复: NXDOMAIN rcode 贯通 miss 路径与缓存 wire（`cache.Set` 新增 rcode 参数）——此前 NXDOMAIN 恒被服务为 NODATA
- `[PARTIAL]` §5.1 部分实现: 恢复后的 NXDOMAIN 一旦入缓存即对所有下游服务（未记录上游应答的 CO 位）——"record the presence of this flag in associated cache data" 未做（见已知偏离表；可选机制的部分实现）

---

## RFC 9859 — DNS Synchronization (DSYNC RR)  `[RFC 9859: Proposed Standard]`  `[REF]`
**扩展 DNS NOTIFY 的触发机制：新 RR 类型 DSYNC（66），父区→子区（或反之）的 NS/DS 更新通知，含 DNSSEC 启动（bootstrapping）。**

### 关键点

- DSYNC 是**通知**，不改变动作本身（接收方自行执行预定义动作及其安全检查）
- 初始通知类型: 父区 NS/DS 记录更新（`notify_types` 位图）
- 发现接收端点: DSYNC 记录发布接收方信息

### 我们的实现

- `[REF]` 仅供参考（区同步/父区通知，非递归解析器职责）。miekg/dns 提供 `DSYNC` 类型（66）

---

## RFC 10029 — Multiple QTYPEs in a Single DNS Query (MQTYPE-Query/Response)  `[RFC 10029: Proposed Standard]`  `[OK]`
**EDNS0 选项 MQTYPE-Query（20）/MQTYPE-Response（21）：客户端在查询中附加 QTYPE 列表，服务端把多类型响应合并进单个回复。**

### 配置

`upstream[*].mqtype`：数字 QTYPE 列表（如 `[1, 28]` = A + AAAA），forward 与 `protocol: recursive` 均适用。加载期校验：已注册 data type、非元类型（RFC 6895 §3.1）、去重、≤4（§4 QTx cap）。空 = 关闭。

### 我们的实现

- §3.5 客户端：无效 MQTYPE-Response（重复选项/重复 QTx/重复主类型）→ 丢弃该响应并 optionless 重试一次（`mqResponseInvalid` 接入两条重试路径，`TestMQResponseInvalid`，2026-09）
- **客户端（出站）**：查询 qtype Q 时附加 `MQQUERY{配置 − Q}`（零分配，栈数组）。响应按 §3.5 验证（重复 MQRESPONSE / QTx 重复主类型 → 无效；MQQUERY 出现在响应 → 视为不支持）；完成的 QTx 记录（含 RRSIG）warm cache（正记录按 owner==qname 提取，负记录带 SOA 证明），并从客户端响应中**剥离**（客户端只问了主类型）；权威不支持 → fallback 独立查询（§3.5 义务，现有并发 walk 天然满足）
- **服务端（合并）**：`middleware/mqtype.go` —— §3.3 八条 FORMERR（opcode/QDCOUNT=0/主类型非 data/空列表/元类型/重复/重复主类型/入站 MQRESPONSE）；§3.4 合并（RCODE/AA/AD 与主响应一致才并入、RR 去重、预算 ≤ client UDP size 且**合并本身不触发 TC**、完整 QTx 必入列表、空列表也必返以宣告支持）；每个 QTx 解析带 3s 超时（`DefaultMQTypeResolveTimeout`，§4 DoS 防护）。FORMERR 校验与 class 无关；合并与 QTx 扇出仅限 IN 类——QTx 直接调 resolver、先于终端的类门控，CHAOS 查询的选项既不合并也不扇出，查询继续下行由终端 REFUSED
- **本地合并（所有模式）**：客户端 MQQUERY 由 ZJDNS 本地合并（forward 也如此——ZJDNS 是完整解析器，QTx 走自己的上游解析），不透传；链上任一节点不支持 MQTYPE 也不影响响应支持性

### 明确不做

- **zonecut DS+NS 合并**：RFC Appendix A.3 记录的正是此场景失败（父侧 NS AA=0 vs DS AA=1，标志不匹配 → 排除）
- **NS walk 串行化短路**：A/AAAA 已并发（1 RTT 最优），捆绑仅作 warm cache 收益
- **跨 zone 组合**（DS+DNSKEY 等）：§3.4 标志匹配机制天然排除，白费字节

---

## RFC 10032 — The AEGIS Authenticated Encryption Algorithms  `[RFC 10032: Informational (IRTF/CFRG), 2026-09]`  `[OK]`
**AEGIS-128L / AEGIS-256（以及并行变体 AEGIS-128X / AEGIS-256X）AES 化 AEAD 正式标准化：高吞吐应用的记录保护原语，另定义 stream cipher 与 MAC 用法。** eTLS 的两个 AEGIS TLS 1.3 套件（`TLS_AEGIS_128L_SHA256`、`TLS_AEGIS_256_SHA512`）的底层 AEAD 即为本 RFC 的算法，经 `github.com/ericlagergren/aegis` 实现。

### 关键常量

| 变体 | Key | Nonce | Tag |
|------|-----|-------|-----|
| AEGIS-128L | 128 | 128 | 128 |
| AEGIS-256 | 256 | 256 | 128 |

### 我们的实现

- eTLS（构建时补丁，`.patched/etls/cipher_suites.go`）：`TLS_AEGIS_128L_SHA256`（16B key）/ `TLS_AEGIS_256_SHA512`（32B key），`aeadAEGISTLS13` 记录保护——已验证
- 依赖侧对齐（2026-12-26 float）：ericlagergren/aegis 修正长度限制并更新 RFC 10032 测试向量——线格式不变，仅实现对 RFC 形式约束与向量的对齐；DoT/DoH/ODoH 的 eTLS 线路自动继承
- `[REF]` 记录：AEGIS 套件仅在 `tls_fingerprint: "all"` 的 ClientHello 中提供（浏览器 preset 不含 AEGIS，见 `server/transport/tls/fingerprint.go`）

---

## DELEG RR (draft-dnsop-deleg-00)

**提议的新委托 RR 类型（Provisional 65432/65433），在 NS 之外携带委托子域的能力与额外信息（可扩展）。**

### 关键点

- 头部新增 **DELEG OK 位**（`_DE = 1<<13`，miekg 已接入 `Msg.Delegation`）
- 状态: draft rev-00，类型未正式分配（65432/65433 为临时值）——协议可能变化
- 递归解析器的委托处理（zonecut）未来需理解 DELEG 引用

### 我们的实现

- `[REF]` 观望：类型未分配、草案未稳定，暂不接入 zonecut/委托逻辑。miekg/dns 提供 `DELEG`/`DELEGPARAM` 类型与 `deleg` 子包

---

## DNS 0x20 (draft-vixie-dnsext-dns0x20-00)

**在查询 QNAME 的 ASCII 字母上随机化大小写（0x20 bit），使应答必须逐字节回显 question——不修改协议即可将事务 ID 熵从 16 bit 扩展（每个 ASCII 字母 +1 bit），检测伪造应答。**

### 关键点

- §5.1: 每个 ASCII 字母（0x41–0x5A / 0x61–0x7A）编码 1 bit 随机信息；应答方必须忽略这些 bit 但逐字节复制 question（"covert channel"）
- §5.4: 校验成功后须将原始 question 名写回响应再解压 —— 压缩指针常指回 question 段，否则随机化 bit 会进缓存并污染后续响应
- §5.5: 0x20 不匹配（QID/端口/类型/类均匹配）→ 丢弃响应、该服务器出列、换其他服务器
- §6.4: 若某区域所有权威都无法回显 → 用新随机 QID 重试整个序列；若 QID 每次都回显而 0x20 不匹配，可忽略 0x20（坏中间盒）
- RFC 4343 §3: 大小写不敏感仅限 ASCII 字母 → 大小写翻转不改变 wire 长度（可 in-place patch）

### 我们的实现

- 出站：`server/defense/capsguard.go` `RandomizeCase` + `server/transport/execute.go` `ExecuteQuery` 随机化/回显校验/一次无 0x20 重试（按上游 `capsguard` 开关，全协议，转发+递归）——已验证
- 入站：缓存命中响应 patch question 段回显客户端原始大小写（`server/handler/response.go` `patchQuestionCase`）——已验证
- 实测（2026-08-21，递归 + 转发双路径）：root / .com TLD / 百度权威（110.242.68.x）/ bilibili 权威（1.12.14.x）/ 腾讯私有 DNS 设备（162.14.44.44, dnse2.com）**全部逐字节回显任意 case 变体**，含 CNAME 链权威——0 mismatch、0 重试；`internal/dnsutil.FoldCase` 在 `resolver.Query` 出口折叠上游回显的记录大小写（防 §5.4 压缩指针污染，覆盖实时 miss 路径与缓存）——已验证

---

## DNS Stamp (draft-denis-dns-stamps-02)  `[PARTIAL]`
**DNS 服务器地址的标准化 URI 编码格式（`sdns://`）。**

### 8 种协议类型

| ID   | 协议               | 传输    |
| ---- | ------------------ | ------- |
| 0x00 | Plain DNS          | UDP/TCP |
| 0x01 | DNSCrypt           | UDP/TCP |
| 0x02 | DoH                | HTTPS   |
| 0x03 | DoT                | TLS     |
| 0x04 | DoQ                | QUIC    |
| 0x05 | ODoH Target        | HTTPS   |
| 0x81 | DNSCrypt Relay     | -       |
| 0x85 | ODoH Relay         | HTTPS   |

### Stamp 格式

```text
sdns://<base64(BinaryStamp)>
BinaryStamp = [protocol:1][props:8][addr_len:1][addr:N][hashes...][path...]
```

### 关键要求

- §4.1：地址为 `IP[:port]`，IPv6 字面量必须加方括号；缺省端口按协议补齐
- §4.3.2：`addr` 是服务器自身的 IP，仅在为空时才需要解析主机名
- §4.3.3：bootstrap 列表沿用 `addr` 的格式
- §5.3.2：主机名必须是合法 DNS 名（DNSCrypt 的 provider name 不带结尾点，§4.2.3）；端口 1–65535
- §5.4：stamp 以 Unicode 存主机名，使用时转换为协议编码（A-label）
- §6.2.1：证书哈希用于钉扎上游证书——拿到哈希的客户端必须核对

### 我们的实现

- `internal/stamp/parse.go`：全部 8 种协议解析；`stamp.go` `ParseRelayTarget` 解析两段式 `sdns://<relay>/<target>`
- **主机名校验**（§5.3.2，`stripAndValidatePort` + `asciiHostname`）：UTF-8、无控制字符与空格、无 URL 分隔符（`/ \ ? # @ % [ ]`——方括号只许包裹 IPv6 字面量）；DNS 名里没有冒号——去掉可选端口后，未加方括号的主机名不得含冒号（`dot.example.com:8533:1`、裸 IPv6 `::1` 一律拒绝：拆端口时 `::1:53` 会被当成一个裸字面量，搬上去的端口就此丢失）。非 ASCII 名经 `idna.Lookup.ToASCII` 转 A-label 后存入。**已知偏差（§5.4）**：草案要求 stamp 载荷以 Unicode 形式存主机名、punycode 只在使用点转换；本实现反其道——存入即转 A-label。这是刻意的互操作取舍：公共 stamp 列表（dnscry.pt 等）发布的即是 A-label 载荷，Unicode 形式反而无处发布；§5.3.2 的合法性校验（UTF-8、无分隔符）照常执行，两个方向的 `xn--` 名（编码后存入、解码后使用）都保持一致。provider name 可带端口（DoT/DoQ 的非默认端口就写在主机名里，§4.3.2），`Hostname()` 取出去端口、去方括号的形式——证书校验只认这一种
- **地址规范化**（`canonicalIPField` / `normaliseStampAddr`）：先分 host:port 再规范化——端口十进制无前导零、IPv6 加方括号；`[[::1]]:53` 一类的嵌套括号被拒绝，不会写进拨号地址
- **定长字段**：证书哈希恰 32 字节（§6.2.1），DNSCrypt 公钥恰 32 字节（§4.2.3）；bootstrap IP 逐个校验；既无地址又无主机名的安全 stamp、尾随字节一律拒绝
- **一个推导点**（`UpstreamAddr()`）：DoH → `https://` URL，ODoH target → target URL，DoT/DoQ → `ServerAddr()`（拨 stamp 地址，stamp 未带地址时落到主机名），其余 → 地址。配置加载器（`config.resolveStamp`）与 CLI 解码器共用这一个函数，两边不可能给出不同的上游地址
- **上游身份钉扎**：`config.resolveStamp` 把 provider name 钉到 stamp 地址与 bootstrap 列表（`internal/hostresolve` `Cache.Pin`）——上游拨号不再经系统解析器，stamp 要消除的 bootstrap 依赖被真正消除。证书哈希经 `UpstreamServer.CertHashes` 进入 `transport.VerifyCertPins`，在每个 TLS 栈的 `VerifyConnection` 里、RFC 5280 链校验之后核对，`skip_tls_verify` 下仍然生效（按被钉扎的 provider name 门控，ODoH relay 跳不会继承 target 的哈希）
- `internal/stamp/encode.go`：编码；端口规范化与解析侧共用同一函数
- CLI: `--dnsstamp --decode/--encode`——已验证
- Fuzz: `FuzzParse`（`internal/stamp`），属性为解析→再编码的稳定性与字段等价；失败语料留作 `testdata/fuzz/` 回归种子

---

## DNSCrypt (draft-denis-dprive-dnscrypt-11)

**非 IETF 标准的 DNS 加密协议，支持后量子密码学（X-Wing PQ/T KEM）。**

### 关键常量

- 默认端口: **443**（§5.2 SHOULD 443 — 与 dnscrypt-proxy 社区一致，与 DoH 共享 TCP 443）
- Client Magic: 8 字节；Classical=X25519 PK 前 8B, PQ=SHA-256(X-Wing PK)[:8]
- UDP 查询最小: **512** 字节（§5.4.1 MAY，与 dnscrypt-proxy 对齐）
- 证书轮换: **8h** ticker（§8 MUST ≤24h —— 8h < 24h 有效期形成重叠窗口）
- 证书有效期: 24h（8h 轮换 → 最多 3 份证书同时有效）
- 查询上限: **4096** 字节（§5.2 MUST）
- TCP 响应上限: **4096** 字节（§5.4.7 MUST）

### 两种加密构造

| 类型      | 密钥封装    | AEAD               | 证书大小 |
| --------- | ----------- | ------------------ | -------- |
| Classical | X25519      | XChacha20-Poly1305 | 124B     |
| PQ        | X-Wing PQ/T | XChacha20-Poly1305 | 1320B    |

### 协议流程

```text
1. 客户端 → DNS TXT 查询获取证书（Ed25519 签名）
2. 客户端 → 加密查询（Classical 或 PQ）
3. 服务端 → 加密响应
4. PQ 模式：首次查询后获得 ticket，后续查询可复用（类似 TLS 会话恢复）
```

### TCP 连接语义（§5.4.4 —— 2026-12 合规修正）

- **draft-11 原文禁止同连接多事务**："After having received a response from
  the resolver, the client and the resolver MUST close the TCP connection
  ... which prohibits multiple transactions over the same TCP connection"。
  旧文档把本节标为"§5.4.4 澄清、只规定帧格式"，该理由与 draft-11 原文矛盾
  （11 版修订说明自述"this revision ... prohibits multiple transactions"）
  —— 已按草案改为一次事务一连接
- **服务端**：读一帧（中继 / 证书握手 / 解密三分支）→ 应答 → 半关闭
  （`CloseWrite`）+ ≤2s drain 后关闭；shared-port demux 路径的
  `bufferedConn` 不支持半关闭，drain 截止时间兜底
- **客户端**：dial → 写帧 → 读帧 → close，每查询一连接；证书获取同理；
  `RawPool`（长度前缀帧池）因失去唯一使用者而整体移除
- 中继 TCP 分支与 UDP 共享同一校验/转发核心（见 AGENTS.md Anonymized 小节）
- 查询 4096 上限对 TCP 同样适用（§5.4.7 MUST）—— 大响应在 TCP 上也截断 + TC

### 新增 §5.4.5 确定性响应填充

- 填充长度: SHA-256(sharedKey || clientNonce)[0] → 1-256 字节
- 64 字节对齐（预算允许时）
- 防止重传查询产生不同的填充长度（可链接信号）
- 与 encrypted-dns-server 的 SipHash 方案功能等价

### 新增 §5.4.6-5.4.7 响应处理

- **UDP**: 加密响应 ≤ 查询大小（反放大）。超预算 → 截断 DNS 响应 + TC，禁止静默丢弃
- **TCP**: 无 UDP 反放大限制，但加密响应 < 4096 字节；TCP 连接语义见上节（一次事务即关）

### 防放大（§5.5 / §11.3）

- UDP 证书响应 MUST NOT 大于请求
- PQ 证书省略时 → 设置 TC=true，保留 Classical 证书
- 客户端收到 TC → TCP 重试获取完整证书集
- **客户端证书查询填充**（§11.3 MUST，2026-12 补齐）：直连路径填充至
  `DefaultDNSCryptRelayCertProbePaddedLen`（3200B，覆盖 rollover 集）；
  经中继路径扣减 `AnonymizedOverhead` 后同目标
- **饱和路径一致性**（§11.3 SHOULD）：负载期证书响应超预算同样截断 + TC
  （此前静默丢弃，与常规路径不一致）

### 客户端优化

- **EWMA 自适应 sizing**: 每条响应喂入加密线尺寸（SimpleEWMA decay 2/31，对齐 dnscrypt-proxy estimators.go）；均值 < 预算一半时预算减半（≥512）；TC 翻倍并重置 EWMA，防止收缩撤销升级
- **TC → 立即 TCP**（§5.4.2 MUST 顺序，2026-12 修正）: 收到 TC 先更新未来 UDP
  填充目标（minQueryLen *= 2，O(log n) 收敛），同一查询立即经 TCP 重试；
  旧实现先 UDP 加码至多 7 轮、到 4096 上限才走 TCP（字面偏离 + 延迟放大）。
  经中继的 TCP 重试保留内层 UDP 填充重封（§11.8 中继上游恒 UDP），
  直连路径按 §5.4.3 随机 TCP 填充
- **经中继 1232B 门槛**（§11.6 SHOULD，2026-12 补齐）: 中继 + PQ 场景
  加密线（含 Anonymized 前缀）超 1232B 时走 TCP，内层保持 UDP 填充
- **临时密钥**: `ephemeral_keys: true` 启用每查询新 X25519 密钥对（前向安全）
- **PQ 严格模式**（§11.9 MUST，2026-12 真正实现）: `pq_dnscrypt: true`
  （provisioned PQ knowledge）时证书响应缺可用 PQ 证书即报错，
  **拒绝 Classical 回退**；默认 false（宽松偏好 PQ、可回退）——
  旧实现 true 仅作偏好且静默回退，旧文档的"——已验证"声明失实
- **网络切换弃票**（§11.7.3 SHOULD，2026-12 补齐）: 本机接口地址集快照
  （≥60s 节流）变化即清除 pqTicket/pqResumeSecret（ticket 是可链接句柄）
- **服务端共享密钥缓存**: client_pk → shared_key LRU 缓存（§8 SHOULD）

### 我们的实现

- `DefaultDNSCryptPort = "443"`——已验证
- XWingPQ + XChacha20Poly1305 两种构造——已验证
- 8h 轮换 / 24h 证书有效期 ——已验证；证书 `Serial` = `ts_start`（§5.5 高 serial 轮换信号；
  参考实现恒 1，ZJDNS 选择启用该信号）
- PQ Ticket 会话恢复 ——已验证；**独立 TK 环**（当前+前代，随机 32B，
  ticket-key-id = SHA-256(TK)[:4]）随证书续期节奏轮换、换代即弃（§11.7
  erase-at-rotation；重启隐式轮换）
- §5.4.5 确定性响应填充——已验证
- §5.4.6 TC 截断（不静默丢弃）——已验证（饱和路径已一致）
- §5.4.7 TCP 4096 字节限制——已验证
- 证书 TC + Classical 保留——已验证
- TCP 一次事务一连接（§5.4.4 draft-11 原文）——已验证
- 证书 `<protocol-minor-version>` 非 `0x00 0x00` 即拒（§10.2 只定义 `0x00 0x00`，该字段位于签名之前；`ErrCertMinorVersion`，`internal/dnscryptcrypto/certificate.go`）——已验证
- Anonymized 中继 UDP + TCP（§10.3-1）——已验证；special-use 目标段默认姿态内置拒绝
  （§10.3 MUST；显式 `addresses.allow` 条目按 ACL allow-wins 放行——记入下方偏离表；宽 allow 条目 `"0.0.0.0/0"` 即实验姿态）——已验证
- 客户端证书查询填充 3200B（直连 + 中继两路，§11.3）——已验证
- EWMA 自适应 sizing ——已验证（SimpleEWMA decay 2/31；均值 < 预算一半 → 减半 ≥512；TC 翻倍 + EWMA 重置）
- TC → 立即 TCP（§5.4.2）——已验证；经中继 1232B → TCP（§11.6）——已验证
- 临时密钥——已验证
- PQ 严格模式（§11.9，`pq_dnscrypt: true` 缺 PQ 即错）——已验证
- 网络切换弃票（§11.7.3）——已验证
- §8 共享密钥缓存（2048-entry LRU）——已验证
- 弱密钥检查——已验证
- `key_rotation_period` 校验 1m ≤ renewal ≤ 24h（防签发过期证书）——已验证

---

## SOCKS5 (RFC 1928/1929)

**TCP/UDP 代理协议，用于通过防火墙/代理访问上游 DNS 服务器。**

### 协议流程

```text
Client → GREETING [0x05, 1, 0x00|0x02] → Server
Client ← METHOD [0x05, 0x00|0x02] ← Server
(if auth)
Client → AUTH [0x01, user_len, user, pass_len, pass] → Server
Client ← AUTH_RESP [0x01, 0x00] ← Server
Client → CONNECT [0x05, 0x01, 0x00, addr_type, addr, port] → Server
Client ← CONNECT_RESP [0x05, 0x00, 0x00, addr_type, addr, port] ← Server
Client ⇄ 数据透传 ⇄ Target
```

### 关键要求

- 支持 TCP CONNECT（RFC 1928）
- 支持 UDP ASSOCIATE（§6）— 用于 UDP DNS 代理
- 支持用户名/密码认证（RFC 1929）

### 我们的实现

- `server/proxy/socks5/`: TCP + UDP ASSOCIATE + 认证——已验证
- **全协议池化**：12 种协议的代理路径共用池机制（key = `addr|proxy`，
  dialFunc 建立 SOCKS5 中继）—— ASSOCIATE/TCP 握手每 socket 一次而非
  每查询；证书获取同样走代理池化；裸拨号仅保留为池不可用回退
- **guard 兼容性**：spoofguard/splitguard/poisonguard 完全支持（内容/
  TCP 层机制与传输无关；poisonguard 经 `recursiveProxyURL` 走递归代理
  链）；hopguard 降级 —— relay 不带 IP TTL 元数据，警告 + 无 TTL 模式，
  与 spoofguard 同开时由内容校验兜底
- **已知修复**：源地址生命周期（`srcAddr.IP` 指向池缓冲被清零）与
  `net.Error` 身份保留（gotlcp 类型断言依赖）—— 两者曾使 DTLCP 代理
  握手失败

---

## GB/T 38636-2020 / GM/T 0024-2023 / GM/T 0128-2023 — TLCP / DTLCP  `[GB/T 38636-2020: 现行 | GM/T 0024-2023: 现行 | GM/T 0128-2023: 现行]`  `[PARTIAL]`
**概述**：基于 SM2/SM3/SM4 的传输层密码协议。TLCP（[GB/T 38636-2020](gb-t-38636-2020.md)）是“传输层密码协议”，DTLCP（[GM/T 0128-2023](gm-t-0128-2023.md)）是其数据报版本；SSL VPN 技术规范见 [GM/T 0024-2023](gm-t-0024-2023.md)（代替 GM/T 0024-2014）。

### 关键常量

| 常量 | 值 | 说明 |
|------|-----|------|
| 协议版本 | **1.1 (`0x0101`)** | TLCP / DTLCP 的 ProtocolVersion（GB/T 38636 §6.3.3.2） |
| TLCP DoT | 853 | 自定义（与 DoT 共享 TCP 853） |
| TLCP DoH | 443 | 自定义（与 DoH 共享 TCP 443） |
| DTLCP | 853 | 自定义（与 DoQ 共享 UDP 853） |
| 主密钥 / 随机数 | 48 / 32 / 32 字节 | `master_secret`、`client_random`、`server_random` |
| 记录层分片 | ≤ 2^14 字节 | §6.3.3.2 |
| 密码套件 | 0xE053 `ECC_SM4_GCM_SM3`、0xE013 `ECC_SM4_CBC_SM3`、0xE051 `ECDHE_SM4_GCM_SM3`、0xE011 `ECDHE_SM4_CBC_SM3` | 表 2 的 ECC/ECDHE 组；完整表还含 IBC/IBSDH（SM9）与 RSA 组 |
| DTLCP 记录头 | Type(1) + Version(2) + Epoch(2) + Sequence(6) + Length(2) = 13 字节 | GM/T 0128-2023 §6.3.3.2；序列号为 epoch(u16) + sequence_number(u48) |
| DTLCP 重放窗口 | 最小 32，默认 64 | §6.3.3.5（滑动位图窗口） |
| DTLCP Cookie | `HMAC_SM3(secret, clientIP ‖ ClientHello 版本/随机数/session_id/cipher_suites/compression_methods)` | §6.4.4 无状态 cookie |

### 关键要求

- 协议版本 1.1；`CipherSuite` 协商按表 2，无匹配套件回 `handshake_failure`（GB/T 38636 §6.4.5.1/§6.4.5.2）
- 服务端证书消息（§6.4.5.3）：签名证书在前、加密证书在后；GM/T 0024-2023 进一步规定顺序为“签名证书、加密证书、签名证书链、加密证书链”；证书为 X.509v3 且符合 GB/T 20518，密钥用途区分签名证书（`digitalSignature`）与加密证书（`keyEncipherment`/`dataEncipherment`）
- 密钥交换（§6.4.5.4/§6.4.5.8）：`ECC` 用服务端加密证书加密预主密钥（SM2Cipher 见 GB/T 35276 §7.2），`ECDHE` 用 SM2 密钥交换；使用 ECDHE 时要求客户端发送证书
- 客户端证书（§6.4.5.7/§6.4.5.9）：只有服务端请求时发送；`CertificateVerify` 用客户端签名密钥签 `sm3_hash`（自 ClientHello 起至本消息前的握手消息摘要）
- 会话：只支持 session_id 重用模式，无 ticket（§6.4.4）；Finished 用 `PRF(master_secret, "client finished"/"server finished", SM3(handshake_messages))[0..11]`（§6.4.5.10）；工作密钥由主密钥 + 双方 random 经 PRF 派生（§6.5）
- DTLCP：显式 epoch/sequence_number、MAC/AEAD 的附加数据含记录头；重放窗口 ≥ 32、推荐 64，且仅在 MAC 验证成功后更新窗口（GM/T 0128-2023 §6.3.3.2/§6.3.3.4.4/§6.3.3.5）
- DTLCP：记录长度不超过 PMTU 且一条记录不跨 UDP 报文；无状态 cookie 的 HelloVerifyRequest；握手消息带 message_seq 用于排序/重传（§6.3.3.2/§6.4.4/§6.4.5.1）
- DTLCP 旧 epoch 记录在握手完成前可接收，之后丢弃；epoch/sequence 回绕前终止并重新握手（§6.3.3.2）

### 协议流程

```text
TLCP 握手：
ClientHello(version=1.1, random, session_id, cipher_suites, compression=null)
  → ServerHello(version=1.1, random, session_id, cipher_suite, compression=null)
  → Certificate(签名证书, 加密证书)
  → [CertificateRequest →] ServerKeyExchange(SM2 签名参数) → ServerHelloDone
  → [Certificate] → ClientKeyExchange (ECC: SM2Cipher 预主密钥 | ECDHE: SM2 密钥交换)
  → [CertificateVerify] → ChangeCipherSpec → Finished
  → ChangeCipherSpec → Finished
  ⇄ 加密记录：Type(1) + Version(2) + Length(2) + MAC/密文

DTLCP 记录：
Type(1) + Version(2) + Epoch(2) + Sequence(6) + Length(2) + fragment
握手前：ClientHello → HelloVerifyRequest(cookie) → ClientHello(cookie) → ServerHello …
```

### 我们的实现

- `server/protocol/tlcp/`：DoT + DoH + DTLCP 服务端；`server/transport/tlcp/`：DoT + DoH + DTLCP 客户端（连接池）；`gotlcp` 提供握手/记录层与 SM2/SM3/SM4 密码学基础
- 证书与密钥：SM2 双证书（签名 + 加密），自签模式生成 CA 下两张证书并按 GB/T 38636 顺序发送；`smx509` 校验链；默认用户 ID `1234567812345678`
- 密码套件：TLCP/DTLCP 只启用 `ECC_SM4_GCM_SM3` / `ECC_SM4_CBC_SM3`（0xE053/0xE013）；`[PARTIAL]` `ECDHE_*` 按 §6.4.5.8 需要客户端证书（gotlcp 要求签名+加密双证），ZJDNS 没有 TLCP 客户端 CA 配置来验证客户端链，故不提供；`RSA_*` gotlcp 未实现，`IBC_*`/`IBSDH_*` 需显式 IBC 身份，未启用
- DoH over TLCP 仅 HTTP/1.1（ALPN `http/1.1`，`config.NextProtoHTTPTLCP`；`net/http` 不把 `*tlcp.Conn` 当 TLS，不实现 HTTP/2 over TLCP）；DoT ALPN `dot`；TLS/TLCP 共享端口按记录头 demux
- DTLCP 服务端：`net.ListenUDP` + 自定义 per-source demux listener（gotlcp 的 `Listen("udp")` 不可用）；服务端启动时生成 32 字节 `CookieSecret`（HMAC-SM3 无状态 cookie）；重放窗口默认 64；admission gate 限制并发连接（按源地址状态仍先于 cookie 建立，非完全无状态）
- 帧格式：DoT 用 RFC 1035 §4.2.2 的 2 字节长度前缀；DTLCP 同时接受裸 DNS 报文（RFC 8094 §3.3）与 2 字节前缀，响应镜像请求形态；DTLCP 受 PMTU 限制，失败回退 TLCP
- 已知限制：gotlcp 不支持 `net.Listen("udp")`；DTLCP SOCKS5 代理兼容性已修复（源地址/`net.Error` 身份保留）；`TestTLCPHandshakePolicy` 固定套件与 cookie 策略

---

## GB/T 35275-2026 — SM2 加密签名消息格式  `[GB/T 35275-2026: 现行]`  `[PARTIAL]`
**概述**：SM2 密码算法加密签名消息格式（GB/T 35275-2026，代替 GB/T 35275-2017）——CMS signedData 的国密对应物。配套标准：[GB/T 35276-2017](gb-t-35276-2017.md)（SM2 使用规范）、[GB/T 20518-2018](gb-t-20518-2018.md)（数字证书格式）、[GB/T 33560-2026](gb-t-33560-2026.md)（密码应用标识）、[GB/T 32905-2016](gb-t-32905-2016.md)（SM3）、[GB/T 32918.2-2016](gb-t-32918-2-2016.md) / [GB/T 32918.5-2017](gb-t-32918-5-2017.md)（SM2 数字签名/参数）、[GM/T 0003.2-2012](gm-t-0003-2-2012.md)（SM2 数字签名）。本项目只实现其中 signedData 的 detached 验签（`internal/cms`），与 RFC 5652 共用同一套结构。

### 关键常量

| 常量 | 值 | 说明 |
|------|-----|------|
| ContentType Data | `1.2.156.10197.6.1.4.2.1` | 表 1；A.1 示例的 eContentType |
| ContentType SignedData | `1.2.156.10197.6.1.4.2.2` | 表 1；选择国密方言 |
| SM3 摘要 | `1.2.156.10197.1.401` / `…1.401.1` | `…1.401.1` = 256-bit 输出标识（附录 A.1 示例用后者） |
| SM2-1 签名算法 | `1.2.156.10197.1.301.1` | 表 3；不使用 `…1.501`（组合签名，证书签名用） |
| signedData version | `1` | 表 2 |
| SignerInfo version | `2`（2017 版为 `1`） | 表 3；2026 附录 A.1 示例仍写 1 |
| 签名值 | `SM2Signature ::= SEQUENCE { R INTEGER, S INTEGER }` | GB/T 35276 §7.3，DER 编码 |
| 默认用户 ID | 16 字节 `31…38 31…38`（"1234567812345678"） | GB/T 35276 §10 |
| 签名算法参数 | 缺省或 `NULL` | GB/T 20518 §5.2.3.3 交给算法；gmsm 与 A.1 示例写 NULL |

### 关键要求

- §8 SignedData：`version=1`；`digestAlgorithms`、`encapContentInfo{eContentType, eContent[0] EXPLICIT OCTET STRING OPTIONAL}`、`certificates [0] IMPLICIT SET OF Certificate`、`crls [1] IMPLICIT SET OF CertificateRevocationList`（无 "other" 选择）、`signerInfos SET OF SignerInfo`
- §8 SignerInfo：`version=2`（2017 版 1）；**只有** `issuerAndSerialNumber` 一种 SignerIdentifier；`digestAlgorithm=SM3`；`signatureAlgorithm=SM2-1`；`signature=SM2Signature`；`signedAttrs`/`unsignedAttrs` 可选
- 签名计算：有 `signedAttrs` 时待签名数据是 `signedAttrs` 的 DER 编码（SET OF），其中应包括 `messageDigest` 属性（值 = eContent 的 SM3 杂凑）；无 `signedAttrs` 时待签名数据是 eContent 内容（不含 DER 标签/长度）；content-type 属性不是国密必需（出现时应等于 eContentType）
- 算法：`SM3`（GB/T 32905）作摘要；`SM2-1` 按 GB/T 32918.2 / GB/T 35276（预处理 2，`Z_A‖M`，默认 ID）签名，签名值为 DER `SEQUENCE{R,S}`；参数按 GB/T 33560 / GB/T 20518
- 证书：`Certificate` 符合 GB/T 20518；证书集合足以构建从根到所有签名者的链
- §6/§7 还定义了 EnvelopedData、DigestedData、EncryptedData、AuthEnvelopedData、KeyAgreementInfo、SignedAndEnvelopedData 等类型（表 1 OID），本项目未实现

### 协议流程

```text
ContentInfo { contentType=SignedData(…4.2.2), content=[0] SignedData }
SignedData { version=1, digestAlgorithms, encapContentInfo(eContentType, eContent=缺席), certificates, crls?, signerInfos }
SignerInfo { version=2|1, issuerAndSerialNumber, digestAlgorithm=SM3, signedAttrs?, signatureAlgorithm=SM2-1, signature=SM2Signature }
Verify: 按 issuer+serial 在证书集合找 signer
  → 有 signedAttrs：先验 SM2 签名覆盖 DER SET OF 属性 → 再校验 messageDigest/content-type/signingTime
  → 无 signedAttrs：直接验 SM2 签名覆盖 content
  → smx509 验证证书链到 SM2Roots（signingTime 或当前时刻）
```

### 我们的实现

- 只验不签（`internal/cms`，2026-12）：`VerifyDetached(der, content, Options{Roots, SM2Roots})` 验 detached 的签名消息——eContent 必须缺席，所有签名者都必须验过并链到给定信任池（nil 拒绝——`x509.VerifyOptions`/smx509 否则可能回退系统根）；消息内其余证书作中间证书
- 方言选择：content type `…4.2.2` 启用国密规则——signedData version 1、SignerInfo version 2（2017 版 1 仍读）、仅 issuerAndSerialNumber、证书集合/crls 只允许证书与 CRL、signedAttrs 仅强制 message-digest（content-type 出现时仍须等于 eContentType）
- 算法：SM3（`digestKind` 的 `sm3`，gmsm `sm3.Sum`；`…1.401` 与 `…1.401.1` 都识别）+ SM2-1（`sm2.VerifyASN1WithSM2`，默认 ID）；参数缺省或 NULL 均可（gmsm 与 A.1 示例都写 NULL），其他值拒绝；裸 R‖S 拒绝
- 证书链：每张证书解析两遍——标准库视图验非 SM2 家族，gmsm `smx509` 视图验 SM2 链（`Options.SM2Roots`；消息内其余证书作中间证书、按已认证的 signing-time、`ExtKeyUsageAny`、nil 信任池拒绝）
- SM2-1/SM3 也是普通算法标识符：`id-signedData` 下按 RFC 5652 规则（version 1/3、signedAttrs 必须含 content-type），仅链验证走 SM2 路径
- 互操作：gmsm v0.45.6 只实现 2017 版（SignerInfo version 1）；`TestVerifyDetachedSM2AgreesWithGMSM` 双向对照
- `[PARTIAL]` 未实现：签名生成、DigestedData/AuthEnvelopedData/EnvelopedData 等其余数据类型（只读 signedData）、带内 eContent（非 detached）、CRL 吊销检查、属性证书链

---

## RFC 1918 — 私有互联网地址分配 [Best Current Practice 5]

**概述**：定义 10/8、172.16/12、192.168/16 三个私有地址块。本身不涉 DNS 协议，但定义了"哪些地址不可在公网路由"的事实边界。

**关键要求**：私有地址不得出现在公网 DNS 的可路由应答中（A/AAAA 合成的选址约束）。

**我们的实现**：`internal/dns64` WKP（64:ff9b::/96）合成排除私有源地址（dns64.go:131 及其测试）——依赖 RFC 1918 判定"不可路由"；ECS/ACL 相关逻辑同样引用私有段判定。

## RFC 8906 — DNS 服务器常见操作问题：未能沟通 [Best Current Practice 231]  `[OK]`
**概述**：以"查询-应答矩阵"形式规范 DNS 服务器对结构异常查询的**必答义务**——未知 RR 类型、未知 EDNS 选项、未知 EDNS 版本（BADVERS）、格式异常等，服务器必须返回某种响应而非静默丢弃。是 EDNS 行为合规的审计基准。

**关键常量**：BADVERS=16（EDNS 版本过高时）；unknown RR type → NOERROR(空答)；unknown EDNS option → 忽略该选项其余照常。

**我们的实现**：EDNSMiddleware 的逐项解析与容忍语义、MQTYPE 的 FORMERR 用例（§3.3）、上游对未知 EDNS 选项（MQQUERY）SERVFAIL 时的无选项重试（RFC 10029 §3.5）——均以 8906 矩阵为合规参照；依赖库（miekg/dns fork）2026-11 落地 8906 compliance 测试集，升级 fork 后应复核 BADVERS/unknown-RR 语义。

**合规验证（2026-11-14）**：raw-packet 探针 14 用例实测 14/14 PASS（BADVERS 扩展 rcode、NOTIMP、QR=1 丢弃、QDCOUNT≠1 FORMERR/丢弃、未知 EDNS option 忽略、UDP size 通告合规）。验证中修复未知 TYPE 转发整体失效（SetQuestion 对未知类型返回 nil 被忽略 → 出站 QDCOUNT=0 被上游丢弃；`dnsutil.SetQuestionAny` 以 RFC3597 问题节修复）。报告：docs/audit/2026-11-round6-audit/13-rfc8906-conformance.md。

## RFC 8509 — DNSSEC Trusted Key Sentinel  `[RFC 8509: Proposed Standard]`  `[OK]`
**根 KSK 信任哨兵**：`root-key-sentinel-is-ta-<tag>` / `root-key-sentinel-not-ta-<tag>` 左标签使任何客户端可探测验证器当前信任的根 KSK——2026-10-11 根轮换（KSK-2017 20326 → KSK-2024 38696）的就绪检测机制。

### 规则（§2）

- 前置条件全部满足才生效：响应验证 Secure、查询无 CD、QTYPE 为 A/AAAA、OPCODE 为 QUERY、左标签精确匹配（tag **严格五位零填充**）
- 匹配后按表翻转：is-ta+信任 → 原答案；is-ta+不信任 → SERVFAIL（空答案）；not-ta 相反
- 不满足前置条件的查询 MUST NOT 改动响应

### 我们的实现

- `server/handler/sentinel.go`：`ApplyRootKeySentinel`（§2.2 翻转矩阵）+ `RootKeySentinelLabel`（严格解析）；接线于缓存命中/未命中/合成三个响应构建点——所有验证过的答案必经其一
- 信任判定：`CryptoValidator.IsTrustedRootKeyTag`（内嵌锚 19036/20326/38696 + RFC 5011 tracker 状态）
- 回归 `sentinel_test.go`；真测 2026-12-26 递归模式五名模式正确（见 `docs/debug/debug.md` RFC 8509 节）

---

## draft-westerbaan-dnssec-mldsa-05 — ML-DSA 用于 DNSSEC [Internet-Draft, rev 05, 2026-12-21; IANA 已分配算法号 18] `[OK]``[PARTIAL]`

**概述**：定义 ML-DSA-44（算法号 18）的 DNSKEY 公钥、RRSIG 签名与 DS（SHA-384 摘要）编码——DNSSEC 的后量子签名套件。

**关键常量**：DNSKEY alg=18；DS 摘要类型 SHA-384；公钥/签名长度按 ML-DSA-44 参数（FIPS 204）。

**我们的实现**：`server/resolver/dnssec` 的 `nativelyVerified` 接受 `dns.MLDSA44`（algo.go），`TestVerifyRRset_MLDSA44` 覆盖链路；RFC 6975 DAU 列表由谓词派生自动包含 18。`[PARTIAL]` 仍是 I-D 非 RFC：rev 05 确认算法号 18 稳定（IANA 注册表引用 rev 03——码点指派版本——并注明后续版本逐比特兼容）；出版正式 RFC 后需替换本存档并复核编码是否变动。

### §8.2 降级保护（2026-12-26 实现，dnstest.dev 真测校准）

多算法区经认证 DS 广告 ML-DSA-44 时，答案必须携带**有效的 alg-18 RRSIG**——宽松的 any-valid-path 验证器（RFC 6840 §5.11）会被攻击者剥离 ML-DSA-44 签名后用伪造的经典算法答案通过。三个验证漏斗全部接线：

- **forward chain**（`chain.go`）：`findZone` 记账每级 DS 的 alg-18 广告（`dsAlg18`）+ `cachedDS` 兜底；`verifyRRset` 命中弱算法成功且 DS 广告 18 时拒绝（`ErrMLDSADowngrade`），且弱算法成功后若存在 alg-18 RRSIG 会先尝试一次 PQ 验证（升级判定或暴露降级）
- **walk zone-cut**（`zonecut.go`）：跨切后用刚验证的 DS（`chain.childDS`）对答案执行 `CheckMLDSADowngrade`
- **walk memo 漏斗**（`dnssec_chain.go` `verifyResponseOnce`）：经 `IsResponseValidWithSigs`（新增，返回实际验证过的签名集）拿到 verifiedSigs 后同样检查

**真测校准**（dnstest.dev/post-quantum 五域矩阵，递归+forward 双模式，对照 1.1.1.1）：valid/upgrade → NOERROR+AD、invalid.alg18/alarm13 → SERVFAIL、**downgrade → SERVFAIL**（实现前为 NOERROR+AD，与 1.1.1.1 不符；实现后五域全对齐）；2420B ML-DSA 签名路径的 UDP 截断 → TCP 回退在日志中实测确认。单元回归 `downgrade_test.go`。

## draft-sheth-pqc-dnssec-strategy-02 — DNSSEC 后量子密码策略 [Internet-Draft, rev 02, expires 2027-04-19, Informational] `[REF]`

**概述**：PQC 迁移的**策略建议**（非规范）：双算法组合——保守兜底类（MTL 模式的 ML-DSA、Falcon、XMSS、LMS，大签名经模式化解）+ 低冲击直插类（ML-DSA、MAYO、SNOVA 等 NIST onramp 候选），兼顾日常性能与迁移期韧性。无 MUST 级验证器要求。

**我们的对照**（验证器视角）：
- 直插类：ML-DSA-44（alg 18）`[OK]` 已支持（见 westerbaan 条目）；MAYO/SNOVA 未定算法号，尚无可互操作对象
- 运维建议 §6"大签名 → 截断/TCP 回退"：ZJDNS 的递归出站 EDNS 已按 RFC 9715 R5 收敛到 1400，超限签名答案经 TC→TCP 由 transport Fallback 升级——正确的姿态已就位
- §6 "KeyTrap 式 DoS 对策"：验证工作预算（`workBudget`：lookup/crypto 开销配额，超限报验证器上限而非 Bogus）正是该类对策
- 保守类：MTL 见下条；Falcon/XMSS/LMS 未实现（无 IANA 号或无部署区，无可互操作对象）

## draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05 — ML-DSA-MTL 用于 DNSSEC [Internet-Draft, rev 05; IANA 已分配算法号 19] `[OK]``[PARTIAL]`

**概述**：ML-DSA-44 + SHAKE-128 以 **Merkle Tree Ladder（MTL）** 模式用于 DNSSEC：一个全签名覆盖一条梯（一簇 RRset 的 Merkle 树），其余 RRSIG 用浓缩签名（Merkle 包含证明）——把 ML-DSA 的 2420B 签名摊薄到多 RRset，缓解 PQC 签名对 UDP 的冲击。DNSKEY/DS/RRSIG 用新算法号 **MLDSA44MTLSHAKE128（TBD，未分配）**；建议验证器可选缓存已验证的梯（§7.3）。

**我们的实现**：`[OK]` 验证器侧已实现（2026-12-26）——`server/resolver/dnssec/algo_mtl.go`：RRSIG 签名字段 = MTL-Type(0x01 full) ‖ 压缩签名（flags/SID/randomizer/leaf_index/目标梯级/兄弟哈希路径）‖ 签名梯（flags/SID/rung_count/rungs/底层 ML-DSA-44 签名）；叶子哈希 cSHAKE128("MTLLEAF")、内部节点 cSHAKE128("MTLINT")（draft §5.2，stdlib `crypto/sha3.NewCSHAKE128`）；二进制梯级策略下叶子→梯级的认证路径攀爬（兄弟序 leaf-upward——draft 未定文本序，实现与测试签名器共同 pin 此约定）；底层 ML-DSA-44 签名验证走 stdlib `crypto/mldsa`（DNSKEY 编码同 westerbaan，算法号 19）。接线：`delegatedVerified`/`verifyDelegated`（fork 的 RRSIG.Verify default 分支交 VerifyFunc），DAU 谓词派生自动含 19（`TestSupportedAlgorithms` 契约）。测试：单消息/六消息双梯级/12 项结构负例矩阵（逐项 `errors.Is` 精确哨兵）+ 底层签名篡改 + `VerifyRRset` 管道集成（`TestVerifyRRset_MLDSA44MTL`）。`[PARTIAL]` 仍是 I-D 非 RFC；draft 无互操作测试向量/参考实现链接——签名器侧为测试 helper（Appendix B 步骤），跨实现的兄弟序等约定待有真实部署区后对照。策略定位见 sheth 条目（保守兜底类）。

## 已知偏离与设计权衡

| 偏离                                 | RFC           | 影响              | 原因                                          |
| ------------------------------------ | ------------- | ----------------- | --------------------------------------------- |
| DNSCrypt PQ 种子派生有意偏离参考 encrypted-dns-server：`pq_seed = SHA-256("DNSCrypt-PQ-seed-v2" ‖ provider_signing_seed ‖ ts_start)`，而非其 `SHA-256(... ‖ resolver_sk)` 便捷派生 | draft-denis-dprive-dnscrypt §11.4（仅规定 shared-key 派生；附录 `resolver-seed` 为不透明输入，未强制种子来源） | 无 — wire format 字节不变，仅密钥输入源改变 | GHSA-9fq2-m73w-c83w 发现 2：原派生使经典 X25519 失效即 PQ 全失，违背混合体初衷；改绑定签名钥+窗口起点，独立性、重启一致性兼得 |
| DNSCrypt 服务端 replay cache（同一 (magic,nonce,client-pk[:8]) 10s 窗口内第 4 次起丢弃，allow=3） | DNSCrypt（草案无此要求；§5.4.6 要求接受任意 client nonce） | 低 — 长超时多重传的客户端在 10s 内重传 >3 次会被吞 | 草案外的本地反重放策略（对齐参考实现的披露性立场）；UDPRE 重传场景由 allow=3 覆盖 |
| `relay.addresses.allow` 条目按 ACL allow-wins 直接放行其地址——含私网/环回段，也含 CGN（RFC 6598，100.64.0.0/10，WARP 段）与其它 §10.3 special-use 段 | DNSCrypt §10.3 MUST（special-use 段 MUST-reject） | 高（仅当启用）— 生产部署把此类段放进 allow 列表即违反 MUST | 与 ACL 语义同步的刻意偏离（allow-wins；两表未命中的默认姿态仍完整执行 §10.3 拒绝 + 私网拒绝 + 仅 443，未配置即合规）；deny 不能否决 allow 条目——例外须在 allow 内切分；宽 allow 条目（`"0.0.0.0/0"` + `::/0`、`"1-65535"`）即整体解除的实验姿态，在列表中可见而非藏在布尔开关后；默认关闭，生产禁开 |
| ODoH 非 443 端口时 targethost 携带 host:port | RFC 9230 §4.1（"hostname"，未定义非默认端口传递方式） | 低 — 仅影响非 443 目标 + 第三方中继组合 | routedns 只发主机名、无法表达非 443 目标；ZJDNS 自家中继可解析该形式 |
| ODoH 中继转发 URL 的 host 使用解析后 IP 而非 targethost 字面量 | RFC 9230 §4.1（描述性句子，非 2119 关键字） | 低 — 依赖 Host 头虚拟主机路由的目标可见差异 | DNS-rebinding/SSRF 钉扎加固；SNI 与证书验证仍绑定 targethost |
| ODoH 中继丢弃目标错误响应（非 2xx 且无 ODoH Content-Type）的 body | RFC 9230 §4.3 "without modifications"（非 2119 关键字） | 低 — 合规客户端不读取该 body | 防目标错误页/内部信息泄露；带 ODoH Content-Type 的错误响应原样转发 |
| ODoH 中继对 2xx 但缺 ODoH Content-Type 的目标响应回 502 | RFC 9230（spec-silent，未定义代理此时行为） | 无 — 合规路径不受影响 | 将 §4.3 违规目标视为网关故障（`Proxy-Status: http_response_error`） |

## RFC 5246 — The Transport Layer Security (TLS) Protocol Version 1.2  `[RFC 5246: Historic (obsoleted by 8446)]`  参考
**TLS 1.2 规范文本。8446 已废弃本 RFC，但 DoT/DoH 双栈仍接受 1.2 客户端（RFC 7858/8310 要求 1.2+），其客户端认证语义仍是这一路径的规范依据。**

### 关键要点

- §7.4.4 CertificateRequest：服务端请求客户端证书；携带 certificate_types（rsa_sign/ecdsa_sign）与 certificate_authorities（可接受 CA 的 DN 列表，空列表 = 任意证书）
- §7.4.6 Client Certificate：客户端收到请求后必须回 Certificate（无合适证书发空链）；服务端校验失败按 ClientAuth 策略中止（fatal alert）
- 会话恢复（§7.3 / Appendix F.1.4）：1.2 恢复不重验客户端证书，身份沿用原会话

### 我们的实现

- 入站 mTLS 与 1.3 共用同一开关：`certificate.tls.client_ca_file` → eTLS `ClientAuth = RequireAndVerifyClientCert`（fork 同时承载 1.2/1.3 握手）——已验证
- fork 恢复时随 session ticket 携带并重验客户端证书链（`checkCertsFromClientResumption`），强于 1.2 原语义——已验证

---

## RFC 9001 — Using TLS to Secure QUIC  `[RFC 9001: Proposed Standard]`  参考
**QUIC 承载 TLS 1.3 握手的规范。DoQ/DoH3 的 mTLS 语义全部来自 TLS 1.3（RFC 8446），本 RFC 只加传输约束。**

### 关键要点

- §4.4 Peer Authentication：服务端 MAY 在握手期请求客户端认证，MAY 在客户端无法认证时拒绝连接
- §4.4 硬约束：服务端禁止 post-handshake client authentication（RFC 8446 §4.6.2）——QUIC 多路复用使客户端无法关联请求与应用层事件；客户端收到 post-handshake CertificateRequest 必须以 PROTOCOL_VIOLATION 中止
- §4.5 会话恢复：NewSessionTicket 在握手后经 CRYPTO 帧承载；恢复连接的客户端身份由 8446 的 ticket 携带机制保持

### 我们的实现

- DoQ/DoH3 入站 mTLS：`baseQUICConfig.ClientAuth = RequireAndVerifyClientCert`（握手期，无 post-handshake）——已验证
- 身份提取自 `ConnectionState().TLS.PeerCertificates`（quic-go 透传 stdlib 握手状态）——已验证
- 入站 mTLS × 0-RTT：客户端认证 armed 时（`certificate.tls.client_ca_file`）入站 DoQ/DoH3 拒绝 0-RTT（`quic.Config.Allow0RTT = false`，`Server.inboundQUICConfig`/`inboundH3QUICConfig`），并在 `handleDOQConnection` / DoH3 accept 路径等待 `conn.HandshakeComplete()` 才处理流——0-RTT 应用数据随 ClientHello 先于证书 flight（§4.6），重放密文无法与原主区分（RFC 8446 §8/§8.1），拒绝是唯一 fail-closed 策略；等待有 DefaultTLSHandshakeTimeout 上界，防重放洪水占满准入槽——已验证

---
