# ZJDNS

[![Version](https://img.shields.io/badge/Version-8.4.4-informational)](https://github.com/hezhijie0327/ZJDNS/releases)
[![License](https://img.shields.io/badge/License-Apache%202.0--Commons%20Clause-blue)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go)](https://go.dev/)

高性能递归 DNS 服务器：DNSSEC 全链本地验证、五层防污染、全协议加密传输与匿名查询。Go 实现，纯 Go 交叉编译（`CGO_ENABLED=0`），支持 KTLS 内核卸载。

## 特性

### 解析

- **递归 + 转发双模式**：递归从根逐级解析（QNAME 最小化，[RFC 9156](docs/rfc/rfc9156.txt)）；转发多上游并发、首胜返回，支持兜底上游、失败熔断与按延迟的对冲查询
- **缓存**：正/负缓存（[RFC 2308](docs/rfc/rfc2308.txt)）、失败负缓存（[RFC 9520](docs/rfc/rfc9520.txt)）、NXDOMAIN 子树切割（[RFC 8020](docs/rfc/rfc8020.txt)）、Aggressive NSEC 本地合成应答（[RFC 8198](docs/rfc/rfc8198.txt)）、Serving Stale（[RFC 8767](docs/rfc/rfc8767.txt)）、内存 + 磁盘两级容量
- **DNS64**（[RFC 6147](docs/rfc/rfc6147.txt)）、多类型捆绑查询（[RFC 10029](docs/rfc/rfc10029.txt)）、ECS 子网缓存（[RFC 7871](docs/rfc/rfc7871.txt)）

### 传输

| 协议 | 端口 | 标准 |
|------|------|------|
| Plain DNS（UDP/TCP） | 53 | [RFC 1035](docs/rfc/rfc1035.txt) |
| DoT / DTLS | 853 | [RFC 7858](docs/rfc/rfc7858.txt) / [RFC 8094](docs/rfc/rfc8094.txt) |
| DoQ | 853 | [RFC 9250](docs/rfc/rfc9250.txt) |
| DoH / DoH3 | 443 | [RFC 8484](docs/rfc/rfc8484.txt) / [RFC 9114](docs/rfc/rfc9114.txt) |
| DoH JSON API（`Accept: application/dns-json`） | 443 | Google `/resolve` 同构 |
| ODoH（TLS / HTTP3 / TLCP 三族） | 443 | [RFC 9230](docs/rfc/rfc9230.txt) |
| DNSCrypt（UDP/TCP，PQ X-Wing 混合） | 443 | [draft-denis-dprive-dnscrypt](docs/rfc/draft-denis-dprive-dnscrypt.txt) |
| TLCP（国密 DoT/DoH） / DTLCP | 853 / 443 | [GB/T 38636-2020](docs/rfc/gb-t-38636-2020.md) / [GM/T 0128-2023](docs/rfc/gm-t-0128-2023.md) |

- 同一端口多协议共享（如 TCP 443 同时服务 DoH、DoH-TLCP 与 DNSCrypt；UDP 853 同时服务 DoQ、DTLS、DTLCP）
- 入站与出站双向 mTLS、上游 ClientHello 浏览器指纹、证书压缩、会话复用
- 每上游可走 SOCKS5 代理（TCP + UDP，全协议）

### DNSSEC

- 根信任锚经 [RFC 7958](docs/rfc/rfc7958.txt) CMS 签名验证加载；[RFC 5011](docs/rfc/rfc5011.txt) 信任锚自动轮换（状态可持久化，重启不复活已吊销密钥）
- 上游 AD 位从不信任——转发路径独立拉取 DS/DNSKEY 本地验证；bogus 应答默认 fail-closed（`dnssec_enforce`）
- 后量子：DNSSEC ML-DSA-44 与 ML-DSA-MTL、DNSCrypt X-Wing、TLS ML-KEM 混合密钥交换
- 否定证明 NSEC/NSEC3（含 Opt-Out 语义）、根密钥哨兵（[RFC 8509](docs/rfc/rfc8509.txt)）

### 隐私

- **ODoH** 双角色（target/relay）：查询对中继与目标双重加密
- **匿名 DNSCrypt 中继**：转发加密查询，不解密不缓存，防放大校验
- DNS Cookie（[RFC 7873](docs/rfc/rfc7873.txt)）、EDNS Padding（[RFC 8467](docs/rfc/rfc8467.txt)）、strict 隐私 profile（[RFC 8310](docs/rfc/rfc8310.txt)）

### 防污染（每上游按 `defense[]` 有序组合）

| 机制 | 层 | 原理 |
|------|----|------|
| `poisonguard` | 递归 | 区域权威交叉验证 |
| `spoofguard` | UDP | 多读确认、多包交叉比对 |
| `hopguard` | UDP | IP TTL 指纹 + 自学习基线 |
| `splitguard` | TCP | 随机载荷分段 |
| `capsguard` | 全部 | DNS 0x20 大小写随机化 |

## 快速开始

```bash
git clone https://github.com/hezhijie0327/ZJDNS && cd ZJDNS
sh scripts/prepare-patches.sh   # 物化 eTLS/gotlcp/dtls 补丁目录（首次构建必须）
go build -o zjdns ./cmd/zjdns

./zjdns                         # 无配置启动 = 递归解析器（UDP/TCP 53）
dig @127.0.0.1 example.com

./zjdns --check --config zjdns.json    # 只校验配置，不启动
```

加密协议烟测：

```bash
kdig @127.0.0.1 -p 853 example.com +tls      # DoT
kdig @127.0.0.1 -p 853 example.com +quic     # DoQ
kdig @127.0.0.1 -p 443 example.com +https    # DoH
```

## 配置

`./zjdns --generate-config` 输出覆盖全部选项的完整示例（[config.example.json](config.example.json) 即其产物）。最小可用配置：

```json
{
  "server": {
    "listeners": [
      { "proto": "udp", "port": "53" },
      { "proto": "tcp", "port": "53" },
      { "proto": "https", "port": "443", "path": "/dns-query",
        "riders": [ { "name": "odoh", "mode": "dual" }, { "name": "json" } ] }
    ]
  },
  "upstreams": [
    { "address": "1.1.1.1:853", "proto": "tls", "server_name": "cloudflare-dns.com" }
  ]
}
```

常用上游字段：

| 字段 | 说明 |
|------|------|
| `proto` | 19 种之一：`udp` `tcp` `tls` `quic` `https` `json` `json3` `json-tlcp` `http3` `odoh` `odoh3` `odoh-tlcp` `dtls` `tlcp` `http-tlcp` `dtlcp` `dnscrypt` `dnscrypt-tcp` `recursive` |
| `address` | `host:port`、https URL 或 `sdns://` stamp（自动推导协议、`server_name`、公钥与证书哈希；`sdns://<relay>/<target>` 两段式同时填好中继跳） |
| `server_name` | TLS SNI / DNSCrypt provider name（安全协议必填） |
| `defense` | 有序防御管道：`poisonguard` `spoofguard` `splitguard` `hopguard` `capsguard` 任意组合 |
| `relay` | 中继跳：ODoH relay URI 模板或匿名 DNSCrypt relay 地址/stamp |
| `proxy` | SOCKS5：`socks5://[user:pass@]host:port` |
| `match` | 规则集标签分流（`!tag` 取反） |
| `dnssec_enforce` | bogus fail-closed：递归默认开、转发默认关 |
| `fallback` / `skip_cache` / `skip_tls_verify` | 兜底上游 / 禁缓存 / 跳过证书验证（仅 `privacy_profile: "opportunistic"` 下允许） |

规则集分流、ACL 与客户端命名、mTLS 双向认证、state file 持久化等完整说明见 [docs/README.md](docs/README.md) 索引。

## 文档

| 文档 | 内容 |
|------|------|
| [docs/README.md](docs/README.md) | 文档索引 |
| [docs/debug/debug.md](docs/debug/debug.md) | 调试配置与 E2E 测试指南 |
| [docs/benchmark/loadtest.md](docs/benchmark/loadtest.md) | 全协议压测方法与基线 |
| [docs/rfc/guideline.md](docs/rfc/guideline.md) | 逐 RFC 合规指南 |
| [docs/poc/README.md](docs/poc/README.md) | 防污染机制演示程序 |
| [AGENTS.md](AGENTS.md) | 架构参考（开发者） |

## License

[Apache License 2.0 with Commons Clause v1.0](LICENSE)
