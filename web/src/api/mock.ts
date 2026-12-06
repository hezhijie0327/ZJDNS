/** Deterministic mock data for the UI demo (Phase A). Seeded PRNG keeps
 *  renders stable across reloads so visual review is reproducible. Clear
 *  targets (cache/querylog/stats) flip module-level flags, mirroring the
 *  release-only backend semantics. */

import type {
  ClearResponse,
  ClearTarget,
  Profile,
  QueryLogEntry,
  QueryLogFilter,
  QueryLogResponse,
  StatsResponse,
  StatusResponse,
} from "./types";

function mulberry32(seed: number): () => number {
  let a = seed;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const rand = mulberry32(20261206);

const DOMAINS = [
  "www.baidu.com", "www.zhihu.com", "api.github.com", "registry.npmjs.org",
  "www.bilibili.com", "cdn.jsdelivr.net", "mail.qq.com", "gateway.taobao.com",
  "update.googleapis.com", "ocsp.digicert.cn", "tracker.example.net",
  "ads.malware-demo.cn", "s.weixin.qq.com", "fonts.googleapis.com",
];

const CLIENTS = [
  "192.168.1.23", "192.168.1.42", "192.168.1.7", "10.0.0.15",
  "192.168.1.99", "fd00::a1b2", "192.168.1.56", "192.168.1.101",
];

const PROTOCOLS = ["udp", "udp", "udp", "tcp", "https", "https", "tls", "quic", "http3", "dnscrypt"];
const QTYPES = ["1", "1", "1", "28", "28", "65", "15", "16", "33", "2"];
const RESULTS = [
  "hit", "hit", "hit", "hit", "hit", "hit", "hit", "hit",
  "miss", "miss", "miss", "stale", "zone", "zone", "any", "acl", "blocked", "error", "badcookie",
];
const RCODES = [0, 0, 0, 0, 0, 0, 0, 3, 2, 5];

const UPS = [
  { address: "223.5.5.5:853", protocol: "tls", server_name: "dns.alidns.com", match: "default", defense: ["capsguard"], avg: 12.4, p95: 32, p99: 48 },
  { address: "120.53.53.53:853", protocol: "tls", server_name: "doh.pub", match: "default", defense: [], avg: 18.9, p95: 55, p99: 92 },
  { address: "https://dns.quad9.net/dns-query", protocol: "doh", server_name: "dns.quad9.net", match: "ruleset:abroad", defense: ["capsguard", "splitguard"], avg: 156.2, p95: 280, p99: 410 },
  { address: "9.9.9.9:53", protocol: "udp", server_name: "", match: "default", defense: ["hopguard", "spoofguard"], avg: 45.7, p95: 120, p99: 180 },
  { address: "recursive", protocol: "recursive", server_name: "", match: "ruleset:internal", defense: ["poisonguard"], avg: 88.3, p95: 190, p99: 260 },
];

function pick<T>(arr: readonly T[]): T {
  return arr[Math.floor(rand() * arr.length)]!;
}

function hexIP(): string {
  return `2606:4700:${Math.floor(rand() * 65535).toString(16)}::${Math.floor(rand() * 65535).toString(16)}`;
}

const ANSWER_POOLS: Record<string, string[]> = {
  "1": ["A 93.184.216.34", "A 93.184.216.35", "A 142.250.66.4"],
  "2": ["NS a.iana-servers.net.", "NS b.iana-servers.net."],
  "15": ["MX 10 mx.example.net.", "MX 20 mx2.example.net."],
  "16": ["TXT \"v=spf1 include:_spf.example.net ~all\""],
  "28": ["AAAA 2606:2800:220:1:248:1893:25c8:1946"],
  "33": ["SRV 10 5 5060 sip.example.net."],
  "65": ["HTTPS 1 . alpn=h2,h3 ipv4hint=93.184.216.34"],
};

function genAnswers(qtype: string, result: string): { answers: string[]; truncated: boolean } {
  const usable = result !== "blocked" && result !== "acl" && result !== "error" && result !== "badcookie";
  const pool = ANSWER_POOLS[qtype];
  if (!usable || !pool || pool.length === 0) return { answers: [], truncated: false };
  const n = Math.floor(rand() * Math.min(pool.length, 3)) + 1;
  const answers = pool.slice(0, n);
  return { answers, truncated: rand() < 0.05 };
}

function genEntries(n: number): QueryLogEntry[] {
  const now = Date.now();
  const out: QueryLogEntry[] = [];
  for (let i = 0; i < n; i++) {
    const result = pick(RESULTS);
    const hit = result === "hit" || result === "stale";
    const poisoned = rand() < 0.012;
    const qtype = pick(QTYPES);
    const { answers, truncated } = genAnswers(qtype, result);
    out.push({
      time: now - Math.floor(rand() * 3600_000 * 6) - i * 1000,
      client_ip: pick(CLIENTS),
      client_name: rand() < 0.3 ? pick(["phone-hex", "tv-living", "laptop-work"]) : "",
      qname: pick(DOMAINS),
      qtype,
      protocol: pick(PROTOCOLS),
      result,
      rcode: result === "blocked" || result === "acl" ? 3 : pick(RCODES),
      duration_ms: hit ? Math.floor(rand() * 3) : Math.floor(rand() * 220) + 5,
      server: hit ? "" : pick(UPS).address,
      dnssec: rand() < 0.6 ? "secure" : rand() < 0.1 ? "bogus" : "",
      poisoned,
      answers,
      answers_truncated: truncated,
    });
  }
  return out.sort((a, b) => b.time - a.time);
}

const ENTRIES = genEntries(137);

export function mockLogin(password: string): Promise<void> {
  return new Promise((resolve, reject) => {
    setTimeout(() => {
      if (password.length < 4) {
        reject(new Error("passphrase rejected"));
      } else {
        resolve();
      }
    }, 400);
  });
}

export function mockProfile(): Promise<Profile> {
  return Promise.resolve({ username: "admin", version: "5.2.1", uptime_s: 86400 * 3 + 7255 });
}

export function mockStats(): Promise<StatsResponse> {
  if (cleared.has("stats")) {
    return Promise.resolve({
      window: "24h", total: 0, avg_ms: 0, p95_ms: 0, p99_ms: 0,
      by_result: {}, by_rcode: {}, by_protocol: {}, series: [],
      top_domains: [], top_clients: [], top_upstreams: [],
      security: { hopguard: 0, spoofguard: 0, poisonguard: 0, capsguard: 0, splitguard: 0, dnssec_bogus: 0, badcookie: 0 },
      features: { dns64_synthesized: 0, mqtype_merged: 0, odoh_relayed: 0 },
    });
  }
  const now = Date.now();
  const hour = 3600_000;
  const series = Array.from({ length: 24 }, (_, i) => {
    const base = 3600 + Math.floor(rand() * 1800);
    const total = base;
    const hit = Math.floor(total * (0.78 + rand() * 0.08));
    const miss = Math.floor((total - hit) * 0.86);
    const zone = Math.floor(total * 0.021);
    const blocked = Math.floor(total * 0.014);
    const error = total - hit - miss - zone - blocked;
    return { t: now - (23 - i) * hour, total, hit, miss, zone, blocked, error };
  });
  const total = series.reduce((s, p) => s + p.total, 0);
  const top = (names: readonly string[], n: number) =>
    [...names]
      .sort(() => rand() - 0.5)
      .slice(0, n)
      .map((name) => ({ name, count: Math.floor(rand() * 8600) + 420 }))
      .sort((a, b) => b.count - a.count);
  const byResult: Record<string, number> = {
    hit: Math.floor(total * 0.81), miss: Math.floor(total * 0.121),
    stale: Math.floor(total * 0.02), zone: Math.floor(total * 0.021),
    any: Math.floor(total * 0.003), acl: Math.floor(total * 0.006),
    blocked: Math.floor(total * 0.014), error: Math.floor(total * 0.004),
    badcookie: Math.floor(total * 0.001),
  };
  return Promise.resolve({
    window: "24h",
    total,
    avg_ms: 12.4,
    p95_ms: 38,
    p99_ms: 92,
    by_result: byResult,
    by_rcode: { "0": Math.floor(total * 0.94), "3": Math.floor(total * 0.045), "2": Math.floor(total * 0.011), "5": Math.floor(total * 0.004) },
    by_protocol: {
      udp: Math.floor(total * 0.51), tcp: Math.floor(total * 0.08),
      tls: Math.floor(total * 0.13), quic: Math.floor(total * 0.06),
      https: Math.floor(total * 0.15), http3: Math.floor(total * 0.03),
      dnscrypt: Math.floor(total * 0.01), tlcp: Math.floor(total * 0.01),
      "http-tlcp": Math.floor(total * 0.008), odoh: Math.floor(total * 0.005),
    },
    series,
    top_domains: top(DOMAINS, 8),
    top_clients: top(CLIENTS, 6),
    top_upstreams: UPS.map((u) => ({ name: u.address, count: Math.floor(rand() * 210000) + 8000, avg_ms: u.avg, match: u.match })),
    security: {
      hopguard: 41,
      spoofguard: 34,
      poisonguard: 21,
      capsguard: 63,
      splitguard: 8,
      dnssec_bogus: Math.floor(total * 0.0012),
      badcookie: Math.floor(total * 0.0007),
    },
    features: {
      dns64_synthesized: Math.floor(total * 0.006),
      mqtype_merged: Math.floor(total * 0.003),
      odoh_relayed: Math.floor(total * 0.001),
    },
  });
}

export function mockQueryLog(filter: QueryLogFilter): Promise<QueryLogResponse> {
  const search = filter.search?.toLowerCase();
  const filtered = ENTRIES.filter((e) => {
    if (search && !e.qname.includes(search) && !e.client_ip.includes(search)) return false;
    if (filter.result && e.result !== filter.result) return false;
    if (filter.protocol && e.protocol !== filter.protocol) return false;
    if (filter.qtype && e.qtype !== filter.qtype) return false;
    if (filter.rcode && String(e.rcode) !== filter.rcode) return false;
    return true;
  });
  const offset = filter.offset ?? 0;
  const limit = filter.limit ?? 20;
  return new Promise((resolve) =>
    setTimeout(
      () => resolve({ entries: filtered.slice(offset, offset + limit), total: filtered.length }),
      250,
    ),
  );
}

const cleared = new Set<ClearTarget>();

export function mockClear(target: ClearTarget): Promise<ClearResponse> {
  cleared.add(target);
  if (target === "querylog") ENTRIES.length = 0;
  return Promise.resolve({ cleared: target === "querylog" ? 137 : 184203 });
}

export function mockStatus(): Promise<StatusResponse> {
  const cacheCleared = cleared.has("cache");
  return Promise.resolve({
    listeners: [
      { proto: "UDP", addr: ":53", state: "running", transport: "plain" },
      { proto: "TCP", addr: ":53", state: "running", transport: "plain" },
      { proto: "DNSCrypt", addr: ":8443", state: "running", transport: "dnscrypt" },
      { proto: "HTTPS", addr: ":443", state: "running", transport: "tls" },
      { proto: "HTTP3", addr: ":443/udp", state: "running", transport: "quic" },
      { proto: "Dashboard", addr: ":443", state: "running", transport: "tls" },
    ],
    upstreams: UPS.map((u) => ({
      address: u.address, protocol: u.protocol, server_name: u.server_name,
      match: u.match, defense: u.defense, avg_ms: u.avg, p95_ms: u.p95, p99_ms: u.p99,
      count: Math.floor(rand() * 210000) + 8000,
    })),
    cache: cacheCleared
      ? { entries: 0, hit_rate: 0, state_file: true }
      : { entries: 184203, hit_rate: 0.814, state_file: true },
  });
}

export { hexIP };
