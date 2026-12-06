/** Types mirroring the /api/v1 REST surface (all read-only). */

export interface Profile {
  username: string;
  version: string;
  uptime_s: number;
}

export interface SeriesPoint {
  /** bucket start, unix ms */
  t: number;
  total: number;
  hit: number;
  miss: number;
  zone: number;
  blocked: number;
  error: number;
}

export interface TopEntry {
  name: string;
  count: number;
}

export interface UpstreamTop {
  name: string;
  count: number;
  avg_ms: number;
  /** machine key: "default" or the ruleset match expression */
  match: string;
}

export interface SecurityStats {
  /** UDP TTL-fingerprint rejects */
  hopguard: number;
  /** multi-read forgery confirmations (UDP) */
  spoofguard: number;
  /** recursive zone-authority cross-validation rejects */
  poisonguard: number;
  /** 0x20 case-mismatch response discards */
  capsguard: number;
  /** randomly segmented TCP queries */
  splitguard: number;
  /** DNSSEC validation failures (bogus) */
  dnssec_bogus: number;
  /** DNS COOKIE RFC 7873 verification failures */
  badcookie: number;
}

export interface FeatureCounters {
  /** DNS64 synthesized AAAA answers (RFC 6147) */
  dns64_synthesized: number;
  /** RFC 10029 MQTYPE merged queries */
  mqtype_merged: number;
  /** anonymized DNSCrypt relay forwards */
  odoh_relayed: number;
}

export interface StatsResponse {
  window: string;
  total: number;
  avg_ms: number;
  /** global latency percentiles over the window */
  p95_ms: number;
  p99_ms: number;
  by_result: Record<string, number>;
  by_rcode: Record<string, number>;
  /** query volume per client protocol: udp/tcp/tls/quic/https/http3/dnscrypt/tlcp/http-tlcp/dtls/dtlcp/odoh */
  by_protocol: Record<string, number>;
  series: SeriesPoint[];
  top_domains: TopEntry[];
  top_clients: TopEntry[];
  top_upstreams: UpstreamTop[];
  security: SecurityStats;
  features: FeatureCounters;
}

export interface QueryLogEntry {
  /** unix ms */
  time: number;
  client_ip: string;
  client_name: string;
  qname: string;
  qtype: string;
  protocol: string;
  result: string;
  rcode: number;
  duration_ms: number;
  /** upstream identifier; empty on cache hits */
  server: string;
  dnssec: string;
  poisoned: boolean;
  /** rendered answer records ("A 1.2.3.4" / "CNAME target."), capped by the server */
  answers: string[];
  /** true when the server capped the rendered answer list */
  answers_truncated: boolean;
}

export interface QueryLogResponse {
  entries: QueryLogEntry[];
  total: number;
}

export interface QueryLogFilter {
  search?: string;
  result?: string;
  /** free-form; the server matches the client protocol name */
  protocol?: string;
  /** free-form; any qtype string (A, AAAA, MX, SRV, …) */
  qtype?: string;
  /** free-form; numeric rcode ("0", "3", …) */
  rcode?: string;
  offset?: number;
  limit?: number;
}

export interface UpstreamInfo {
  address: string;
  protocol: string;
  server_name: string;
  match: string;
  /** defense mechanisms active on this upstream */
  defense: string[];
  avg_ms: number;
  p95_ms: number;
  p99_ms: number;
  count: number;
}

export interface ListenerInfo {
  proto: string;
  addr: string;
  state: "running" | "stopped";
  /** tls / tlcp / plain record layer */
  transport: string;
}

export interface CacheInfo {
  entries: number;
  hit_rate: number;
  /** spillfile-backed state file on disk */
  state_file: boolean;
}

export interface StatusResponse {
  listeners: ListenerInfo[];
  upstreams: UpstreamInfo[];
  cache: CacheInfo;
}

/** Release-only maintenance (FlushDB targets); config stays untouched. */
export type ClearTarget = "cache" | "querylog" | "stats" | "latency" | "delegation" | "zone";

export interface ClearResponse {
  cleared: number;
}
