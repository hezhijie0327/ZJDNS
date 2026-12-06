import {
  Button,
  DonutChart,
  LineChart,
  PageHeader,
  Select,
  Surface,
  Tag,
} from "@hezhijie0327/zjdesign";
import { Tape } from "@hezhijie0327/zjdesign/paper";
import { Gauge, Globe, ShieldAlert, Timer } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { clear, stats, status } from "../api/client";
import type { ClearTarget, StatsResponse, StatusResponse } from "../api/types";
import { useT } from "../i18n";
import type { StringKey } from "../i18n";
import { ConfirmModal, PanelHead, RollingNumber, formatCount, resultKey } from "../ui/bits";

function hh(ms: number): string {
  return `${new Date(ms).getHours()}:00`;
}

function SecurityPanel({ s }: { s: StatsResponse["security"] }) {
  const t = useT();
  const slices = [
    { label: t("ov.guard.hopguard"), value: s.hopguard },
    { label: t("ov.guard.spoofguard"), value: s.spoofguard },
    { label: t("ov.guard.poisonguard"), value: s.poisonguard },
    { label: t("ov.guard.capsguard"), value: s.capsguard },
    { label: t("ov.guard.splitguard"), value: s.splitguard },
    { label: t("ov.sec.dnssec"), value: s.dnssec_bogus },
    { label: t("ov.sec.cookie"), value: s.badcookie },
  ];
  const totalEvents = slices.reduce((sum, x) => sum + x.value, 0);
  return (
    <DonutChart
      centerLabel={t("ov.sec.events")}
      centerValue={formatCount(totalEvents)}
      className="mx-auto max-w-xl"
      data={slices}
      label={t("ov.chart.security")}
    />
  );
}

type UpstreamSortKey = "count" | "avg" | "p95" | "p99";

function upstreamValue(u: StatusResponse["upstreams"][number], key: UpstreamSortKey): number {
  switch (key) {
    case "count": return u.count;
    case "avg": return u.avg_ms;
    case "p95": return u.p95_ms;
    case "p99": return u.p99_ms;
  }
}

/** Upstream card: mixed chart rows — the identity line (address, match,
 *  defense tags, request count) over a double meter line: latency gauge
 *  (avg fill, P95/P99 tick markers) scaled to the slowest upstream. Sort
 *  rides the panel head. */
function UpstreamList({ st }: { st: StatusResponse }) {
  const t = useT();
  const [sort, setSort] = useState<UpstreamSortKey>("count");
  const sorted = useMemo(
    () => [...st.upstreams].sort((a, b) => upstreamValue(b, sort) - upstreamValue(a, sort)),
    [st.upstreams, sort],
  );
  const maxP99 = Math.max(...st.upstreams.map((u) => u.p99_ms), 1);
  return (
    <>
      <PanelHead
        label={t("ov.chart.upstreams")}
        meta={
          <Select
            className="w-32"
            label={t("act.sort")}
            onValueChange={(v) => setSort(v as UpstreamSortKey)}
            options={[
              { value: "count", label: t("ov.up.sort.count") },
              { value: "avg", label: t("ov.up.sort.avg") },
              { value: "p95", label: t("ov.up.sort.p95") },
              { value: "p99", label: t("ov.up.sort.p99") },
            ]}
            value={sort}
          />
        }
      />
      <ul className="space-y-1">
        {sorted.map((u) => (
          <li className="border-b border-line/60 py-3 last:border-b-0" key={u.address}>
            <div className="flex items-center justify-between gap-3">
              <div className="flex min-w-0 items-center gap-2">
                <span
                  className="min-w-0 truncate font-mono text-xs font-medium text-ink"
                  title={`${u.address}${u.server_name ? ` — ${u.server_name}` : ""}`}
                >
                  {u.address} <span className="font-normal text-ink-3">· {u.protocol}</span>
                </span>
                <span title={u.match}>
                  <Tag className="max-w-36 shrink-0 truncate">{u.match === "default" ? t("ov.up.matchDefault") : u.match}</Tag>
                </span>
                {u.defense.map((d) => <Tag key={d}>{d}</Tag>)}
              </div>
              <span className="shrink-0 font-mono text-xs tabular-nums text-ink-2">{formatCount(u.count)} 次</span>
            </div>
            <div className="mt-2 grid grid-cols-[1fr_12rem] items-center gap-x-4">
              {/* latency gauge: avg fill, P95/P99 tick markers, one shared
                  scale so rows compare at a glance */}
              <div
                className="relative h-1.5 rounded-full bg-surface-2"
                title={`${t("ov.up.col.avg")} ${u.avg_ms.toFixed(1)} ms · P95 ${u.p95_ms} · P99 ${u.p99_ms}`}
              >
                <div
                  className="absolute h-full rounded-full bg-accent-strong"
                  style={{ width: `${(u.avg_ms / maxP99) * 100}%` }}
                />
                <div
                  className="absolute top-1/2 h-2.5 w-0.5 -translate-y-1/2 rounded bg-ink-2"
                  style={{ left: `${Math.min((u.p95_ms / maxP99) * 100, 100)}%` }}
                  title={`P95 ${u.p95_ms} ms`}
                />
                <div
                  className="absolute top-1/2 h-2.5 w-0.5 -translate-y-1/2 rounded bg-danger"
                  style={{ left: `${Math.min((u.p99_ms / maxP99) * 100, 100)}%` }}
                  title={`P99 ${u.p99_ms} ms`}
                />
              </div>
              <div className="flex justify-between font-mono text-xs tabular-nums text-ink-2">
                <span>avg {u.avg_ms.toFixed(1)}</span>
                <span>P95 {u.p95_ms.toFixed(0)}</span>
                <span>P99 {u.p99_ms.toFixed(0)}</span>
              </div>
            </div>
          </li>
        ))}
      </ul>
    </>
  );
}

/** Clickable Top row: fixed label column + data bar + right count; clicking
 *  drills into the query log with the name pre-filled as the search filter. */
function DrillRow({ label, weight, max, onDrill }: {
  label: string;
  weight: number;
  max: number;
  onDrill?: () => void;
}): ReactNode {
  return (
    <li>
      <button
        className="-mx-2 grid w-[calc(100%+1rem)] grid-cols-[12rem_1fr_4rem] items-center gap-x-4 rounded-lg px-2 py-1 text-left transition-colors hover:bg-surface-2/60"
        onClick={onDrill}
        type="button"
      >
        <span className="truncate font-mono text-xs text-ink transition-colors group-hover:text-accent">{label}</span>
        <span className="h-1.5 overflow-hidden rounded-full bg-surface-2">
          <span className="block h-full rounded-full bg-accent-strong" style={{ width: `${(weight / max) * 100}%` }} />
        </span>
        <span className="text-right font-mono text-xs tabular-nums text-ink-2">{formatCount(weight)}</span>
      </button>
    </li>
  );
}

function TopPanel({ title, meta, items, onDrill }: {
  title: ReactNode;
  meta?: ReactNode;
  items: { label: string; weight: number }[];
  onDrill?: (search: string) => void;
}): ReactNode {
  const max = Math.max(...items.map((i) => i.weight), 1);
  return (
    <Surface>
      <PanelHead label={title} meta={meta} />
      <ul className="group space-y-1">
        {items.map((i) => (
          <DrillRow key={i.label} label={i.label} max={max} onDrill={onDrill ? () => onDrill(i.label) : undefined} weight={i.weight} />
        ))}
      </ul>
    </Surface>
  );
}

export function Overview({ onDrill }: { onDrill?: (filter: { search: string }) => void }) {
  const t = useT();
  const [s, setS] = useState<StatsResponse | null>(null);
  const [st, setSt] = useState<StatusResponse | null>(null);

  useEffect(() => {
    stats().then(setS);
    status().then(setSt);
  }, []);

  const onClear = (target: ClearTarget) => {
    void clear(target).then(() => {
      if (target === "stats") stats().then(setS);
      if (target === "cache" || target === "stats") setSt(null);
    });
  };
  const [confirm, setConfirm] = useState<ClearTarget | null>(null);

  const total = s?.total ?? 0;
  const hitRate = s ? (s.by_result["hit"] ?? 0) / total : 0;
  const intercepted = s
    ? (s.by_result["blocked"] ?? 0)
      + (s.by_result["acl"] ?? 0)
      + s.security.hopguard + s.security.spoofguard + s.security.poisonguard
      + s.security.capsguard + s.security.splitguard + s.security.badcookie
    : 0;

  const donut = s
    ? Object.entries(s.by_result)
        .map(([k, v]) => ({ label: t(resultKey(k)), value: v }))
        .sort((a, b) => b.value - a.value)
    : [];

  const RCODES = ["0", "3", "2", "5"] as const;
  const rcodeLabel = (k: string) => t(`rcode.${k}` as StringKey);
  const PROTOCOLS = ["udp", "tcp", "tls", "quic", "https", "http3", "dnscrypt", "tlcp", "http-tlcp", "odoh"] as const;
  const PROTO_NAMES: Record<string, string> = {
    udp: "UDP", tcp: "TCP", tls: "DoT", quic: "DoQ", https: "DoH", http3: "DoH3",
    dnscrypt: "DNSCrypt", tlcp: "TLCP", "http-tlcp": "HTTP-TLCP", odoh: "oDoH",
  };

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-8">
      <div className="space-y-6">
        <PageHeader
          actions={
            <span className="flex items-center gap-2">
              <Button className="px-3 py-1 text-xs" onClick={() => setConfirm("cache")} variant="danger">{t("act.clearCache")}</Button>
              <Button className="px-3 py-1 text-xs" onClick={() => setConfirm("stats")} variant="danger">{t("act.clearStats")}</Button>
            </span>
          }
          description={t("ov.description")}
          eyebrow={t("ov.eyebrow")}
          title={t("ov.title")}
        />

        {s ? (
          <>
            {/* the stat band: four cells of rolling digits, hairline-divided
                at xl. The tape pair carries the family paper language onto
                the one card everyone looks at first. */}
            <div className="relative mt-4">
              <Tape corner="start" seed="zjdns-band" />
              <Tape corner="end" seed="zjdns-band" />
              <section className="grid grid-cols-2 gap-y-8 rounded-2xl border border-line bg-surface py-2 shadow-card xl:grid-cols-4 xl:gap-y-0 xl:divide-x xl:divide-line">
                <div className="flex flex-col gap-2 px-6 py-4">
                  <p className="font-mono text-3xl font-semibold tabular-nums text-ink">
                    <RollingNumber value={total} />
                  </p>
                  <div className="flex items-center gap-2">
                    <Globe aria-hidden="true" className="size-4 text-ink-3" />
                    <span className="text-sm text-ink-2">{t("ov.stat.total")}</span>
                  </div>
                </div>
                <div className="flex flex-col gap-2 px-6 py-4">
                  <p className="font-mono text-3xl font-semibold tabular-nums text-ink">
                    <RollingNumber decimals={1} suffix="%" value={hitRate * 100} />
                  </p>
                  <div className="flex items-center gap-2">
                    <Gauge aria-hidden="true" className="size-4 text-ink-3" />
                    <span className="text-sm text-ink-2">{t("ov.stat.hitRate")}</span>
                  </div>
                </div>
                <div className="flex flex-col gap-2 px-6 py-4">
                  <p className="flex items-baseline gap-2 font-mono text-3xl font-semibold tabular-nums text-ink">
                    <RollingNumber value={intercepted} />
                    {intercepted > 0 ? (
                      <span className="font-mono text-xs font-normal text-ok">+{intercepted}</span>
                    ) : null}
                  </p>
                  <div className="flex items-center gap-2">
                    <ShieldAlert aria-hidden="true" className="size-4 text-ink-3" />
                    <span className="text-sm text-ink-2">{t("ov.stat.intercepted")}</span>
                  </div>
                </div>
                <div className="flex flex-col gap-2 px-6 py-4">
                  <p className="font-mono text-3xl font-semibold tabular-nums text-ink">
                    <RollingNumber decimals={1} suffix=" ms" value={s.avg_ms} />
                  </p>
                  <div className="flex items-center gap-2">
                    <Timer aria-hidden="true" className="size-4 text-ink-3" />
                    <span className="text-sm text-ink-2">{t("ov.stat.avgMs")}</span>
                    <span className="ml-auto whitespace-nowrap font-mono text-xs tabular-nums text-ink-3">
                      {t("ov.stat.pct", { p95: String(s.p95_ms), p99: String(s.p99_ms) })}
                    </span>
                  </div>
                </div>
              </section>
            </div>

            {/* the full query story per hour bucket: total + every outcome
                class the server journals */}
            <Surface>
              <PanelHead label={t("ov.chart.series")} />
              <LineChart
                label={t("ov.chart.series")}
                labels={s.series.map((pt) => hh(pt.t))}
                series={[
                  { name: t("ov.series.total"), values: s.series.map((pt) => pt.total) },
                  { name: t("ov.series.hit"), values: s.series.map((pt) => pt.hit) },
                  { name: t("ov.series.miss"), values: s.series.map((pt) => pt.miss) },
                  { name: t("result.zone"), values: s.series.map((pt) => pt.zone) },
                  { name: t("result.blocked"), values: s.series.map((pt) => pt.blocked) },
                  { name: t("result.error"), values: s.series.map((pt) => pt.error) },
                ]}
              />
            </Surface>

            <div className="grid gap-[var(--card-gap)] lg:grid-cols-2">
              <Surface>
                <PanelHead label={t("ov.chart.donut")} />
                <DonutChart
                  centerLabel={t("ov.donut.total")}
                  centerValue={formatCount(total)}
                  className="mx-auto max-w-xl"
                  data={donut}
                  label={t("ov.chart.donut")}
                />
              </Surface>
              <Surface>
                <PanelHead label={t("ov.chart.protocols")} />
                <DonutChart
                  centerLabel={t("ov.donut.total")}
                  centerValue={formatCount(total)}
                  className="mx-auto max-w-xl"
                  data={PROTOCOLS.map((k) => ({ label: PROTO_NAMES[k] ?? k, value: s.by_protocol[k] ?? 0 }))}
                  label={t("ov.chart.protocols")}
                />
              </Surface>
            </div>

            <div className="grid gap-[var(--card-gap)] lg:grid-cols-2">
              <Surface>
                <PanelHead label={t("ov.chart.rcode")} />
                <DonutChart
                  centerLabel={t("ov.donut.total")}
                  centerValue={formatCount(total)}
                  className="mx-auto max-w-xl"
                  data={RCODES.map((k) => ({ label: rcodeLabel(k), value: s.by_rcode[k] ?? 0 }))}
                  label={t("ov.chart.rcode")}
                />
              </Surface>
              <Surface>
                <PanelHead label={t("ov.chart.security")} />
                <SecurityPanel s={s.security} />
              </Surface>
            </div>

            <div className="grid gap-[var(--card-gap)] lg:grid-cols-2">
              <TopPanel
                items={s.top_domains.map((d) => ({ label: d.name, weight: d.count }))}
                meta="TOP 8"
                onDrill={onDrill ? (name) => onDrill({ search: name }) : undefined}
                title={t("ov.chart.topDomains")}
              />
              <TopPanel
                items={s.top_clients.map((c) => ({ label: c.name, weight: c.count }))}
                meta="TOP 6"
                onDrill={onDrill ? (name) => onDrill({ search: name }) : undefined}
                title={t("ov.chart.topClients")}
              />
            </div>

            <Surface>
              {st ? <UpstreamList st={st} /> : <p className="text-sm text-ink-3">{t("ov.loading")}</p>}
            </Surface>
          </>
        ) : (
          <p className="text-sm text-ink-3">{t("ov.loading")}</p>
        )}
      </div>
      <ConfirmModal
        message={t("confirm.clear", { target: confirm ? t(`target.${confirm}` as StringKey) : "" })}
        onCancel={() => setConfirm(null)}
        onConfirm={() => {
          if (confirm) onClear(confirm);
          setConfirm(null);
        }}
        open={confirm !== null}
        title={t("act.clear")}
      />
    </div>
  );
}
