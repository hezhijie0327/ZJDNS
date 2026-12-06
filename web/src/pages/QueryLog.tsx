import {
  AutoComplete,
  Button,
  Input,
  Modal,
  PageHeader,
  Select,
  SortHeader,
  Surface,
  Table,
  useSortState,
} from "@hezhijie0327/zjdesign";
import { Search, X } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { clear, queryLog } from "../api/client";
import type { QueryLogEntry, QueryLogFilter } from "../api/types";
import { useT } from "../i18n";
import type { StringKey } from "../i18n";
import { ConfirmModal, ResultBadge, QTYPE_NAMES, formatCount, formatTime, qtypeDisplay } from "../ui/bits";

const PAGE_SIZE = 15;

const RESULT_VALUES = ["hit", "miss", "stale", "zone", "any", "acl", "blocked", "error", "badcookie"];
/* open suggestion pools: the fields stay free-form so new protocols /
   qtypes / extended rcodes still filter without a UI change.  The log
   carries numeric qtypes (28 = AAAA); the suggestions show the mnemonic
   with the number, and both forms filter. */
const PROTOCOL_SUGGESTIONS = ["udp", "tcp", "tls", "quic", "https", "http3", "dnscrypt", "tlcp", "http-tlcp", "dtls", "dtlcp", "odoh"];
const QTYPE_SUGGESTIONS = Object.entries(QTYPE_NAMES);
const RCODE_SUGGESTIONS = ["0", "1", "2", "3", "4", "5", "8", "9", "10", "11", "12", "15", "16", "17", "18"];

function suggest(all: readonly string[]) {
  return (query: string) =>
    all
      .filter((v) => v.toLowerCase().startsWith(query.toLowerCase()))
      .map((v) => ({ value: v, label: v }));
}

const qtypeSuggest = (query: string) =>
  QTYPE_SUGGESTIONS
    .filter(([num, name]) => num.startsWith(query) || name.toLowerCase().startsWith(query.toLowerCase()))
    .map(([num, name]) => ({ value: num, label: `${name} · ${num}` }));

type SortKey = "time" | "client" | "qname" | "qtype" | "rcode" | "ms";

function sortValue(e: QueryLogEntry, key: SortKey): number | string {
  switch (key) {
    case "time": return e.time;
    case "client": return e.client_ip;
    case "qname": return e.qname;
    case "qtype": return Number(e.qtype) || 0;
    case "rcode": return e.rcode;
    case "ms": return e.duration_ms;
  }
}

function DetailModal({ entry, onClose }: { entry: QueryLogEntry | null; onClose: () => void }) {
  const t = useT();
  if (!entry) return null;
  const rows: [StringKey, string][] = [
    ["ql.detail.client", entry.client_name ? `${entry.client_ip} (${entry.client_name})` : entry.client_ip],
    ["ql.detail.protocol", entry.protocol],
    ["ql.detail.rcode", String(entry.rcode)],
    ["ql.detail.duration", `${entry.duration_ms} ms`],
    ["ql.detail.upstream", entry.server || t("ql.detail.upstreamNone")],
    ["ql.detail.dnssec", entry.dnssec || "—"],
    ["ql.detail.poison", entry.poisoned ? t("ql.yes") : t("ql.no")],
    ["ql.detail.time", formatTime(entry.time)],
  ];
  return (
    <Modal className="p-6" label={t("ql.detail.title")} onClose={onClose} open={entry !== null}>
      <div className="flex items-center justify-between gap-3">
        <p className="font-serif text-lg font-semibold text-ink">{t("ql.detail.title")}</p>
        <ResultBadge result={entry.result} />
      </div>
      <p className="mt-2 break-all font-mono text-sm text-ink">
        {qtypeDisplay(entry.qtype)} <span className="text-ink-3">· qtype {entry.qtype}</span>
      </p>
      <dl className="mt-5 space-y-2.5 border-t border-line pt-4">
        {rows.map(([k, v]) => (
          <div className="flex items-baseline justify-between gap-6" key={k}>
            <dt className="shrink-0 text-sm text-ink-3">{t(k)}</dt>
            <dd className="min-w-0 break-all text-right font-mono text-sm text-ink">{v}</dd>
          </div>
        ))}
      </dl>
      <div className="mt-5 border-t border-line pt-4">
        <p className="mb-2 flex items-center justify-between text-sm text-ink-3">
          {t("ql.detail.answers")}
          {entry.answers_truncated ? <span className="text-xs text-warning">{t("ql.detail.answersTruncated")}</span> : null}
        </p>
        {entry.answers.length > 0 ? (
          <ul className="space-y-1 rounded-lg bg-surface-2/60 p-3">
            {entry.answers.map((a) => (
              <li className="break-all font-mono text-xs text-ink" key={a}>{a}</li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-ink-3">{t("ql.detail.answersNone")}</p>
        )}
      </div>
    </Modal>
  );
}

export function QueryLog({ seed, onSeedConsumed }: {
  /** drill-down filter handed over from the overview (top lists) */
  seed?: Partial<QueryLogFilter> | null;
  onSeedConsumed?: () => void;
}) {
  const t = useT();
  const [search, setSearch] = useState("");
  const [result, setResult] = useState("");
  const [protocol, setProtocol] = useState("");
  const [qtype, setQtype] = useState("");
  const [rcode, setRcode] = useState("");
  const [page, setPage] = useState(0);
  const [data, setData] = useState<QueryLogEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [busy, setBusy] = useState(false);
  const [selected, setSelected] = useState<QueryLogEntry | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const { sort, cycleSort } = useSortState<SortKey>({ key: "time", asc: false });

  const load = useCallback((filter: QueryLogFilter) => {
    setBusy(true);
    queryLog(filter)
      .then((r) => {
        setData(r.entries);
        setTotal(r.total);
      })
      .finally(() => setBusy(false));
  }, []);

  useEffect(() => {
    load({ search: search || undefined, result: result || undefined, protocol: protocol || undefined, qtype: qtype || undefined, rcode: rcode || undefined, offset: page * PAGE_SIZE, limit: PAGE_SIZE });
  }, [load, page, result, protocol, qtype, rcode, search]);

  useEffect(() => {
    if (!seed) return;
    if (seed.search !== undefined) setSearch(seed.search);
    if (seed.rcode !== undefined) setRcode(seed.rcode);
    setPage(0);
    onSeedConsumed?.();
  }, [seed, onSeedConsumed]);

  const sorted = useMemo(() => {
    if (!sort.key) return data;
    const dir = sort.asc ? 1 : -1;
    const key = sort.key;
    return [...data].sort((a, b) => {
      const av = sortValue(a, key);
      const bv = sortValue(b, key);
      return (typeof av === "number" && typeof bv === "number" ? av - bv : String(av).localeCompare(String(bv))) * dir;
    });
  }, [data, sort]);

  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const reset = () => {
    setSearch("");
    setResult("");
    setProtocol("");
    setQtype("");
    setRcode("");
    setPage(0);
  };
  const clearLog = () => {
    setConfirmOpen(true);
  };
  const clearLogConfirmed = () => {
    setConfirmOpen(false);
    void clear("querylog").then(() => {
      setPage(0);
      load({ offset: 0, limit: PAGE_SIZE });
    });
  };

  const sortable = (key: SortKey, label: ReactNode): ReactNode => (
    <SortHeader columnKey={key} label={label} onCycle={cycleSort} sort={sort} />
  );

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-8">
      <div className="space-y-6">
        <PageHeader
          actions={<Button onClick={clearLog} variant="danger">{t("ql.clear")}</Button>}
          description={t("ql.description")}
          eyebrow={t("ql.eyebrow")}
          title={t("ql.title")}
        />

        <div className="flex flex-wrap items-center gap-3">
          <label className="min-w-56 flex-1">
            <span className="sr-only">{t("ql.search")}</span>
            <Input
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(0);
              }}
              placeholder={t("ql.search")}
              prefix={<Search className="size-4 text-ink-3" />}
              suffix={search ? (
                <button onClick={reset} type="button">
                  <X className="size-4 text-ink-3" />
                </button>
              ) : undefined}
              value={search}
            />
          </label>
          <div className="w-40">
            <Select
              label={t("ql.filter.result")}
              onValueChange={(v) => { setResult(v); setPage(0); }}
              options={[
                { value: "", label: t("ql.filter.allResults") },
                ...RESULT_VALUES.map((r) => ({ value: r, label: t(`result.${r}` as StringKey) })),
              ]}
              value={result}
            />
          </div>
          <div className="w-44">
            <AutoComplete
              label={t("ql.filter.protocol")}
              onValueChange={(v) => { setProtocol(v); setPage(0); }}
              placeholder={t("ql.ph.protocol")}
              suggestions={suggest(PROTOCOL_SUGGESTIONS)}
              value={protocol}
            />
          </div>
          <div className="w-36">
            <AutoComplete
              label={t("ql.filter.qtype")}
              onValueChange={(v) => { setQtype(v); setPage(0); }}
              placeholder={t("ql.ph.qtype")}
              suggestions={qtypeSuggest}
              value={qtype}
            />
          </div>
          <div className="w-32">
            <AutoComplete
              label={t("ql.filter.rcode")}
              onValueChange={(v) => { setRcode(v); setPage(0); }}
              placeholder={t("ql.ph.rcode")}
              suggestions={suggest(RCODE_SUGGESTIONS)}
              value={rcode}
            />
          </div>
          <Button onClick={reset} variant="ghost">{t("ql.reset")}</Button>
        </div>

        <Surface className={busy ? "opacity-70 transition-opacity" : "transition-opacity"}>
          <Table
            caption={t("ql.title")}
            columns={[
              { key: "time", label: sortable("time", t("ql.col.time")), render: (e) => <span className="font-mono text-xs text-ink-2">{formatTime(e.time)}</span> },
              { key: "client", label: sortable("client", t("ql.col.client")), render: (e) =>
                <span className="font-mono text-xs">{e.client_ip}{e.client_name ? ` · ${e.client_name}` : ""}</span> },
              { key: "qname", label: sortable("qname", t("ql.col.qname")), render: (e) => <span className="font-mono text-xs">{e.qname}</span> },
              { key: "qtype", label: sortable("qtype", t("ql.col.qtype")), render: (e) =>
                <span className="font-mono text-xs" title={`qtype ${e.qtype}`}>{qtypeDisplay(e.qtype)}</span> },
              { key: "proto", label: t("ql.col.proto"), className: "font-mono text-xs text-ink-2" },
              { key: "result", label: t("ql.col.result"), render: (e) => <ResultBadge result={e.result} /> },
              { key: "rcode", label: sortable("rcode", t("ql.col.rcode")), className: "font-mono text-xs" },
              { key: "ms", label: sortable("ms", t("ql.col.ms")), className: "text-right", render: (e) =>
                <span className="font-mono text-xs tabular-nums">{e.duration_ms} ms</span> },
              { key: "flags", label: t("ql.col.flags"), render: (e) =>
                e.poisoned ? <span className="font-mono text-xs text-danger">{t("ql.flag.hijack")}</span>
                : e.dnssec === "bogus" ? <span className="font-mono text-xs text-danger">bogus</span> : "" },
            ]}
            onRowClick={setSelected}
            rowKey={(e) => `${e.time}-${e.qname}-${e.client_ip}`}
            rows={sorted}
          />
          <div className="mt-4 flex items-center justify-between text-sm">
            <span className="text-ink-3">{t("ql.total", { n: formatCount(total) })}</span>
            <div className="flex items-center gap-2">
              <Button disabled={page === 0} onClick={() => setPage(page - 1)} variant="outline">
                {t("ql.prev")}
              </Button>
              <span className="font-mono text-xs tabular-nums text-ink-2">
                {page + 1} / {pages}
              </span>
              <Button disabled={page + 1 >= pages} onClick={() => setPage(page + 1)} variant="outline">
                {t("ql.next")}
              </Button>
            </div>
          </div>
        </Surface>
      </div>
      <DetailModal entry={selected} onClose={() => setSelected(null)} />
      <ConfirmModal
        message={t("confirm.clear", { target: t("target.querylog") })}
        onCancel={() => setConfirmOpen(false)}
        onConfirm={clearLogConfirmed}
        open={confirmOpen}
        title={t("ql.clear")}
      />
    </div>
  );
}
