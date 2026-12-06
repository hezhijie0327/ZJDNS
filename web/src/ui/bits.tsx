/** Shared presentation bits: result badges, qtype mnemonics, the shared
 *  panel head, the family confirm modal, format helpers. */

import { Badge, Button, Modal } from "@hezhijie0327/zjdesign";
import { cn, EYEBROW, META } from "@hezhijie0327/zjdesign/styles";
import type { ReactNode } from "react";
import { useEffect, useRef, useState } from "react";
import { useT } from "../i18n";
import type { StringKey } from "../i18n";

const RESULT_KEYS: Record<string, StringKey> = {
  hit: "result.hit",
  miss: "result.miss",
  stale: "result.stale",
  zone: "result.zone",
  any: "result.any",
  acl: "result.acl",
  blocked: "result.blocked",
  error: "result.error",
  badcookie: "result.badcookie",
  other: "result.other",
};

const RESULT_TONES: Record<string, "neutral" | "accent" | "ok" | "danger" | "warning"> = {
  hit: "ok",
  miss: "neutral",
  stale: "warning",
  zone: "accent",
  any: "neutral",
  acl: "danger",
  blocked: "danger",
  error: "danger",
  badcookie: "warning",
  other: "neutral",
};

export function resultKey(result: string): StringKey {
  return RESULT_KEYS[result] ?? "result.other";
}

export function ResultBadge({ result }: { result: string }): ReactNode {
  const t = useT();
  return (
    <Badge tone={RESULT_TONES[result] ?? "neutral"} variant="soft">
      {t(RESULT_KEYS[result] ?? "result.other")}
    </Badge>
  );
}

/** RFC 1035 / 1035-era qtype mnemonics; the wire and the log carry the
 *  numeric form (28 = AAAA), the UI displays the name with the number. */
export const QTYPE_NAMES: Record<string, string> = {
  "1": "A", "2": "NS", "5": "CNAME", "6": "SOA", "12": "PTR", "15": "MX",
  "16": "TXT", "28": "AAAA", "33": "SRV", "43": "DS", "46": "RRSIG",
  "47": "NSEC", "48": "DNSKEY", "52": "TLSA", "65": "HTTPS", "255": "ANY", "257": "CAA",
};

export function qtypeDisplay(qtype: string): string {
  return QTYPE_NAMES[qtype] ?? qtype;
}

/** Panel section head: the family mono eyebrow + trailing meta slot —
 *  every overview card shares one title voice. */
export function PanelHead({ label, meta, className }: {
  label: ReactNode;
  meta?: ReactNode;
  className?: string;
}): ReactNode {
  return (
    <div className={cn("mb-4 flex items-center justify-between gap-3", className)}>
      <p className={EYEBROW}>{label}</p>
      {meta ? <span className={META}>{meta}</span> : null}
    </div>
  );
}

/** RollingNumber: a counting tween like the family AnimatedNumber, with
 *  thousands grouping (106,353) — the stat band digits. Reduced motion
 *  snaps straight to the target. */
export function RollingNumber({ value, decimals = 0, suffix, prefix, className }: {
  value: number;
  decimals?: number;
  suffix?: string;
  prefix?: string;
  className?: string;
}): ReactNode {
  const [shown, setShown] = useState(value);
  const fromRef = useRef(value);
  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      fromRef.current = value;
      setShown(value);
      return;
    }
    const from = fromRef.current;
    const delta = value - from;
    if (delta === 0) return;
    let raf = 0;
    const start = performance.now();
    const tick = (now: number) => {
      const t = Math.min(1, (now - start) / 600);
      const eased = 1 - (1 - t) ** 3;
      const next = from + delta * eased;
      fromRef.current = next;
      setShown(next);
      if (t < 1) raf = requestAnimationFrame(tick);
      else {
        fromRef.current = value;
        setShown(value);
      }
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [value]);
  const text = shown.toLocaleString("zh-CN", {
    maximumFractionDigits: decimals,
    minimumFractionDigits: decimals,
  });
  return (
    <span className={cn("tabular-nums", className)}>
      {prefix}
      {text}
      {suffix}
    </span>
  );
}

/** The family confirm dialog — replaces every window.confirm. */
export function ConfirmModal({ open, title, message, onCancel, onConfirm }: {
  open: boolean;
  title: ReactNode;
  message?: ReactNode;
  onCancel: () => void;
  onConfirm: () => void;
}): ReactNode {
  const t = useT();
  return (
    <Modal className="p-6" label="confirm-dialog" onClose={onCancel} open={open}>
      <p className="font-serif text-lg font-semibold text-ink">{title}</p>
      {message ? <p className="mt-2 text-sm text-ink-2">{message}</p> : null}
      <div className="mt-5 flex justify-end gap-2">
        <Button onClick={onCancel} variant="outline">{t("confirm.cancel")}</Button>
        <Button onClick={onConfirm} variant="danger">{t("confirm.ok")}</Button>
      </div>
    </Modal>
  );
}

export function formatCount(n: number): string {
  return n.toLocaleString("zh-CN");
}

export function formatPct(x: number): string {
  return `${(x * 100).toFixed(1)}%`;
}

export function formatUptime(s: number): string {
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  return d > 0 ? `${d}d ${h}h ${m}m` : `${h}h ${m}m`;
}

/** 2026-12-06 16:25:21 — zero-padded via Intl (locale-aware digits, h23),
 *  joined in the dash form the console standardizes on. */
export function formatTime(ms: number): string {
  const parts = new Intl.DateTimeFormat("en-CA", {
    day: "2-digit",
    hour: "2-digit",
    hourCycle: "h23",
    minute: "2-digit",
    month: "2-digit",
    second: "2-digit",
    year: "numeric",
  }).formatToParts(new Date(ms));
  const get = (type: string) => parts.find((p) => p.type === type)?.value ?? "";
  return `${get("year")}-${get("month")}-${get("day")} ${get("hour")}:${get("minute")}:${get("second")}`;
}
