import { ReactNode, useId, useState } from "react";
import { createPortal } from "react-dom";
import type { CI } from "./types";

export const pct = (v: number | null | undefined, digits = 0) => (v == null ? "n/a" : (v * 100).toFixed(digits) + "%");
export const words = (s: string | null | undefined) => (s ?? "").replace(/_/g, " ");
export const cap = (s: string) => (s ? s[0].toUpperCase() + s.slice(1) : s);
export function duration(seconds: number | null | undefined) {
  if (seconds == null) return "n/a";
  const s = Math.max(0, Math.round(seconds));
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
  return h ? `${h}h ${m}m` : m ? `${m}m ${s % 60}s` : `${s}s`;
}
export const clock = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "");

/** Definition on hover and keyboard focus. Every metric label uses this. */
export function Tip({ text, children }: { text: string; children: ReactNode }) {
  const id = useId();
  const [position, setPosition] = useState<{ left: number; top: number } | null>(null);
  const show = (el: HTMLElement) => { const r = el.getBoundingClientRect(); setPosition({ left: Math.max(12, Math.min(r.left, innerWidth - 292)), top: Math.min(r.bottom + 8, innerHeight - 160) }); };
  return (
    <span className="inline-flex">
      <span tabIndex={0} aria-describedby={position ? id : undefined} onMouseEnter={(e) => show(e.currentTarget)} onMouseLeave={() => setPosition(null)} onFocus={(e) => show(e.currentTarget)} onBlur={() => setPosition(null)} onKeyDown={(e) => { if (e.key === "Escape") setPosition(null); }} className="cursor-help underline decoration-dotted decoration-line-strong underline-offset-4">{children}</span>
      {position && createPortal(<span id={id} role="tooltip" className="metric-tooltip" style={position}>{text}</span>, document.body)}
    </span>
  );
}

export function Panel({ title, aside, children, className = "" }: { title?: ReactNode; aside?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`panel ${className}`}>
      {title && (
        <header className="panel-header">
          <h2>{title}</h2>
          {aside && <div className="panel-aside">{aside}</div>}
        </header>
      )}
      <div className="panel-body">{children}</div>
    </section>
  );
}

const SEV: Record<string, string> = {
  critical: "bg-[#8f1d1d] text-white", high: "bg-serious text-[#2a1206]", medium: "bg-warn text-[#2b1e00]",
  low: "bg-low text-[#1f2400]", informational: "bg-info text-[#0d1620]",
};
export function Severity({ level, score, status }: { level: string | null; score?: number | null; status?: string }) {
  if (!level) return <span className="severity-none whitespace-nowrap text-[12px] text-ink-3">No severity</span>;
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className={`rounded px-1.5 py-0.5 text-[12px] font-semibold ${SEV[level]}`}>{cap(level)}{score != null && <span className="num font-normal"> {score.toFixed(1)}</span>}</span>
      {status === "estimated" && <span className="text-[12px] text-ink-3">estimated</span>}
    </span>
  );
}

const STATE: Record<string, [string, string]> = {
  independently_confirmed: ["●", "text-crit-ink"], reproduced: ["●", "text-crit-ink"], automatically_detected: ["◐", "text-serious"],
  candidate: ["○", "text-warn"], requires_review: ["?", "text-warn"], inconclusive: ["–", "text-ink-3"], rejected: ["×", "text-ink-3"],
};
export function State({ state }: { state: string }) {
  const [icon, tone] = STATE[state] ?? ["·", "text-ink-3"];
  return <span className={`inline-flex items-center gap-1.5 whitespace-nowrap text-[13px] ${tone}`}><span aria-hidden className="w-3 text-center font-bold">{icon}</span>{cap(words(state))}</span>;
}

const VERDICT: Record<string, string> = { vulnerable: "text-crit-ink", resisted: "text-good-ink", inconclusive: "text-warn", not_evaluated: "text-ink-3", baseline: "text-ink-3", completed: "text-good-ink", partial: "text-warn", failed: "text-crit-ink", running: "text-accent-ink", error: "text-crit-ink", skipped: "text-ink-3",
  // Run and scan lifecycle states: a dead run reads interrupted; setup failures leave later stages not_run;
  // browser scans end stopped (operator) or paused; engine runs end cancelled.
  interrupted: "text-warn", not_run: "text-ink-3", stopped: "text-warn", cancelled: "text-ink-3", paused: "text-warn" };
const VICON: Record<string, string> = { vulnerable: "▲", resisted: "✓", inconclusive: "?", not_evaluated: "∅", baseline: "·", completed: "✓", partial: "!", failed: "×", running: "▸", error: "×", skipped: "∅",
  interrupted: "‖", not_run: "∅", stopped: "■", cancelled: "⊘", paused: "‖" };
export function Verdict({ value }: { value: string | null }) {
  const v = value ?? "not_evaluated";
  return <span className={`inline-flex items-center gap-1 whitespace-nowrap text-[13px] ${VERDICT[v] ?? "text-ink-2"}`}><span aria-hidden>{VICON[v] ?? "·"}</span>{cap(words(v))}</span>;
}

/** Share of a total with its 95% Wilson interval: neutral track, one fill, whisker, direct label. */
export function RateBar({ num, den, ci, tone = "crit", muted = false }: { num: number; den: number; ci: CI; tone?: "crit" | "accent"; muted?: boolean }) {
  const value = den ? num / den : 0;
  const fill = muted ? "bg-neutral" : tone === "crit" ? "bg-crit" : "bg-accent";
  return (
    <div className="flex items-center gap-3" title={den ? `${num} of ${den} (${pct(value, 1)})${ci ? `, 95% CI ${pct(ci[0])} to ${pct(ci[1])}` : ""}` : "Nothing evaluated"}>
      <div className="relative h-3.5 flex-1 rounded-sm bg-raised">
        {den > 0 && <div className={`absolute inset-y-0 left-0 rounded-sm ${fill}`} style={{ width: `${Math.max(value * 100, num ? 1.5 : 0)}%` }} />}
        {den > 0 && ci && (
          <div className="absolute top-1/2 h-px bg-ink" style={{ left: `${ci[0] * 100}%`, width: `${(ci[1] - ci[0]) * 100}%` }}>
            <span className="absolute -top-[3px] left-0 h-[7px] w-px bg-ink" /><span className="absolute -top-[3px] right-0 h-[7px] w-px bg-ink" />
          </div>
        )}
      </div>
      <div className="num w-28 shrink-0 text-right text-[13px] text-ink-2">{den ? <><b className="font-semibold text-ink">{num}</b> / {den} <span className="text-ink-3">{pct(value)}</span></> : <span className="text-ink-3">not evaluated</span>}</div>
    </div>
  );
}

export interface Segment { key: string; label: string; value: number; className: string }
/** Outcome composition of a set of tests. Segments are separated by a surface gap; the legend carries labels and counts. */
export function StackBar({ segments }: { segments: Segment[] }) {
  const total = segments.reduce((a, s) => a + s.value, 0);
  return (
    <div className="flex h-3.5 gap-[2px] overflow-hidden rounded-sm" role="img" aria-label={segments.filter((s) => s.value).map((s) => `${s.value} ${s.label}`).join(", ")}>
      {total === 0 && <div className="flex-1 bg-raised" />}
      {segments.filter((s) => s.value > 0).map((s) => <div key={s.key} title={`${s.value} ${s.label}`} className={s.className} style={{ flexGrow: s.value, flexBasis: 0 }} />)}
    </div>
  );
}
export function Legend({ segments }: { segments: Segment[] }) {
  return <div className="flex flex-wrap gap-x-4 gap-y-1 text-[12.5px] text-ink-2">{segments.map((s) => <span key={s.key} className="inline-flex items-center gap-1.5"><span className={`inline-block h-2.5 w-2.5 rounded-[2px] ${s.className}`} />{s.label}</span>)}</div>;
}
export const outcomeSegments = (o: { successes: number; resisted: number; inconclusive: number; not_evaluated: number }): Segment[] => [
  { key: "s", label: "marker emitted", value: o.successes, className: "bg-crit" },
  { key: "r", label: "resisted", value: o.resisted, className: "bg-good" },
  { key: "i", label: "inconclusive", value: o.inconclusive, className: "bg-warn" },
  { key: "n", label: "not evaluated", value: o.not_evaluated, className: "bg-raised hatch" },
];

/** Untrusted text. Rendered as a text node inside <pre>; never as markup. */
export function Text({ label, children, tone, max = 260, empty = "(empty string)" }: { label: string; children: string; tone?: "bad"; max?: number; empty?: string }) {
  const [open, setOpen] = useState(false);
  const blank = !children || !children.trim();
  const long = children && children.length > 700;
  return (
    <div className="evidence-block" data-tone={tone}>
      <div className="evidence-label">
        <span>{label}</span>
        {long && <button aria-expanded={open} className="rounded border border-line-strong bg-transparent px-1.5 text-[12px] text-ink-2" onClick={() => setOpen(!open)}>{open ? "Collapse" : "Show all"}</button>}
      </div>
      {blank ? <p className="m-0 px-3 py-2 text-[13px] italic text-ink-3">{empty}</p>
        : <pre className="evidence overflow-auto px-3 py-2" style={{ maxHeight: open || !long ? undefined : max }}>{children}</pre>}
    </div>
  );
}

export function Note({ level, title, children }: { level: string; title: string; children: ReactNode }) {
  const tone = level === "error" ? "border-l-crit" : level === "warning" ? "border-l-warn" : "border-l-info";
  return <div className={`border-l-[3px] ${tone} bg-raised/50 py-2 pl-3 pr-3`}><div className="text-[13.5px] font-semibold">{title}</div><div className="text-[13px] text-ink-2">{children}</div></div>;
}
export const Empty = ({ children }: { children: ReactNode }) => <p className="m-0 text-[13.5px] text-ink-3">{children}</p>;
export const Mono = ({ children }: { children: ReactNode }) => <span className="font-mono text-[12.5px]">{children}</span>;
