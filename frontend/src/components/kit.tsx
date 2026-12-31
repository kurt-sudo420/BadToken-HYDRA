// Small, shared presentation components for the platform pages.
import { ReactNode, useEffect, useId, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Icon, IconName } from "./Icon";
import { SEV_COLOR, SEV_GLYPH } from "./charts";
import { SEVERITY_LABEL, STATE_GROUPS, stateGroup } from "../lib/portfolio";
import { Tip } from "../ui";

export function Page({ title, crumbs, description, actions, children, wide }: { title: string; crumbs?: { label: string; href?: string }[]; description?: ReactNode; actions?: ReactNode; children: ReactNode; wide?: boolean }) {
  return <div className={`page ${wide ? "page-wide" : ""}`}>
    <header className="page-head">
      <div className="min-w-0">
        {crumbs && crumbs.length > 2 && <nav aria-label="Breadcrumb" className="crumbs"><ol>{crumbs.map((c, i) => <li key={i}>{c.href ? <a href={c.href}>{c.label}</a> : <span aria-current="page">{c.label}</span>}</li>)}</ol></nav>}
        <h1>{title}</h1>
        {description && <p className="page-desc">{description}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
    {children}
  </div>;
}

export function Kpi({ label, value, unit, sub, tone, definition, href, delta }: { label: string; value: ReactNode; unit?: string; sub?: ReactNode; tone?: "crit" | "accent" | "violet" | "muted" | "warn"; definition?: string; href?: string; delta?: ReactNode }) {
  const body = <>
    <div className="kpi-label">{definition ? <Tip text={definition}>{label}</Tip> : label}</div>
    <div className={`kpi-value num ${tone ? `tone-${tone}` : ""}`}>{value}{unit && <span className="kpi-unit">{unit}</span>}</div>
    {(sub || delta) && <div className="kpi-sub">{delta}{sub}</div>}
  </>;
  return href ? <a className="kpi kpi-link" href={href}>{body}</a> : <div className="kpi">{body}</div>;
}
export const KpiStrip = ({ children, cols }: { children: ReactNode; cols?: number }) => <div className="kpi-strip" style={cols ? { ["--kpi-cols" as string]: cols } : undefined}>{children}</div>;

export function SeverityBadge({ level, score, status }: { level: string | null | undefined; score?: number | null; status?: string }) {
  const key = level ?? "none";
  return <span className={`sev-badge sev-${key}`} title={status === "estimated" ? "Estimated: not yet reproduced or confirmed" : undefined}>
    <span aria-hidden style={{ color: SEV_COLOR[key] }}>{SEV_GLYPH[key]}</span>{SEVERITY_LABEL[key] ?? key}{score != null && <span className="num sev-score">{score.toFixed(1)}</span>}{status === "estimated" && <span className="sev-est">est.</span>}
  </span>;
}
export const GROUP_GLYPH: Record<string, string> = { confirmed: "●", detected: "◐", candidate: "○", inconclusive: "–", rejected: "×" };
export function StateBadge({ state }: { state: string }) {
  const g = stateGroup(state), def = STATE_GROUPS.find((x) => x.key === g);
  return <span className={`state-badge state-${g}`} title={def?.definition}><span aria-hidden>{GROUP_GLYPH[g]}</span>{state.replace(/_/g, " ")}</span>;
}
export function Tag({ children, tone = "muted", title, icon }: { children: ReactNode; tone?: "muted" | "accent" | "violet" | "good" | "warn" | "bad" | "info"; title?: string; icon?: IconName }) {
  return <span className={`tag tag-${tone}`} title={title}>{icon && <Icon name={icon} size={12} />}{children}</span>;
}
/** Provenance class of a result. Shown next to every research number. */
export function EvidenceClass({ value }: { value: string }) {
  const map: Record<string, [string, "violet" | "good" | "info" | "muted" | "warn"]> = {
    synthetic: ["Synthetic fixtures", "violet"], real_model: ["Real model", "good"], mock_integration: ["Mock integration", "info"], imported: ["Imported file", "warn"], not_executed: ["Not executed", "muted"] };
  const [label, tone] = map[value] ?? [value, "muted"];
  return <Tag tone={tone} title="Where this result comes from">{label}</Tag>;
}

export function Callout({ tone = "info", title, children }: { tone?: "info" | "warn" | "bad" | "research"; title: ReactNode; children?: ReactNode }) {
  return <div className={`callout callout-${tone}`} role={tone === "bad" ? "alert" : undefined}><Icon name={tone === "info" || tone === "research" ? "info" : "warning"} className="mt-0.5 shrink-0" /><div><div className="callout-title">{title}</div>{children && <div className="callout-body">{children}</div>}</div></div>;
}

export function Segmented<T extends string>({ value, options, onChange, label }: { value: T; options: { value: T; label: string }[]; onChange: (v: T) => void; label: string }) {
  return <div role="group" aria-label={label} className="segmented">{options.map((o) => <button key={o.value} type="button" aria-pressed={value === o.value} onClick={() => onChange(o.value)}>{o.label}</button>)}</div>;
}

function usePopover() {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const down = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const key = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", down); document.addEventListener("keydown", key);
    return () => { document.removeEventListener("mousedown", down); document.removeEventListener("keydown", key); };
  }, [open]);
  return { open, setOpen, ref };
}

/** Multi-select dropdown. An empty selection means "all"; the button states the active selection. */
export function MultiSelect({ label, options, value, onChange, icon, format = (s: string) => s }: { label: string; options: string[]; value: string[]; onChange: (v: string[]) => void; icon?: IconName; format?: (s: string) => string }) {
  const p = usePopover();
  const id = useId();
  const summary = value.length === 0 ? "All" : value.length === 1 ? format(value[0]) : `${value.length} selected`;
  return <div className="relative" ref={p.ref}>
    <button type="button" className={`filter-btn ${value.length ? "is-active" : ""}`} aria-haspopup="true" aria-expanded={p.open} aria-controls={id} onClick={() => p.setOpen(!p.open)}>
      {icon && <Icon name={icon} size={14} />}<span className="filter-name">{label}</span><span className="filter-val">{summary}</span><Icon name="down" size={12} />
    </button>
    {p.open && <div className="popover" id={id} role="group" aria-label={label}>
      {options.length === 0 && <div className="popover-empty">No values recorded</div>}
      {options.map((o) => <label key={o} className="popover-item"><input type="checkbox" checked={value.includes(o)} onChange={() => onChange(value.includes(o) ? value.filter((v) => v !== o) : [...value, o])} /><span className="truncate">{format(o)}</span></label>)}
      {value.length > 0 && <button type="button" className="popover-clear" onClick={() => onChange([])}>Clear {label.toLowerCase()}</button>}
    </div>}
  </div>;
}

export function DateRange({ from, to, onChange }: { from: string; to: string; onChange: (from: string, to: string) => void }) {
  const p = usePopover();
  const iso = (d: Date) => d.toISOString().slice(0, 10);
  const preset = (days: number) => { const end = new Date(); const start = new Date(end.getTime() - (days - 1) * 86400000); onChange(iso(start), iso(end)); p.setOpen(false); };
  const summary = from || to ? `${from || "…"} → ${to || "…"}` : "All time";
  return <div className="relative" ref={p.ref}>
    <button type="button" className={`filter-btn ${from || to ? "is-active" : ""}`} aria-haspopup="true" aria-expanded={p.open} onClick={() => p.setOpen(!p.open)}><Icon name="calendar" size={14} /><span className="filter-name">Date</span><span className="filter-val">{summary}</span><Icon name="down" size={12} /></button>
    {p.open && <div className="popover popover-date" role="group" aria-label="Date range">
      <div className="flex flex-wrap gap-1.5">{[[7, "7 days"], [30, "30 days"], [90, "90 days"], [365, "12 months"]].map(([d, l]) => <button key={d} type="button" className="tool-btn" onClick={() => preset(d as number)}>{l}</button>)}</div>
      <label className="field">From<input type="date" value={from} max={to || undefined} onChange={(e) => onChange(e.target.value, to)} /></label>
      <label className="field">To<input type="date" value={to} min={from || undefined} onChange={(e) => onChange(from, e.target.value)} /></label>
      <button type="button" className="popover-clear" onClick={() => { onChange("", ""); p.setOpen(false); }}>All time</button>
      <p className="hint">Filters assessments by start date (inclusive).</p>
    </div>}
  </div>;
}

export function ExportMenu({ formats, onExport, label = "Export" }: { formats: { key: string; label: string }[]; onExport: (key: string) => void; label?: string }) {
  const p = usePopover();
  return <div className="relative" ref={p.ref}>
    <button type="button" className="tool-btn" aria-haspopup="menu" aria-expanded={p.open} onClick={() => p.setOpen(!p.open)}><Icon name="download" size={14} />{label}</button>
    {p.open && <div className="popover popover-right" role="menu">{formats.map((f) => <button key={f.key} role="menuitem" type="button" className="popover-action" onClick={() => { onExport(f.key); p.setOpen(false); }}>{f.label}</button>)}</div>}
  </div>;
}

/** Keyboard activation for a focusable row or header that acts like a button: Enter or Space. */
export function activateOnKey(action: () => void) {
  return (e: { key: string; target: EventTarget; currentTarget: EventTarget; preventDefault: () => void }) => {
    if (e.target !== e.currentTarget) return; // keys inside a nested control belong to that control
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); action(); }
  };
}

/** Side drawer: dialog semantics, focus moves in and returns on close, Escape closes. */
export function Drawer({ open, onClose, title, children, actions }: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode; actions?: ReactNode }) {
  const panel = useRef<HTMLDivElement>(null);
  const opener = useRef<Element | null>(null);
  // Callers pass a new onClose on every render; reading it from a ref keeps the focus effect tied to
  // opening and closing only, so a periodic data refresh does not pull focus back to the drawer's top.
  const close = useRef(onClose);
  close.current = onClose;
  const titleId = useId();
  useEffect(() => {
    if (!open) return;
    opener.current = document.activeElement;
    panel.current?.focus();
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") close.current();
      if (e.key === "Tab" && panel.current) {
        const items = panel.current.querySelectorAll<HTMLElement>('a[href],button:not([disabled]),input,select,textarea,[tabindex]:not([tabindex="-1"])');
        if (!items.length) return;
        const first = items[0], last = items[items.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
    };
    document.addEventListener("keydown", key);
    return () => { document.removeEventListener("keydown", key); (opener.current as HTMLElement | null)?.focus?.(); };
  }, [open]);
  if (!open) return null;
  return createPortal(<div className="drawer-layer">
    <div className="drawer-scrim" onClick={onClose} />
    <div className="drawer" role="dialog" aria-modal="true" aria-labelledby={titleId} tabIndex={-1} ref={panel}>
      <header className="drawer-head"><div className="min-w-0 flex-1" id={titleId}>{title}</div>{actions}<button type="button" className="icon-btn" aria-label="Close details" onClick={onClose}><Icon name="close" /></button></header>
      <div className="drawer-body">{children}</div>
    </div>
  </div>, document.body);
}

export function KeyValue({ items }: { items: [ReactNode, ReactNode][] }) {
  return <dl className="kv">{items.map(([k, v], i) => <div key={i}><dt>{k}</dt><dd>{v ?? <span className="muted">not recorded</span>}</dd></div>)}</dl>;
}

/** Structured data, collapsible. Rendered as text: imported or model-generated content is never markup. */
export function JsonBlock({ value, label = "JSON", open = false }: { value: unknown; label?: string; open?: boolean }) {
  return <details className="json-block" open={open}><summary>{label}</summary><pre>{JSON.stringify(value, null, 2)}</pre></details>;
}
