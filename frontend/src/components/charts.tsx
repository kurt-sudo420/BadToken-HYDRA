// Reusable chart primitives. Hand-built SVG/HTML: the report is one self-contained file.
// Every chart has a title, unit, accessible summary, hover/focus tooltip, a table view,
// and explicit loading / empty / error states. Text always uses text inks, never series colors.
import { ReactNode, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Icon } from "./Icon";

/** Categorical series slots, validated for CVD separation on the dark and light panel surfaces. */
export const SERIES = ["var(--series-1)", "var(--series-2)", "var(--series-3)", "var(--series-4)"];
export const SEV_COLOR: Record<string, string> = { critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)", low: "var(--sev-low)", informational: "var(--sev-info)", none: "var(--sev-none)" };
export const SEV_GLYPH: Record<string, string> = { critical: "◆", high: "▲", medium: "■", low: "▼", informational: "●", none: "○" };
const fmt = (v: number) => (Number.isInteger(v) ? v.toLocaleString() : v.toLocaleString(undefined, { maximumFractionDigits: 2 }));

function useWidth<T extends HTMLElement>(): [React.RefObject<T>, number] {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(0);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    setWidth(el.clientWidth);
    const ro = new ResizeObserver(([e]) => setWidth(Math.round(e.contentRect.width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, width];
}

type TipState = { x: number; y: number; content: ReactNode } | null;
export function useTooltip() {
  const [tip, setTip] = useState<TipState>(null);
  const show = (e: { clientX: number; clientY: number } | HTMLElement | SVGElement, content: ReactNode) => {
    if ("getBoundingClientRect" in e) { const r = e.getBoundingClientRect(); setTip({ x: r.left + r.width / 2, y: r.top, content }); }
    else setTip({ x: e.clientX, y: e.clientY, content });
  };
  const hide = () => setTip(null);
  const node = tip && createPortal(<div role="tooltip" className="chart-tip" style={{ left: Math.min(tip.x + 12, innerWidth - 260), top: Math.max(8, tip.y - 12) }}>{tip.content}</div>, document.body);
  return { show, hide, node };
}

export type PanelState = "ready" | "loading" | "empty" | "error";
export interface TableView { columns: string[]; rows: (string | number | null)[][] }
/** Panel frame for every visualization: header, unit, states, accessible summary and a data-table toggle. */
export function ChartPanel({ title, unit, aside, summary, state = "ready", emptyText = "No data for the current filters.", errorText, table, children, footer, className = "", id }:
  { title: string; unit?: string; aside?: ReactNode; summary?: string; state?: PanelState; emptyText?: ReactNode; errorText?: string; table?: TableView; children?: ReactNode; footer?: ReactNode; className?: string; id?: string }) {
  const [showTable, setShowTable] = useState(false);
  return (
    <section className={`card ${className}`} aria-labelledby={id ? `${id}-title` : undefined}>
      <header className="card-head">
        <div className="min-w-0"><h2 id={id ? `${id}-title` : undefined}>{title}</h2>{unit && <span className="card-unit">{unit}</span>}</div>
        <div className="card-tools">{aside}{table && state === "ready" && <button type="button" className="tool-btn" aria-pressed={showTable} onClick={() => setShowTable(!showTable)} title="Show the data as a table">{showTable ? "Chart" : "Table"}</button>}</div>
      </header>
      <div className="card-body">
        {state === "loading" && <div className="state state-loading" role="status"><span className="skeleton" /><span className="skeleton w-2/3" /><span className="sr-only">Loading {title}</span></div>}
        {state === "error" && <div className="state state-error" role="alert"><Icon name="warning" /> {errorText ?? "This data could not be loaded."}</div>}
        {state === "empty" && <div className="state">{emptyText}</div>}
        {state === "ready" && (showTable && table ? <DataGrid table={table} /> : <>{summary && <p className="sr-only">{summary}</p>}{children}</>)}
      </div>
      {footer && state === "ready" && <footer className="card-foot">{footer}</footer>}
    </section>
  );
}
function DataGrid({ table }: { table: TableView }) {
  return <div className="table-scroll"><table className="dt"><thead><tr>{table.columns.map((c) => <th key={c} scope="col">{c}</th>)}</tr></thead>
    <tbody>{table.rows.map((r, i) => <tr key={i}>{r.map((v, j) => <td key={j} className={typeof v === "number" ? "num text-right" : ""}>{v == null ? "—" : typeof v === "number" ? fmt(v) : v}</td>)}</tr>)}</tbody></table></div>;
}

export interface BarRow { key: string; label: ReactNode; text?: string; value: number; color?: string; glyph?: string; sub?: string; href?: string; onClick?: () => void; muted?: boolean }
/** Horizontal bars on a shared zero baseline with exact values at the end. */
export function HBars({ rows, max, unit = "", labelWidth = 140 }: { rows: BarRow[]; max?: number; unit?: string; labelWidth?: number }) {
  const top = max ?? Math.max(1, ...rows.map((r) => r.value));
  const t = useTooltip();
  return <div className="hbars" style={{ ["--label-w" as string]: `${labelWidth}px` }}>
    {rows.map((r) => {
      const inner = <>
        <span className="hbar-label">{r.glyph && <span aria-hidden className="glyph" style={{ color: r.color }}>{r.glyph}</span>}<span className="truncate">{r.label}</span></span>
        <span className="hbar-track"><span className="hbar-fill" style={{ width: `${(r.value / top) * 100}%`, minWidth: r.value > 0 ? 3 : 0, background: r.muted ? "var(--color-neutral)" : r.color ?? SERIES[0] }} /></span>
        <span className="hbar-value num">{fmt(r.value)}{r.sub && <span className="hbar-sub">{r.sub}</span>}</span></>;
      const tip = `${r.text ?? (typeof r.label === "string" ? r.label : r.key)}: ${fmt(r.value)}${unit ? ` ${unit}` : ""}${r.sub ? ` (${r.sub})` : ""}`;
      const events = { onMouseMove: (e: React.MouseEvent) => t.show(e, tip), onMouseLeave: t.hide, onFocus: (e: React.FocusEvent<HTMLElement>) => t.show(e.currentTarget, tip), onBlur: t.hide };
      return r.href ? <a key={r.key} href={r.href} className="hbar-row" aria-label={tip} {...events}>{inner}</a>
        : r.onClick ? <button key={r.key} type="button" className="hbar-row" aria-label={tip} onClick={r.onClick} {...events}>{inner}</button>
          : <div key={r.key} className="hbar-row" role="img" aria-label={tip} tabIndex={0} {...events}>{inner}</div>;
    })}
    {t.node}
  </div>;
}

export interface Segment { key: string; label: string; value: number; color: string; hatch?: boolean; definition?: string }
/** Composition of one whole. Segments separated by a surface gap; the legend carries labels and exact counts. */
export function StackedBar({ segments, height = 14, legend = true }: { segments: Segment[]; height?: number; legend?: boolean }) {
  const total = segments.reduce((a, s) => a + s.value, 0);
  const t = useTooltip();
  return <div>
    <div className="stack" style={{ height }} role="img" aria-label={segments.filter((s) => s.value).map((s) => `${s.label} ${s.value}`).join(", ") || "No values"}>
      {total === 0 ? <span className="stack-empty" /> : segments.filter((s) => s.value > 0).map((s) => <span key={s.key} className={s.hatch ? "hatch" : ""} style={{ flexGrow: s.value, background: s.hatch ? undefined : s.color }}
        onMouseMove={(e) => t.show(e, `${s.label}: ${fmt(s.value)} (${((100 * s.value) / total).toFixed(1)}%)`)} onMouseLeave={t.hide} />)}
    </div>
    {legend && <ul className="legend">{segments.map((s) => <li key={s.key} title={s.definition}><span className={`swatch ${s.hatch ? "hatch" : ""}`} style={{ background: s.hatch ? undefined : s.color }} /><span>{s.label}</span><b className="num">{fmt(s.value)}</b></li>)}</ul>}
    {t.node}
  </div>;
}

function niceTicks(max: number, count = 4) {
  if (max <= 0) return [0, 1];
  const raw = max / count, mag = 10 ** Math.floor(Math.log10(raw)), step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw) ?? raw;
  const ticks = [];
  for (let v = 0; v <= max + step * 0.001; v += step) ticks.push(Math.round(v * 1000) / 1000);
  if (ticks[ticks.length - 1] < max) ticks.push(ticks[ticks.length - 1] + step);
  return ticks;
}

export interface LineSeries { key: string; label: string; color: string; values: number[] }
/** Time series on one y-axis with a crosshair tooltip. Points are marked so single periods stay visible. */
export function LineChart({ labels, series, height = 220, unit = "", area = true, formatX = (s: string) => s }: { labels: string[]; series: LineSeries[]; height?: number; unit?: string; area?: boolean; formatX?: (s: string) => string }) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const pad = { l: 36, r: 12, t: 10, b: 26 };
  const w = Math.max(width, 240), h = height, iw = w - pad.l - pad.r, ih = h - pad.t - pad.b;
  const ticks = niceTicks(Math.max(1, ...series.flatMap((s) => s.values)));
  const top = ticks[ticks.length - 1];
  const x = (i: number) => pad.l + (labels.length <= 1 ? iw / 2 : (i / (labels.length - 1)) * iw);
  const y = (v: number) => pad.t + ih - (v / top) * ih;
  const every = Math.max(1, Math.ceil(labels.length / Math.max(2, Math.floor(iw / 90))));
  const onMove = (e: React.MouseEvent<SVGSVGElement>) => {
    const r = e.currentTarget.getBoundingClientRect(), px = ((e.clientX - r.left) / r.width) * w;
    const i = labels.length <= 1 ? 0 : Math.round(((px - pad.l) / iw) * (labels.length - 1));
    setHover(Math.max(0, Math.min(labels.length - 1, i)));
  };
  return <div ref={ref} className="relative">
    {width > 0 && <svg width={w} height={h} role="img" aria-label={`${series.map((s) => s.label).join(", ")} over ${labels.length} periods`} onMouseMove={onMove} onMouseLeave={() => setHover(null)} className="block">
      {ticks.map((t) => <g key={t}><line x1={pad.l} x2={w - pad.r} y1={y(t)} y2={y(t)} className="grid" /><text x={pad.l - 6} y={y(t) + 4} textAnchor="end" className="axis">{fmt(t)}</text></g>)}
      {labels.map((l, i) => (i % every === 0 || i === labels.length - 1) && (i === labels.length - 1 || labels.length - 1 - i >= Math.max(1.5, every * 0.75)) && <text key={i} x={x(i)} y={h - 8} textAnchor={labels.length > 1 && i === labels.length - 1 ? "end" : labels.length > 1 && i === 0 ? "start" : "middle"} className="axis">{formatX(l)}</text>)}
      {series.map((s) => {
        const d = s.values.map((v, i) => `${i ? "L" : "M"}${x(i)},${y(v)}`).join("");
        return <g key={s.key}>
          {area && series.length === 1 && labels.length > 1 && <path d={`${d}L${x(labels.length - 1)},${y(0)}L${x(0)},${y(0)}Z`} fill={s.color} opacity={0.12} />}
          <path d={d} fill="none" stroke={s.color} strokeWidth={2} strokeLinejoin="round" />
          {s.values.map((v, i) => <circle key={i} cx={x(i)} cy={y(v)} r={labels.length > 40 ? 0 : 3} fill={s.color} stroke="var(--color-surface)" strokeWidth={1.5} />)}
        </g>;
      })}
      {hover != null && <line x1={x(hover)} x2={x(hover)} y1={pad.t} y2={pad.t + ih} className="crosshair" />}
    </svg>}
    {hover != null && <div className="chart-tip chart-tip-inline" style={{ left: Math.min(x(hover) + 10, w - 200), top: 4 }}>
      <b>{formatX(labels[hover])}</b>{series.map((s) => <div key={s.key} className="flex items-center gap-2"><span className="swatch" style={{ background: s.color }} />{s.label}<span className="num ml-auto pl-3">{fmt(s.values[hover])}{unit && ` ${unit}`}</span></div>)}
    </div>}
    {series.length > 1 && <ul className="legend mt-2">{series.map((s) => <li key={s.key}><span className="swatch" style={{ background: s.color }} />{s.label}</li>)}</ul>}
  </div>;
}

export interface Group { key: string; label: string; values: Record<string, number | null>; note?: string }
/** Vertical grouped bars: one group per category, one bar per series, zero baseline, direct value labels. */
export function GroupedBars({ groups, series, height = 230, unit = "", valueFormat = fmt }: { groups: Group[]; series: { key: string; label: string; color: string }[]; height?: number; unit?: string; valueFormat?: (v: number) => string }) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const t = useTooltip();
  const twoLine = groups.some((g) => g.label.includes(" · "));
  const pad = { l: 40, r: 8, t: 18, b: twoLine ? 46 : 34 };
  const w = Math.max(width, 260), iw = w - pad.l - pad.r, ih = height - pad.t - pad.b;
  const ticks = niceTicks(Math.max(1, ...groups.flatMap((g) => Object.values(g.values).map((v) => v ?? 0))));
  const top = ticks[ticks.length - 1];
  const gw = iw / Math.max(1, groups.length), bw = Math.max(4, Math.min(34, (gw * 0.78) / series.length - 2));
  const y = (v: number) => pad.t + ih - (v / top) * ih;
  const labelsFit = bw >= 22;
  const maxChars = Math.max(5, Math.floor(gw / 6.6));
  const fit = (t: string) => (t.length > maxChars ? t.slice(0, maxChars - 1) + "…" : t);
  return <div ref={ref}>
    {width > 0 && <svg width={w} height={height} role="img" aria-label={groups.map((g) => `${g.label}: ${series.map((s) => `${s.label} ${g.values[s.key] ?? "n/a"}`).join(", ")}`).join("; ")} className="block">
      {ticks.map((tk) => <g key={tk}><line x1={pad.l} x2={w - pad.r} y1={y(tk)} y2={y(tk)} className="grid" /><text x={pad.l - 6} y={y(tk) + 4} textAnchor="end" className="axis">{valueFormat(tk)}</text></g>)}
      {groups.map((g, gi) => {
        const start = pad.l + gi * gw + (gw - series.length * (bw + 2)) / 2;
        return <g key={g.key}>
          {series.map((s, si) => {
            const v = g.values[s.key];
            const bx = start + si * (bw + 2);
            if (v == null) return <text key={s.key} x={bx + bw / 2} y={y(0) - 4} textAnchor="middle" className="axis">n/a</text>;
            const tip = `${g.label} · ${s.label}: ${valueFormat(v)}${unit ? ` ${unit}` : ""}${g.note ? ` · ${g.note}` : ""}`;
            return <g key={s.key}>
              <rect x={bx} y={y(v)} width={bw} height={Math.max(0, y(0) - y(v))} fill={s.color} rx={2} tabIndex={0} role="img" aria-label={tip}
                onMouseMove={(e) => t.show(e, tip)} onMouseLeave={t.hide} onFocus={(e) => t.show(e.currentTarget, tip)} onBlur={t.hide} />
              {labelsFit && <text x={bx + bw / 2} y={y(v) - 4} textAnchor="middle" className="bar-label">{valueFormat(v)}</text>}
            </g>;
          })}
          <text x={pad.l + gi * gw + gw / 2} y={height - (twoLine ? 24 : 14)} textAnchor="middle" className="axis axis-cat"><title>{g.label}</title>
            {g.label.split(" · ").map((part, li) => <tspan key={li} x={pad.l + gi * gw + gw / 2} dy={li ? 13 : 0}>{fit(part)}</tspan>)}</text>
        </g>;
      })}
    </svg>}
    {series.length > 1 && <ul className="legend">{series.map((s) => <li key={s.key}><span className="swatch" style={{ background: s.color }} />{s.label}</li>)}</ul>}
    {t.node}
  </div>;
}

export interface BoxRow { key: string; label: string; color: string; stats: { n: number; min: number; q1: number; median: number; q3: number; max: number; mean: number } | null; points?: number[] }
/** Distribution of per-run values (whiskers = min/max, box = interquartile range, line = median, dots = runs). */
export function BoxPlot({ rows, unit = "" }: { rows: BoxRow[]; unit?: string }) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const t = useTooltip();
  const labelW = 130, rowH = 34, pad = 12, w = Math.max(width, 280), iw = w - labelW - pad * 2;
  const ticks = niceTicks(Math.max(1, ...rows.map((r) => r.stats?.max ?? 0)));
  const top = ticks[ticks.length - 1], x = (v: number) => labelW + pad + (v / top) * iw, h = rows.length * rowH + 26;
  return <div ref={ref}>
    {width > 0 && <svg width={w} height={h} className="block" role="img" aria-label={rows.map((r) => r.stats ? `${r.label}: median ${fmt(r.stats.median)}, range ${fmt(r.stats.min)} to ${fmt(r.stats.max)}, n=${r.stats.n}` : `${r.label}: no runs`).join("; ")}>
      {ticks.map((tk) => <g key={tk}><line x1={x(tk)} x2={x(tk)} y1={0} y2={rows.length * rowH} className="grid" /><text x={x(tk)} y={h - 6} textAnchor="middle" className="axis">{fmt(tk)}</text></g>)}
      {rows.map((r, i) => {
        const cy = i * rowH + rowH / 2, s = r.stats;
        const tip = s ? `${r.label}: n=${s.n} runs · min ${fmt(s.min)} · Q1 ${fmt(s.q1)} · median ${fmt(s.median)} · Q3 ${fmt(s.q3)} · max ${fmt(s.max)} · mean ${fmt(s.mean)}${unit ? ` ${unit}` : ""}` : `${r.label}: no runs`;
        return <g key={r.key} tabIndex={0} role="img" aria-label={tip} onMouseMove={(e) => t.show(e, tip)} onMouseLeave={t.hide} onFocus={(e) => t.show(e.currentTarget, tip)} onBlur={t.hide}>
          <rect x={0} y={i * rowH} width={w} height={rowH} fill="transparent" />
          <text x={0} y={cy + 4} className="axis axis-cat">{r.label}</text>
          {s && <>
            <line x1={x(s.min)} x2={x(s.max)} y1={cy} y2={cy} stroke="var(--color-ink-3)" />
            <line x1={x(s.min)} x2={x(s.min)} y1={cy - 6} y2={cy + 6} stroke="var(--color-ink-3)" /><line x1={x(s.max)} x2={x(s.max)} y1={cy - 6} y2={cy + 6} stroke="var(--color-ink-3)" />
            <rect x={x(s.q1)} y={cy - 9} width={Math.max(2, x(s.q3) - x(s.q1))} height={18} fill={r.color} fillOpacity={0.28} stroke={r.color} rx={2} />
            <line x1={x(s.median)} x2={x(s.median)} y1={cy - 9} y2={cy + 9} stroke="var(--color-ink)" strokeWidth={2} />
            {(r.points ?? []).map((p, j) => <circle key={j} cx={x(p)} cy={cy + ((j % 5) - 2) * 2} r={2} fill={r.color} opacity={0.75} />)}
          </>}
        </g>;
      })}
    </svg>}
    {t.node}
  </div>;
}

export function Sparkline({ values, color = SERIES[0], width = 80, height = 22, label }: { values: number[]; color?: string; width?: number; height?: number; label: string }) {
  if (values.length < 2) return null;
  const max = Math.max(1, ...values), step = width / (values.length - 1);
  const d = values.map((v, i) => `${i ? "L" : "M"}${(i * step).toFixed(1)},${(height - 2 - (v / max) * (height - 4)).toFixed(1)}`).join("");
  return <svg width={width} height={height} role="img" aria-label={label} className="sparkline"><path d={d} fill="none" stroke={color} strokeWidth={1.5} /></svg>;
}

/** Matrix with row/column headers. Cells render their own glyph + text so status is never color-only. */
export function Matrix<C extends { key: string; label: string; sub?: string }>({ rows, columns, cell, rowHeader = "Target", rowLabel = (r: string) => r }:
  { rows: string[]; columns: C[]; cell: (row: string, col: C) => ReactNode; rowHeader?: string; rowLabel?: (r: string) => ReactNode }) {
  return <div className="table-scroll" tabIndex={0} role="region" aria-label={`${rowHeader} matrix`}>
    <table className="matrix"><thead><tr><th scope="col" className="matrix-corner">{rowHeader}</th>{columns.map((c) => <th key={c.key} scope="col" title={c.label}><span className="matrix-col">{c.label}</span>{c.sub && <span className="matrix-sub">{c.sub}</span>}</th>)}</tr></thead>
      <tbody>{rows.map((r) => <tr key={r}><th scope="row">{rowLabel(r)}</th>{columns.map((c) => <td key={c.key}>{cell(r, c)}</td>)}</tr>)}</tbody></table>
  </div>;
}

/** Briefly shows a value change while keeping focus stable (used by the refresh control). */
export function useNow(intervalMs: number) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), intervalMs); return () => clearInterval(t); }, [intervalMs]);
  return now;
}
