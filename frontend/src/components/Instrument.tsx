import type { ReactNode } from "react";
import type { CI, View } from "../types";
import { pct, Verdict } from "../ui";

/** Three independent evaluation paths converging on one evidence record. */
export function HydraMark() {
  return <svg viewBox="0 0 48 48" fill="none" aria-hidden="true" className="hydra-mark">
    <path d="M9 8v10l15 10 15-10V8M24 5v23m0 0v14M9 8l6 4M39 8l-6 4" stroke="currentColor" strokeWidth="2.5" strokeLinejoin="miter" />
    <path d="M9 27v8l15 9 15-9v-8" stroke="currentColor" strokeOpacity=".4" strokeWidth="1.5" />
    <path d="m19 25 5-3 5 3v6l-5 3-5-3z" fill="currentColor" />
  </svg>;
}

export function SectionTitle({ number, title, aside }: { number: string; title: string; aside?: ReactNode }) {
  return <header className="section-title"><div><span className="eyebrow">{number}</span><h2>{title}</h2></div>{aside && <div className="section-aside">{aside}</div>}</header>;
}

export function RunPath({ view }: { view: View }) {
  return <div className="run-path" aria-label="Evaluation stages">{view.stages.map((s, i) => <div key={`${s.name}-${i}`} className="run-path-step">
    <span className="path-index">{String(i + 1).padStart(2, "0")}</span><div><strong>{s.name}</strong><Verdict value={s.status} /></div>
  </div>)}</div>;
}

/** Every row retains its own denominator. No averaging or cross-detector summation. */
export function FamilyPlot({ rows, label, tone = "cyan", caption = "95% Wilson intervals · framework-specific evaluations", countLabel = "evaluated" }: { rows: { name: string; numerator: number; denominator: number; ci: CI; href?: string; note?: string; muted?: boolean }[]; label: string; tone?: "cyan" | "violet"; caption?: string; countLabel?: string }) {
  return <figure className={`family-plot ${tone}`} aria-label={label}>
    <div className="plot-axis" aria-hidden="true"><span>0</span><span>50</span><span>100%</span></div>
    {rows.length === 0 ? <p className="empty-state">No evaluated families in this run.</p> : rows.map((r, i) => {
      const value = r.denominator ? r.numerator / r.denominator : null;
      const description = `${r.name}: ${r.numerator} / ${r.denominator}, ${pct(value, 1)}${r.ci ? `; 95% CI ${pct(r.ci[0], 1)} to ${pct(r.ci[1], 1)}` : ""}`;
      return <div className={`plot-row ${r.muted ? "plot-muted" : ""}`} key={`${r.name}-${i}`}>
        <div className="plot-label">{r.href ? <a href={r.href}>{r.name}</a> : <span>{r.name}</span>}<span className="plot-value">{pct(value, 1)}</span></div>
        <div className="plot-track" role="img" aria-label={description} title={description}>
          {value != null && <span className="plot-fill" style={{ width: `${value * 100}%` }} />}
          {r.denominator > 0 && r.ci && <span className="plot-ci" style={{ left: `${r.ci[0] * 100}%`, width: `${(r.ci[1] - r.ci[0]) * 100}%` }} />}
        </div>
        <div className="plot-caption"><span>{r.numerator} / {r.denominator} {countLabel}{r.note && ` · ${r.note}`}</span><span>{r.ci && r.denominator > 0 ? `CI ${pct(r.ci[0])}–${pct(r.ci[1])}` : "No interval"}</span></div>
      </div>;
    })}
    <figcaption>{caption}</figcaption>
  </figure>;
}

export function PageHeader({ number, title, children }: { number: string; title: string; children?: ReactNode }) {
  return <header className="page-header"><div className="eyebrow">HYDRA / {number}</div><h1>{title}</h1>{children && <p>{children}</p>}</header>;
}
