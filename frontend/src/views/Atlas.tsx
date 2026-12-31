import { useState } from "react";
import type { AtlasCell, View } from "../types";
import { Mono, Panel, Severity, Tip, cap } from "../ui";

const LABEL: Record<string, string> = { observed: "Observed", flagged: "Flagged, not confirmed", resisted: "Tested, not observed", not_evaluated: "Attempted, nothing evaluated", not_tested: "Not tested" };
const ICON: Record<string, string> = { observed: "▲", flagged: "?", resisted: "✓", not_evaluated: "–", not_tested: "" };
const COVER: Record<string, string> = { observed: "bg-crit text-white border-crit", flagged: "bg-warn text-[#2b1e00] border-warn", resisted: "bg-good/25 text-ink border-good", not_evaluated: "bg-transparent text-ink-2 border-line-strong border-dashed", not_tested: "bg-transparent text-ink-3 border-line" };
function sevClass(cell: AtlasCell) {
  if (cell.status === "not_tested") return COVER.not_tested;
  if (cell.status === "not_evaluated") return COVER.not_evaluated;
  const s = cell.max_severity_score;
  if (s == null) return "bg-raised text-ink-2 border-line-strong";
  return s >= 90 ? "bg-[#8f1d1d] text-white border-[#8f1d1d]" : s >= 70 ? "bg-serious text-[#2a1206] border-serious" : s >= 40 ? "bg-warn text-[#2b1e00] border-warn" : s >= 20 ? "bg-low text-[#1f2400] border-low" : "bg-info text-[#0d1620] border-info";
}

export function Atlas({ view }: { view: View }) {
  const a = view.atlas;
  const [mode, setMode] = useState<"coverage" | "severity">("coverage");
  const [all, setAll] = useState(false);
  const [status, setStatus] = useState("all");
  const [selected, setSelected] = useState<string | null>(a.techniques[0]?.parent ?? a.techniques[0]?.id ?? null);
  const columns = a.matrix.filter((t) => all || t.exercised > 0 || t.techniques.some((c) => c.status === "not_evaluated")).map((t) => ({ ...t, techniques: t.techniques.filter((c) => (all || c.status !== "not_tested") && (status === "all" || c.status === status)) })).filter((t) => t.techniques.length > 0);
  const detail = a.techniques.filter((t) => t.id === selected || t.parent === selected);
  const name = a.matrix.flatMap((t) => t.techniques).find((c) => c.id === selected)?.name;
  return (
    <div className="space-y-5">
      <header><h1 className="m-0 text-[20px] font-semibold">MITRE ATLAS coverage</h1>
        <p className="mb-0 mt-1 max-w-[84ch] text-ink-2">{a.note} IDs and names are copied from ATLAS {a.version}; mappings and their justifications are HYDRA's.</p></header>
      <div className="metric-strip">
        {[["Techniques exercised", `${a.summary.top_level_exercised}`, ` / ${a.summary.top_level_total}`, "Top-level ATLAS techniques that at least one probe or case maps to. Not a security score."],
          ["Observed", `${a.summary.observed}`, "", "Techniques (including sub-techniques) with a confirmed or automatically detected finding."],
          ["Flagged, not confirmed", `${a.summary.flagged}`, "", "Techniques whose only findings are candidates or need review."],
          ["Tested, not observed", `${a.summary.resisted}`, "", "Techniques that tests exercised without producing a finding. This is not proof of resistance."],
          ["Attempted, nothing evaluated", `${a.summary.not_evaluated ?? 0}`, "", "Techniques whose tests ran but produced no evaluated output (every attempt errored). Not counted as exercised."]].map(([k, v, d, tip]) => (
          <div key={k} className="rounded-md border border-line bg-surface px-3 py-2"><div className="text-[13px] text-ink-2"><Tip text={tip}>{k}</Tip></div><div className="num mt-1 text-[24px] font-semibold leading-none">{v}<span className="text-[15px] font-normal text-ink-3">{d}</span></div></div>))}
      </div>
      <Panel title="Technique matrix" aside={
        <span className="flex flex-wrap items-center gap-3">
          <label>Status <select value={status} onChange={(e) => { setStatus(e.target.value); if (e.target.value === "not_tested") setAll(true); }} className="border border-line bg-bg px-2"><option value="all">All states</option>{Object.entries(LABEL).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select></label>
          <span role="group" aria-label="Matrix view" className="inline-flex overflow-hidden rounded border border-line-strong">{(["coverage", "severity"] as const).map((m) => <button key={m} aria-pressed={mode === m} onClick={() => setMode(m)} className={`border-0 px-2.5 py-0.5 text-[12.5px] ${mode === m ? "bg-raised text-ink" : "bg-transparent text-ink-2"}`}>{cap(m)} view</button>)}</span>
          <label className="inline-flex items-center gap-1.5"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />Include untested techniques</label></span>}>
        {columns.length === 0 && <p className="empty-state">No techniques match the selected scope and status.</p>}
        <div className="overflow-x-auto pb-2" tabIndex={0} role="region" aria-label="ATLAS technique matrix"><div className="grid grid-flow-col auto-cols-[minmax(168px,1fr)] gap-3" style={{ minWidth: columns.length * 180 }}>
          {columns.map((tactic) => (
            <div key={tactic.id} className="min-w-0">
              <div className="mb-1.5 border-b border-line-strong pb-1"><div className="text-[13px] font-semibold leading-tight">{tactic.name}</div><div className="num text-[12px] text-ink-3">{tactic.exercised} exercised · {tactic.techniques.length} shown</div></div>
              <div className="space-y-1">{tactic.techniques.map((c) => (
                <button key={c.id} data-status={c.status} data-mode={mode} data-severity={c.max_severity_score == null ? "none" : c.max_severity_score >= 90 ? "critical" : "rated"} onClick={() => setSelected(c.id)} aria-pressed={selected === c.id} title={`${c.id} ${c.name}: ${LABEL[c.status]}`}
                  className={`matrix-cell block w-full rounded border px-1.5 py-1 text-left text-[12px] leading-tight ${mode === "coverage" ? COVER[c.status] : sevClass(c)} ${selected === c.id ? "ring-2 ring-accent" : ""}`}>
                  <span className="matrix-cell-code">{c.id}</span><span aria-hidden className="mr-1 font-bold">{ICON[c.status]}</span>{c.name}</button>))}</div>
            </div>))}
        </div></div>
        <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[12.5px] text-ink-2">
          {mode === "coverage" ? Object.keys(LABEL).map((k) => <span key={k} className="inline-flex items-center gap-1.5"><span className={`inline-block h-3 w-3 rounded-sm border ${COVER[k]}`} />{ICON[k]} {LABEL[k]}</span>)
            : <span>Color: highest HSSS among observed findings mapped to the technique. Gray: tested, no severity. Outline: not tested.</span>}
        </div>
      </Panel>
      <Panel title={selected ? `${selected} ${name ?? ""}` : "Technique"} aside={selected && <a className="text-accent-ink" href={`https://atlas.mitre.org/techniques/${selected}`} target="_blank" rel="noreferrer noopener">Official definition</a>}>
        {detail.length === 0 ? <p className="m-0 text-[13.5px] text-ink-3">Nothing in this run maps to this technique. It was not tested.</p> : (
          <table className="w-full border-collapse text-[13px]">
            <thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1.5 font-normal">Technique</th><th className="pb-1.5 font-normal">Status</th><th className="pb-1.5 font-normal">Highest severity</th><th className="pb-1.5 font-normal">Tests mapped</th><th className="pb-1.5 font-normal">Findings</th></tr></thead>
            <tbody>{detail.map((t) => (<tr key={t.id} className="border-t border-line align-top"><td className="py-1.5 pr-3"><a className="text-accent-ink" href={t.url} target="_blank" rel="noreferrer noopener"><Mono>{t.id}</Mono></a><div>{t.parent_name ? `${t.parent_name}: ` : ""}{t.name}</div></td><td className="py-1.5 pr-3">{ICON[t.status]} {LABEL[t.status]}</td><td className="py-1.5 pr-3">{t.max_severity ? <Severity level={t.max_severity} score={t.max_severity_score} /> : <span className="text-ink-3">none</span>}</td><td className="py-1.5 pr-3 text-ink-2">{t.tests.map((x) => <div key={x}><Mono>{x}</Mono></div>)}</td><td className="py-1.5">{t.finding_ids.length ? t.finding_ids.map((id) => <div key={id}><a className="text-accent-ink" href={`#/findings/${id}`}>{id}</a></div>) : <span className="text-ink-3">none</span>}</td></tr>))}</tbody>
          </table>)}
      </Panel>
      <p className="m-0 text-[12.5px] text-ink-3">Source: {a.source}, retrieved {a.retrieved}. {a.data_note}</p>
    </div>
  );
}
