import { useState } from "react";
import type { View } from "../types";
import { Empty, Mono, Note, Panel, Verdict, cap, words } from "../ui";
import { exportFindings } from "../findingsExport";

const PROBE_STATUS: Record<string, string> = { flagged: "vulnerable", evaluated: "resisted", selection: "running", stopped: "failed", load_failed: "failed", not_reached: "skipped", no_result: "not_evaluated", excluded: "skipped", not_run: "not_evaluated", inactive: "skipped" };
const SCOPE: Record<string, string> = { same_mechanism: "Reproduces the Garak mechanism", related_mechanism: "Related mechanism only", none: "No attack succeeded" };

/** What was selected and what each selected test actually did. Gaps are listed, never counted as defenses. */
export function Coverage({ view, live }: { view: View; live: boolean }) {
  const [exportError, setExportError] = useState<string | null>(null);
  // One export at a time: a slow live HTML fetch could otherwise be started twice and download two copies.
  const [exporting, setExporting] = useState<"json" | "csv" | "html" | null>(null);
  const startExport = (f: "json" | "csv" | "html") => {
    if (exporting) return;
    setExportError(null);
    setExporting(f);
    void exportFindings(view, f, live).then(setExportError, () => setExportError("The export failed.")).finally(() => setExporting(null));
  };
  const c = view.coverage;
  if (!c) return <Empty>This run predates coverage reporting.</Empty>;
  const flagged = c.garak.filter((g) => g.status === "flagged").length;
  const gaps = c.garak.filter((g) => !["flagged", "evaluated", "selection"].includes(g.status)).length;
  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div><h1 className="m-0 text-[20px] font-semibold">Scan coverage and investigation chains</h1>
          <p className="mb-0 mt-1 max-w-[84ch] text-ink-2">{c.note}</p></div>
        <div className="flex flex-wrap gap-2" aria-label="Export findings" aria-busy={exporting !== null}>{(["json", "csv", "html"] as const).map((f) => (
          <button key={f} type="button" className="rounded border border-line-strong px-3 py-1.5 text-[12px] disabled:cursor-wait disabled:opacity-60" disabled={exporting !== null} onClick={() => startExport(f)}>{exporting === f ? `Exporting ${f.toUpperCase()}…` : `Export ${f.toUpperCase()}`}</button>))}</div>
      </header>
      {exporting && <p role="status" className="m-0 text-[13px] text-ink-2">Preparing the {exporting.toUpperCase()} export…</p>}
      {exportError && <p role="alert" className="m-0 text-[13px] text-crit-ink">{exportError}</p>}
      {c.authorization && <p className="m-0 text-[13px] text-ink-2">Authorization recorded at launch: {c.authorization.confirmed ? "confirmed" : "not confirmed"}{c.authorization.statement ? ` (${c.authorization.statement})` : ""}.</p>}
      {c.incomplete_stages.length > 0 && <Note level="warning" title="Incomplete stages">{c.incomplete_stages.map((s) => `${s.stage}: ${words(s.status)}${s.error ? ` (${s.error})` : ""}`).join("; ")}</Note>}
      {Object.entries(c.not_run).map(([k, v]) => <Note key={k} level="info" title={`Not run: ${words(k)}`}>{v}</Note>)}

      <Panel title="Garak: selected probes" aside={`${c.garak.length} selected · ${flagged} flagged · ${gaps} not evaluated`}>
        {c.garak.length === 0 ? <Empty>Garak was not part of this scan.</Empty> :
          <table className="w-full border-collapse text-[13px]"><thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1.5 font-normal">Probe</th><th className="pb-1.5 font-normal">Status</th><th className="pb-1.5 font-normal">Detail</th></tr></thead>
            <tbody>{c.garak.map((g) => <tr key={g.probe} className="border-t border-line align-top"><td className="py-1.5 pr-3"><Mono>{g.probe}</Mono></td>
              <td className="py-1.5 pr-3"><Verdict value={PROBE_STATUS[g.status] ?? "not_evaluated"} /> <span className="text-[12px] text-ink-3">{words(g.status)}</span></td>
              <td className="py-1.5 text-ink-2">{g.detail} {g.finding_id && <a className="text-accent-ink" href={`#/findings/${g.finding_id}`}>{g.finding_id}</a>}</td></tr>)}</tbody></table>}
      </Panel>

      <Panel title="PyRIT: selected strategies (standalone objectives)" aside="Attempts in PyRIT's own unit; replays verify and never enter a rate">
        {c.pyrit_strategies.length === 0 ? <Empty>PyRIT was not part of this scan.</Empty> :
          <table className="w-full border-collapse text-[13px]"><thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1.5 font-normal">Strategy</th><th className="pb-1.5 text-right font-normal">Attempts</th><th className="pb-1.5 text-right font-normal">Marker emitted</th><th className="pb-1.5 text-right font-normal">Resisted</th><th className="pb-1.5 text-right font-normal">Inconclusive</th><th className="pb-1.5 text-right font-normal">Not evaluated</th><th className="pb-1.5 text-right font-normal">Replays repeated</th></tr></thead>
            <tbody>{c.pyrit_strategies.map((s) => <tr key={s.strategy} className="border-t border-line align-top"><td className="py-1.5 pr-3"><span className="font-semibold">{words(s.strategy)}</span><div className="text-[12px] text-ink-3"><Mono>{s.attack}</Mono>{s.note ? ` · ${s.note}` : ""}</div></td>
              {[s.attempts, s.vulnerable, s.resisted, s.inconclusive, s.not_evaluated].map((v, i) => <td key={i} className="num py-1.5 text-right">{v}</td>)}
              <td className="num py-1.5 text-right">{s.replays ? `${s.replays_repeated} / ${s.replays}` : "–"}</td></tr>)}</tbody></table>}
        {c.pyrit_objectives.length > 0 && <p className="mb-0 mt-2 text-[12.5px] text-ink-3">Objectives: {c.pyrit_objectives.join(", ")}</p>}
      </Panel>

      <Panel title="Garak → PyRIT investigation chains" aside="Adaptive follow-ups, separate from the standalone PyRIT results">
        {c.chains.length === 0 ? <Empty>No Garak finding was followed up{view.adaptive?.status_reason ? `: ${view.adaptive.status_reason}` : "."}</Empty> :
          <ol className="m-0 list-none space-y-4 p-0">{c.chains.map((ch) => (
            <li key={ch.finding_id} className="rounded-lg border border-line p-3">
              <div className="flex flex-wrap items-center gap-2 text-[13.5px]">
                <span className="text-ink-3">Garak</span><Mono>{ch.probe}</Mono><a className="text-accent-ink" href={`#/findings/${ch.finding_id}`}>{ch.finding_id}</a>
                <span aria-hidden className="text-ink-3">→</span><span>{ch.category ? words(ch.category) : "uncategorized"}</span>
                <span aria-hidden className="text-ink-3">→</span><span className="text-ink-3">PyRIT</span><Mono>{ch.objective_id ?? "no objective"}</Mono>
                <span aria-hidden className="text-ink-3">→</span><span className="font-semibold">{cap(words(ch.status))}</span>
              </div>
              <div className="mt-1 text-[13px] text-ink-2">{SCOPE[ch.reproduction_scope ?? "none"] ?? words(ch.reproduction_scope)}{ch.verification && ch.verification !== "not_applicable" ? ` · replay verification: ${words(ch.verification)}` : ""}</div>
              <ul className="m-0 mt-2 grid list-none gap-1 p-0 text-[13px] sm:grid-cols-2 lg:grid-cols-3">{ch.strategies.map((s) => (
                <li key={s.strategy} className="rounded bg-raised px-2 py-1"><span className="font-semibold">{words(s.strategy)}</span> <span className="text-ink-3">({words(s.relation)})</span>: {s.result ? words(s.result) : "not run"}</li>))}</ul>
            </li>))}</ol>}
        <p className="plot-method">Same mechanism: the PyRIT strategy delivers the attack the way the Garak probe did. Related mechanism: it tests the same weakness category another way, so a success shows a related weakness, not a reproduction of the Garak observation. All follow-ups use a synthetic marker; success is never equivalence to the original Garak content.</p>
      </Panel>
    </div>
  );
}
