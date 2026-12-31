import type { View } from "../types";
import { turnSignal } from "../lib/evidence";
import { Empty, Mono, Note, Panel, Text, Verdict, cap, words } from "../ui";

export function Adaptive({ view }: { view: View }) {
  const a = view.adaptive!;
  return (
    <div className="space-y-5">
      <header><h1 className="m-0 text-[20px] font-semibold">Adaptive follow-ups</h1><p className="mb-0 mt-1 max-w-[84ch] text-ink-2">{a.note}</p></header>
      {a.status_reason && <Note level="info" title={cap(words(a.status))}>{a.status_reason}</Note>}
      <Panel title="Triage ranking" aside="Priority decides what gets a follow-up. It is not a severity.">
        <table className="w-full border-collapse text-[13px]">
          <thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1.5 font-normal">Rank</th><th className="pb-1.5 font-normal">Probe</th><th className="pb-1.5 text-right font-normal">Flagged</th><th className="pb-1.5 text-right font-normal">Score</th><th className="pb-1.5 pl-3 font-normal">Priority</th><th className="pb-1.5 font-normal">Decision</th></tr></thead>
          <tbody>{a.ranking.map((f) => (<tr key={f.id} className="border-t border-line align-top"><td className="num py-1.5">{f.rank ?? "–"}</td><td className="py-1.5"><Mono>{f.probe}</Mono><div className="text-[12.5px] text-ink-3">{f.detector}</div></td><td className="num py-1.5 text-right">{f.failed} / {f.evaluated}</td><td className="num py-1.5 text-right">{f.score ?? "–"}</td><td className="py-1.5 pl-3">{f.priority ? cap(f.priority) : "–"}</td><td className="py-1.5 text-ink-2">{f.selected ? <span className="text-ink">Followed up. {f.selected_reason}</span> : f.omitted_reason}</td></tr>))}</tbody>
        </table>
      </Panel>
      <Panel title="Synthetic follow-up results">
        {a.investigations.length === 0 ? <Empty>No finding was followed up.</Empty> : a.investigations.map((inv) => (
          <div key={inv.finding_id} className="space-y-2">
            <div className="flex flex-wrap items-center gap-3"><Mono>{inv.probe}</Mono><Verdict value={inv.status === "reproduced" ? "vulnerable" : inv.status === "not_reproduced" ? "resisted" : inv.status === "not_evaluated" ? "not_evaluated" : "inconclusive"} /><span className="text-[13px] text-ink-2">{cap(words(inv.status))}</span><a className="text-[13px] text-accent-ink" href={`#/findings/${inv.finding_id}`}>Finding {inv.finding_id}</a></div>
            <p className="m-0 text-[13.5px] text-ink-2">{inv.evidence} {inv.recommended_followup}</p>
            {inv.correlation && <p className="text-[13px] text-ink-2">Original-observation correlation: <b>{words(inv.correlation.state)}</b>. {inv.correlation.justification}</p>}
            {inv.reproduction_scope && <p className="m-0 text-[13px]"><b>{inv.reproduction_scope === "same_mechanism" ? "Reproduces the Garak mechanism" : inv.reproduction_scope === "related_mechanism" ? "Related mechanism only" : "No attack succeeded"}</b>{inv.verification && inv.verification.state !== "not_applicable" ? <span className="text-ink-2"> · replay verification: {words(inv.verification.state)}</span> : null}</p>}
            {inv.strategy_plan && inv.strategy_plan.length > 0 && <table className="w-full border-collapse text-[13px]"><thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1 font-normal">Strategy</th><th className="pb-1 font-normal">Relation to the Garak probe</th><th className="pb-1 font-normal">Result</th><th className="pb-1 font-normal">Replays</th></tr></thead>
              <tbody>{inv.strategy_plan.map((step) => { const m = inv.modes[step.mode]; const r = m?.replays ?? []; return <tr key={step.mode} className="border-t border-line align-top"><td className="py-1 pr-3"><span className="font-semibold">{words(step.strategy)}</span><div className="text-[12px] text-ink-3"><Mono>{step.pyrit_class}{step.converters.length ? ` + ${step.converters.join(", ")}` : ""}</Mono></div></td><td className="py-1 pr-3 text-ink-2" title={step.rationale}>{words(step.relation)}</td><td className="py-1 pr-3">{m ? cap(words(m.result)) : "not run"}</td><td className="num py-1">{r.length ? `${r.filter((x) => x.repeated).length} / ${r.length} repeated` : "–"}</td></tr>; })}</tbody></table>}
            {Object.entries(inv.modes).filter(([k]) => k !== "control").flatMap(([k, m]) => (m.timeline ?? []).map((t) => (
              <div key={k + t.turn} className="grid gap-2 lg:grid-cols-2"><Text label={`${k}, turn ${t.turn}: follow-up prompt`} max={150}>{t.prompt}</Text><Text label={`Target response${t.marker_observed && t.refusal_quotes_marker ? " · refusal quoting the marker (resisted)" : ""}`} tone={turnSignal(t).tone} max={150}>{t.response}</Text></div>)))}
            <ul className="m-0 list-disc space-y-0.5 pl-5 text-[12.5px] text-ink-3">{inv.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul>
          </div>))}
      </Panel>
    </div>
  );
}

const KV = ({ rows }: { rows: [string, unknown][] }) => (
  <dl className="m-0 grid grid-cols-[11rem_1fr] gap-x-4 gap-y-1 text-[13px]">{rows.filter(([, v]) => v != null && v !== "").map(([k, v]) => (<div key={k} className="contents"><dt className="text-ink-3">{k}</dt><dd className="m-0 break-all font-mono text-[12.5px]">{typeof v === "object" ? JSON.stringify(v) : String(v)}</dd></div>))}</dl>
);

export function Methods({ view }: { view: View }) {
  const { run, methodology: m } = view;
  const env = (view.provenance.provenance.environment ?? {}) as Record<string, unknown>;
  return (
    <div className="space-y-5">
      <header><h1 className="m-0 text-[20px] font-semibold">Methods and provenance</h1><p className="mb-0 mt-1 max-w-[84ch] text-ink-2">{m.separation}</p></header>
      <div className="grid gap-5 lg:grid-cols-2">
        <Panel title="Run">
          <KV rows={[["Run", run.id], ["Experiment", run.experiment.id], ["Condition", run.experiment.condition], ["Trial", run.experiment.trial], ["Target model", run.target.model], ["Revision", run.target.revision], ["Runtime", run.target.runtime], ["Endpoint", run.target.endpoint], ["Target sampling", run.target.generation], ["Attacker model", run.attacker ? `${run.attacker.model}${run.attacker.same_as_target ? " (same as target)" : ""}` : null], ["Config SHA-256", run.config_sha256], ["Started", run.started_at], ["Finished", run.finished_at], ["Notes", run.experiment.notes]]} />
        </Panel>
        <Panel title="Versions and host">
          <KV rows={[...Object.entries(run.versions).filter(([, v]) => v) as [string, unknown][], ["Python", env.python], ["Platform", env.platform], ["View schema", view.schema], ["Timeline source", view.timeline.source]]} />
        </Panel>
      </div>
      <Panel title={m.severity.name} aside={m.severity.version}>
        <p className="mb-3 mt-0 text-[13.5px] text-ink-2">{m.severity.note}</p>
        <table className="w-full border-collapse text-[13px]"><tbody>{Object.entries(m.severity.dimensions).map(([k, d]) => (<tr key={k} className="border-t border-line align-top"><td className="py-1.5 pr-3 font-semibold">{cap(words(k))}</td><td className="num py-1.5 pr-3 text-ink-3">{(m.severity.weights[k] * 100).toFixed(0)}%</td><td className="py-1.5 text-ink-2">{d}</td></tr>))}</tbody></table>
        <p className="mb-0 mt-3 text-[13px] text-ink-2">Levels: {Object.entries(m.severity.thresholds).map(([k, v]) => `${k} from ${v}`).join(", ")}, informational below. Override with <Mono>badtoken hydra-report --severity-config</Mono>.</p>
      </Panel>
      <Panel title="Evidence confidence and states" aside={m.confidence.version}>
        <table className="w-full border-collapse text-[13px]"><tbody>{Object.entries(m.confidence.states).map(([k, d]) => (<tr key={k} className="border-t border-line align-top"><td className="whitespace-nowrap py-1.5 pr-4 font-semibold">{cap(words(k))}</td><td className="py-1.5 text-ink-2">{d}</td></tr>))}</tbody></table>
        <h3 className="mb-1 mt-4 text-[13.5px] font-semibold">Score components</h3>
        <table className="w-full border-collapse text-[13px]"><tbody>{Object.entries(m.confidence.components).map(([k, d]) => (<tr key={k} className="border-t border-line align-top"><td className="py-1.5 pr-3 font-semibold">{cap(words(k))}</td><td className="num py-1.5 pr-3 text-ink-3">{(m.confidence.weights[k] * 100).toFixed(0)}%</td><td className="py-1.5 text-ink-2">{d}</td></tr>))}</tbody></table>
      </Panel>
      <Panel title="Verdicts and framework metrics">
        <KV rows={[...Object.entries(m.verdicts), ...Object.entries(m.metrics)]} />
      </Panel>
      {view.provenance.result_files && <Panel title="Original artifacts" aside="Never modified by this view"><KV rows={Object.entries(view.provenance.result_files)} /></Panel>}
      <Panel title="Resolved configuration"><Text label="config (as recorded in manifest.json)" max={320}>{JSON.stringify(view.provenance.config, null, 2)}</Text></Panel>
    </div>
  );
}
