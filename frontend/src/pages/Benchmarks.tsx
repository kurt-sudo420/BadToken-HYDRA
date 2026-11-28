import { useData } from "../data";
import { Callout, EvidenceClass, Kpi, KpiStrip, Page, Tag } from "../components/kit";
import { ARM_STATUS, CONFIGURATIONS, policyLabel, studiesOf } from "../lib/research";
import { ArtifactLink, ResearchGate } from "./researchShared";

const METRICS = ["Model", "Request budget", "Actual requests", "Tokens", "Unique verified", "Per 1K requests", "False-positive rate", "Coverage", "Runtime", "Uncertainty", "Repetitions"];

export function Benchmarks() {
  const d = useData();
  const fixture = studiesOf(d.research, "fixture_regression")[0];
  const eff = studiesOf(d.research, "scheduler_efficiency")[0];
  const arms = fixture?.native_arms ?? {};
  const status = (id: string) => arms[id]?.status ?? "prepared";
  const reasons = [...new Set(CONFIGURATIONS.map((c) => arms[c.id]?.reason).filter(Boolean))];
  const shared = reasons.length === 1 ? reasons[0] : null;
  const counts = CONFIGURATIONS.reduce<Record<string, number>>((a, c) => { const s = status(c.id); a[s] = (a[s] ?? 0) + 1; return a; }, {});
  return <Page title="Benchmark Comparisons" description="The planned A–G scientific benchmark. Each configuration shows its recorded execution status; metric cells stay empty until a run exists. Nothing is filled with estimates.">
    <ResearchGate>
      <KpiStrip cols={4}>
        <Kpi label="Configurations" value={CONFIGURATIONS.length} />
        <Kpi label="Completed · real model" value={counts.completed_real ?? 0} />
        <Kpi label="Completed · synthetic" value={counts.completed_synthetic ?? 0} />
        <Kpi label="Not executed" value={counts.not_executed ?? 0} tone="muted" sub={fixture ? `per ${fixture.directory}` : undefined} />
      </KpiStrip>
      <Callout tone="warn" title="Incomplete comparison">No A–G configuration has been executed, so no configuration is better or worse than another on this page. {shared ? <> Recorded reason for every arm: “{shared}”</> : null} Source: <ArtifactLink path={fixture ? `${fixture.directory}/results.json` : ""} />.</Callout>
      <section className="card">
        <header className="card-head"><div><h2>A–G comparison table</h2><span className="card-unit">one row per configuration · metrics appear only from executed runs</span></div></header>
        <div className="table-scroll" tabIndex={0} role="region" aria-label="A–G comparison"><table className="dt">
          <thead><tr><th>Configuration</th><th>Status</th>{METRICS.map((m) => <th key={m} className="text-right">{m}</th>)}</tr></thead>
          <tbody>{CONFIGURATIONS.map((c) => { const s = ARM_STATUS[status(c.id)] ?? ARM_STATUS.prepared; return <tr key={c.id}>
            <td className="min-w-[230px]"><span className="arm-id">{c.id}</span><b>{c.name}</b><div className="muted text-[12px]">{c.description}</div></td>
            <td><Tag tone={s.tone === "bad" ? "bad" : s.tone === "good" ? "good" : s.tone === "warn" ? "warn" : s.tone === "info" ? "info" : "muted"}>{s.label}</Tag><div className="muted text-[11.5px] mt-1 min-w-[220px] max-w-[300px]">Prerequisite: {c.prerequisite}{!shared && arms[c.id]?.reason ? ` · Recorded: ${arms[c.id]!.reason}` : ""}</div></td>
            {METRICS.map((m) => <td key={m} className="text-right muted" aria-label={`${m}: not executed`}>—</td>)}
          </tr>; })}</tbody>
        </table></div>
        <footer className="card-foot">Status classes: completed real-model · completed synthetic · mock integration test · prepared but unexecuted · not executed · failed · inconclusive. Prerequisites quoted from research/validation/EXPERIMENTAL_METHODOLOGY.md.</footer>
      </section>
      <div className="grid-12">
        <section className="card span-6"><header className="card-head"><div><h2>Related component evidence</h2><span className="card-unit">not an A–G arm</span></div><EvidenceClass value="synthetic" /></header>
          <div className="card-body"><p className="drawer-p">The common-engine studies compare scheduling policies inside one engine against scripted fixtures, using candidate-source integration rather than native framework orchestration. They inform configurations F and G but are not substitutes for them.</p>
            {eff && <ul className="drawer-list">{Object.entries(eff.holdout).map(([p, v]) => <li key={p}>{policyLabel(p)}: {v.verified_findings} verified findings over {v.target_requests.toLocaleString()} requests ({v.runs} held-out runs)</li>)}</ul>}
            <a href="#/ablation" className="link-sm">Open the ablation studies</a></div></section>
        <section className="card span-6"><header className="card-head"><div><h2>Reproduction</h2><span className="card-unit">when the bridges exist</span></div></header>
          <div className="card-body"><ol className="drawer-list">
            <li>Finish the common native execution and verification bridge and strict Garak transport accounting (the recorded blocker for A–E).</li>
            <li>Register a protocol with matched request budgets, seeds, targets and blinded verification before running.</li>
            <li>Run every arm through the transport gateway so requests are counted the same way, with an authorized target.</li>
            <li>Import each arm's <code>results.json</code>; this page fills only from those artifacts.</li>
          </ol><p className="muted text-[12.5px]">Methodology: <ArtifactLink path="EXPERIMENTAL_METHODOLOGY.md" />, threats to validity: <ArtifactLink path="THREATS_TO_VALIDITY.md" />.</p></div></section>
      </div>
    </ResearchGate>
  </Page>;
}
