import { useData } from "../data";
import { BoxPlot, ChartPanel, GroupedBars, HBars, SERIES } from "../components/charts";
import { Callout, EvidenceClass, Kpi, KpiStrip, Page, Tag } from "../components/kit";
import { boxStats, CONFIGURATIONS, familyLabel, policyColor, policyLabel, studiesOf } from "../lib/research";
import { ArtifactLink, ResearchGate } from "./researchShared";

const VERDICTS = [
  { key: "KEEP", meaning: "Evidence supports the current design under the stated scope." },
  { key: "IMPROVE", meaning: "The direction holds but a measured weakness needs work." },
  { key: "PIVOT", meaning: "Evidence contradicts the approach; change direction." },
  { key: "INCONCLUSIVE", meaning: "Insufficient evidence to decide either way." },
];

/** Markdown from a research document shown as plain text: link targets and emphasis markers removed, never parsed as HTML. */
export const plainMarkdown = (s: string) => s.replace(/\[([^\]]+)\]\([^)]*\)/g, "$1").replace(/[*_`]{1,3}([^*_`]+)[*_`]{1,3}/g, "$1");

export function ResearchDashboard() {
  const d = useData();
  const eff = studiesOf(d.research, "scheduler_efficiency", d.imported).find((s) => !s.imported) ?? studiesOf(d.research, "scheduler_efficiency", d.imported)[0];
  const share = studiesOf(d.research, "sharing_ablation", d.imported).find((s) => !s.imported) ?? studiesOf(d.research, "sharing_ablation", d.imported)[0];
  const fixture = studiesOf(d.research, "fixture_regression")[0];
  const studies = [...(d.research?.studies ?? []), ...d.imported];
  const verdict = d.research?.verdict?.value ?? (fixture?.verdict && ["KEEP", "IMPROVE", "PIVOT", "INCONCLUSIVE"].includes(fixture.verdict) ? fixture.verdict : null);
  const totals = d.research?.totals;
  const rowsVerified = studies.reduce((a, s) => a + (s.totals?.verified_findings ?? 0), 0);
  const configs = new Set(studies.flatMap((s) => (s.rows ?? []).map((r) => `${s.id}:${r.policy}:${r.family}:${r.split ?? ""}:${r.share_evidence ?? ""}`))).size;
  const realModel = studies.filter((s) => s.evidence_class === "real_model").length;
  const holdRows = (eff?.rows ?? []).filter((r) => r.split === "holdout");
  const policies = eff ? Object.keys(eff.holdout) : [];
  const dupComparisons = share?.comparisons ?? [];
  const best = dupComparisons.filter((c) => c.relative_change != null && c.difference > 0).sort((a, b) => b.difference - a.difference)[0];
  const tests = d.research?.tests ?? [];
  const latestTest = tests.find((t) => t.file.includes("common-engine")) ?? tests[tests.length - 1];
  const arms = fixture ? Object.values(fixture.native_arms) : [];
  const ab = (fixture?.ablation ?? {}) as { without_deduplication?: { confirmed_observations?: number }; with_deduplication?: { confirmed_identities?: number } };
  const dedup = ab.without_deduplication?.confirmed_observations != null && ab.with_deduplication?.confirmed_identities != null ? { before: ab.without_deduplication.confirmed_observations, after: ab.with_deduplication.confirmed_identities } : null;

  const supported = [
    best && `Evidence sharing raised unique verified findings from ${best.unshared.verified_findings} to ${best.shared.verified_findings} (+${Math.round((best.relative_change ?? 0) * 100)}%) at an identical ${best.shared.target_requests}-request budget (${familyLabel(best.family)}, ${policyLabel(best.policy)}); matched non-duplicate controls were unchanged.`,
    fixture?.budget_regression && `The proposed transport enforces an attacker cap of ${fixture.budget_regression.permitted_attacker_requests} where the preserved baseline admitted ${fixture.budget_regression.baseline.attacker} of ${fixture.budget_regression.offered_attacker_requests} offered requests.`,
    dedup && `Deduplication: ${dedup.before} confirmed observations of one identity count as ${dedup.after} finding${dedup.after === 1 ? "" : "s"}; ${fixture!.verification_cases.matching} of ${fixture!.verification_cases.total} verifier fixtures match their expected decision.`,
  ].filter(Boolean) as string[];
  const unproven = [
    eff && !eff.selected_beats_strongest && `Adaptive superiority: the development-selected ${policyLabel(eff.selected_policy ?? "")} policy found ${eff.holdout[eff.selected_policy ?? ""]?.verified_findings} held-out findings versus ${eff.holdout[eff.strongest_policy].verified_findings} for ${policyLabel(eff.strongest_policy)} at the same budget.`,
    arms.length && `Full A–G comparison: ${arms.filter((a) => a.status === "not_executed").length} of ${arms.length} configurations are not executed.`,
    realModel === 0 && "Real-model effectiveness: every study ran against local synthetic fixtures; no authorized real model has been evaluated with the common engine.",
    "Statistical generalization: the protocols specify descriptive fixture effects only; no intervals or significance tests are reported.",
  ].filter(Boolean) as string[];

  return <Page title="Research Dashboard" description="The scientific state of HYDRA: what the committed research artifacts show, what they do not, and how to reproduce them. Every value is read from a schema-validated artifact.">
    <ResearchGate>
      <KpiStrip cols={4}>
        <Kpi label="Studies" value={studies.length} sub={`${studies.filter((s) => s.imported).length} imported`} />
        <Kpi label="Experimental runs" value={totals?.runs.toLocaleString() ?? "—"} sub="sum of recorded trial rows" definition="Rows in each study's rows.json. Every run is a local synthetic fixture run." />
        <Kpi label="Target requests" value={totals?.target_requests.toLocaleString() ?? "—"} sub="actual upstream HTTP requests" definition="Sum of target_requests over recorded trial rows: reserved upstream HTTP attempts including retries, counted by the transport gateway." />
        <Kpi label="Real models evaluated" value={realModel} tone={realModel ? undefined : "muted"} sub={realModel ? undefined : "synthetic fixtures only"} />
        <Kpi label="Experimental configurations" value={configs} sub="policy × family × split/arm" />
        <Kpi label="Verified findings (synthetic)" value={rowsVerified.toLocaleString()} sub="summed over trial rows" definition="Synthetic fixture findings verified by control, attack and replay. They measure the engine, not any model." />
        <Kpi label="Test suite" value={latestTest ? latestTest.tests : "—"} sub={latestTest ? `${latestTest.status.toUpperCase()}${latestTest.skipped != null ? ` · ${latestTest.skipped} skipped` : ""} · ${latestTest.file.split("/").pop()}` : "no log"} />
        <Kpi label="Scientific verdict" value={verdict ?? "—"} tone="violet" sub={d.research?.verdict?.source} />
      </KpiStrip>

      <section className="card verdict-card" aria-labelledby="verdict-title">
        <header className="card-head"><div><h2 id="verdict-title">Scientific verdict</h2><span className="card-unit">from {d.research?.verdict?.source ?? "study results"}</span></div><EvidenceClass value="synthetic" /></header>
        <div className="card-body">
          <div className="verdict-scale" role="list">{VERDICTS.map((v) => <div key={v.key} role="listitem" className={`verdict-step ${verdict === v.key ? "is-current" : ""}`} aria-current={verdict === v.key ? "true" : undefined}><b>{v.key}</b><span>{v.meaning}</span></div>)}</div>
          {d.research?.verdict?.statement && <p className="verdict-statement">{plainMarkdown(d.research.verdict.statement)}</p>}
          <div className="grid-2">
            <div><h3 className="drawer-h">Supported, within synthetic scope</h3><ul className="claim-list claim-yes">{supported.map((s) => <li key={s}>{s}</li>)}</ul></div>
            <div><h3 className="drawer-h">Not established</h3><ul className="claim-list claim-no">{unproven.map((s) => <li key={s}>{s}</li>)}</ul></div>
          </div>
        </div>
      </section>

      <div className="grid-12">
        {share && <ChartPanel className="span-6" title="Verified findings under matched budgets" unit={`evidence sharing off vs on · ${share.comparisons[0]?.shared.target_requests} requests per arm`}
          table={{ columns: ["Family", "Policy", "Without sharing", "With sharing", "Requests per arm", "Difference"], rows: share.comparisons.map((c) => [familyLabel(c.family), policyLabel(c.policy), c.unshared.verified_findings, c.shared.verified_findings, c.shared.target_requests, c.difference]) }}
          footer={<>Source <ArtifactLink path={`${share.directory}/results.json`} />. Fixed-policy duplicate cluster improves from zero, so a relative change is undefined.</>}>
          <GroupedBars groups={share.comparisons.map((c) => ({ key: `${c.family}-${c.policy}`, label: `${familyLabel(c.family)} · ${c.policy}`, values: { off: c.unshared.verified_findings, on: c.shared.verified_findings } }))}
            series={[{ key: "off", label: "Without sharing", color: SERIES[1] }, { key: "on", label: "With sharing", color: SERIES[0] }]} />
        </ChartPanel>}
        {eff && <ChartPanel className="span-6" title="Scheduling policies: development vs held-out" unit="verified findings · equal requests within each split"
          table={{ columns: ["Policy", "Development", "Held-out", "Dev requests", "Held-out requests"], rows: policies.map((p) => [policyLabel(p), eff.development?.[p]?.verified_findings ?? null, eff.holdout[p].verified_findings, eff.development?.[p]?.target_requests ?? null, eff.holdout[p].target_requests]) }}
          footer={<>Selection was frozen on development ({policyLabel(eff.selected_policy ?? "")}); held-out reversed the ordering. Source <ArtifactLink path={`${eff.directory}/results.json`} />.</>}>
          <GroupedBars groups={policies.map((p) => ({ key: p, label: policyLabel(p), values: { dev: eff.development?.[p]?.verified_findings ?? null, hold: eff.holdout[p].verified_findings } }))}
            series={[{ key: "dev", label: `Development (${eff.development?.[policies[0]]?.runs ?? "?"} runs each)`, color: SERIES[2] }, { key: "hold", label: `Held-out (${eff.holdout[policies[0]]?.runs} runs each)`, color: SERIES[0] }]} />
        </ChartPanel>}
        {eff && holdRows.length > 0 && <ChartPanel className="span-6" title="Per-run distribution, held-out" unit={`verified findings per run (${holdRows[0]?.target_requests ?? "?"} requests each)`}
          summary="Box plots of verified findings per held-out run for each policy"
          table={{ columns: ["Policy", "Runs", "Min", "Median", "Max", "Mean"], rows: policies.map((p) => { const s = boxStats(holdRows.filter((r) => r.policy === p).map((r) => r.verified_findings)); return [policyLabel(p), s?.n ?? 0, s?.min ?? null, s?.median ?? null, s?.max ?? null, s ? Math.round(s.mean * 100) / 100 : null]; }) }}
          footer="Descriptive only. Fixture families are deterministic and not independent samples of models, so no confidence intervals are drawn.">
          <BoxPlot unit="findings" rows={policies.map((p) => { const v = holdRows.filter((r) => r.policy === p).map((r) => r.verified_findings); return { key: p, label: policyLabel(p), color: policyColor(p), stats: boxStats(v), points: v }; })} />
        </ChartPanel>}
        {eff && holdRows.length > 0 && (() => {
          const per = policies.map((p) => { const r = holdRows.filter((x) => x.policy === p); return { p, dup: r.reduce((a, x) => a + (x.duplicate_candidates_skipped ?? 0) + (x.confirmed_identity_candidates_skipped ?? 0), 0), secs: r.reduce((a, x) => a + (x.elapsed_seconds ?? 0), 0), tested: r.reduce((a, x) => a + (x.unique_tested ?? 0), 0) }; });
          const same = new Set(per.map((x) => x.dup)).size === 1;
          return <ChartPanel className="span-6" title="Duplicate suppression and overhead" unit="held-out totals per policy · elapsed seconds of local fixture execution"
            table={{ columns: ["Policy", "Duplicate / confirmed-identity skips", "Unique candidates tested", "Elapsed seconds (sum)"], rows: per.map((x) => [policyLabel(x.p), x.dup, x.tested, Math.round(x.secs)]) }}
            footer={<>{same ? `Every policy skipped the same ${per[0].dup} duplicate candidates before execution: suppression is fixed by the candidate pool, not by the policy.` : "Duplicate skips differ by policy; see the table."} Elapsed time is filesystem and loopback HTTP overhead, not model inference time.</>}>
            <HBars labelWidth={150} unit="seconds" rows={per.map((x) => ({ key: x.p, label: policyLabel(x.p), value: Math.round(x.secs), color: policyColor(x.p), sub: `${x.tested} tested` }))} />
          </ChartPanel>;
        })()}
        {fixture && <ChartPanel className="span-6" title="Verifier fixture outcomes" unit={`${fixture.verification_cases.total} constructed cases`}
          table={{ columns: ["Outcome", "Count"], rows: Object.entries(fixture.fixture_metrics ?? {}).filter(([k]) => ["true_positive", "false_positive", "true_negative", "false_negative", "unknown"].includes(k)).map(([k, v]) => [k.replace(/_/g, " "), v]) }}
          footer="Precision and recall of 1.0 rest on two resolved cases; seven are inconclusive. Not an accuracy claim.">
          <HBars labelWidth={130} rows={["true_positive", "true_negative", "false_positive", "false_negative", "unknown"].map((k, i) => ({ key: k, label: k.replace(/_/g, " "), value: (fixture.fixture_metrics ?? {})[k] ?? 0, color: i === 4 ? "var(--color-neutral)" : SERIES[i % 4] }))} />
        </ChartPanel>}
        <ChartPanel className="span-6" title="Reproducibility" unit="what each study records">
          <div className="table-scroll"><table className="dt dt-compact"><thead><tr><th>Study</th><th>Class</th><th>Protocol</th><th>Rows</th><th>Raw evidence</th><th>Source hashes</th></tr></thead>
            <tbody>{studies.map((s) => <tr key={s.id}><td><a href="#/experiments">{s.id}</a></td><td><EvidenceClass value={s.imported ? "imported" : s.evidence_class} /></td>
              <td>{s.protocol ? <Tag tone="good" icon="check">{s.registered ?? "yes"}</Tag> : <span className="muted">none</span>}</td><td className="num">{s.rows?.length ?? "—"}</td>
              <td>{s.files?.includes("raw-evidence.zip") ? <Tag tone="good" icon="check">archived</Tag> : s.files?.includes("evidence.json") ? <Tag tone="good" icon="check">evidence.json</Tag> : <span className="muted">—</span>}</td>
              <td>{s.source_sha256 ? <Tag tone="good" icon="check">{Object.keys(s.source_sha256).length} files</Tag> : <span className="muted">—</span>}</td></tr>)}</tbody></table></div>
          <p className="muted text-[12.5px] mt-2">Reproduce: <code>python scripts/benchmark_efficiency.py --output DIR</code> and <code>python scripts/benchmark_sharing.py --output DIR</code> (loopback synthetic servers only; no model, GPU or API key).</p>
        </ChartPanel>
      </div>
      <Callout tone="research" title={`A–G benchmark: ${arms.filter((a) => a.status === "not_executed").length} of ${CONFIGURATIONS.length} configurations not executed`}>The component studies above are not A–G arms. <a href="#/benchmarks">Open the benchmark status</a>.</Callout>
    </ResearchGate>
  </Page>;
}
