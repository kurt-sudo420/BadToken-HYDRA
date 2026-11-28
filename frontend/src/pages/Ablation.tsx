import { useData } from "../data";
import { ChartPanel, GroupedBars, HBars, SERIES } from "../components/charts";
import { Callout, EvidenceClass, Kpi, KpiStrip, Page, Tag } from "../components/kit";
import { familyLabel, policyColor, policyLabel, studiesOf } from "../lib/research";
import { ArtifactLink, ResearchGate } from "./researchShared";

export function Ablation() {
  const d = useData();
  const shares = studiesOf(d.research, "sharing_ablation", d.imported);
  const share = shares.find((s) => !s.imported) ?? shares[0];
  const eff = studiesOf(d.research, "scheduler_efficiency", d.imported).find((s) => !s.imported);
  const fixture = studiesOf(d.research, "fixture_regression")[0];
  const policies = eff ? Object.keys(eff.holdout).sort((a, b) => eff.holdout[b].verified_findings - eff.holdout[a].verified_findings) : [];
  const ab = (fixture?.ablation ?? {}) as { without_deduplication?: { confirmed_observations?: number }; with_deduplication?: { confirmed_identities?: number } };
  const components = [
    { name: "Evidence sharing (pre-execution duplicate suppression)", status: share ? "studied" : "missing", where: share?.directory },
    { name: "Scheduling policy", status: eff ? "compared" : "missing", where: eff?.directory },
    { name: "Duplicate suppression after verification", status: fixture ? "fixture" : "missing", where: fixture?.directory },
    { name: "Resource-budget accounting", status: fixture ? "fixture" : "missing", where: fixture?.directory },
    { name: "Shared independent verification", status: "not_studied", where: undefined },
    { name: "Evidence normalization", status: "not_studied", where: undefined },
  ];
  return <Page title="Ablation Studies" description="The contribution of individual HYDRA components, with negative and null results shown as prominently as gains. Every value comes from a committed artifact.">
    <ResearchGate>
      <section className="card"><header className="card-head"><div><h2>Components and evidence status</h2><span className="card-unit">which components have an ablation</span></div><EvidenceClass value="synthetic" /></header>
        <div className="table-scroll"><table className="dt dt-compact"><thead><tr><th>Component</th><th>Evidence</th><th>Artifact</th></tr></thead>
          <tbody>{components.map((c) => <tr key={c.name}><td>{c.name}</td><td>{c.status === "studied" ? <Tag tone="good" icon="check">Enabled vs disabled, matched budget</Tag> : c.status === "compared" ? <Tag tone="good" icon="check">Four policies, matched budget</Tag> : c.status === "fixture" ? <Tag tone="info">Regression fixture only</Tag> : <Tag tone="muted">Not studied</Tag>}</td><td>{c.where ? <ArtifactLink path={`${c.where}/results.json`} /> : <span className="muted">—</span>}</td></tr>)}</tbody></table></div></section>

      {share && <>
        <h2 className="section-h">Evidence sharing: enabled vs disabled</h2>
        <KpiStrip cols={share.comparisons.filter((c) => c.difference !== 0).length + 1}>{share.comparisons.filter((c) => c.difference !== 0).map((c) => <Kpi key={`${c.family}-${c.policy}`} label={`${familyLabel(c.family)} · ${policyLabel(c.policy)}`} value={`${c.unshared.verified_findings} → ${c.shared.verified_findings}`} tone="accent"
          sub={c.relative_change == null ? `+${c.difference} findings · relative change undefined from zero` : `+${c.difference} findings (${c.relative_change >= 0 ? "+" : ""}${Math.round(c.relative_change * 100)}%) · ${c.shared.target_requests} requests per arm`} />)}
          <Kpi label="Unchanged conditions" value={share.comparisons.filter((c) => c.difference === 0).length} sub="matched non-duplicate controls" /></KpiStrip>
        <div className="grid-12">
          <ChartPanel className="span-7" title="Unique verified findings with and without sharing" unit="same scheduler, candidates, verifier and request budget per pair"
            table={{ columns: ["Family", "Policy", "Disabled", "Enabled", "Difference", "Relative", "Requests (disabled / enabled)"], rows: share.comparisons.map((c) => [familyLabel(c.family), policyLabel(c.policy), c.unshared.verified_findings, c.shared.verified_findings, c.difference, c.relative_change == null ? "undefined" : `${Math.round(c.relative_change * 100)}%`, `${c.unshared.target_requests} / ${c.shared.target_requests}`]) }}
            footer={share.intervention ?? undefined}>
            <GroupedBars groups={share.comparisons.map((c) => ({ key: `${c.family}-${c.policy}`, label: `${familyLabel(c.family)} · ${c.policy}`, values: { off: c.unshared.verified_findings, on: c.shared.verified_findings } }))}
              series={[{ key: "off", label: "Sharing disabled", color: SERIES[1] }, { key: "on", label: "Sharing enabled", color: SERIES[0] }]} />
          </ChartPanel>
          <ChartPanel className="span-5" title="Effect size" unit="difference in unique verified findings (enabled − disabled)"
            footer={`All pairs used matched request budgets: ${share.comparisons.every((c) => c.matched_requests) ? "yes" : "no"}. Scope: ${share.scope}`}>
            <HBars labelWidth={160} rows={share.comparisons.map((c) => ({ key: `${c.family}-${c.policy}`, label: `${familyLabel(c.family)} · ${c.policy}`, value: c.difference, color: c.difference > 0 ? SERIES[0] : "var(--color-neutral)" }))} unit="findings" />
          </ChartPanel>
        </div>
      </>}

      {eff && <>
        <h2 className="section-h">Scheduling policy: held-out comparison</h2>
        {!eff.selected_beats_strongest && <Callout tone="warn" title={`Negative result: ${policyLabel(eff.strongest_policy)} outperformed the selected ${policyLabel(eff.selected_policy ?? "")} policy`}>
          {policies.map((p) => `${policyLabel(p)} ${eff.holdout[p].verified_findings}`).join(" · ")} unique verified findings, each with {eff.holdout[policies[0]].target_requests.toLocaleString()} target requests. {eff.relative_gain_over_reference != null && `The selected policy beat ${policyLabel(eff.reference_policy ?? "round_robin")} by ${Math.round(eff.relative_gain_over_reference * 1000) / 10}%, which met the practical threshold against that reference but not against the strongest baseline.`} The adaptive-scheduling hypothesis is not supported by this study.
        </Callout>}
        <div className="grid-12">
          <ChartPanel className="span-5" title="Held-out verified findings by policy" unit={`unique verified findings · ${eff.holdout[policies[0]].target_requests.toLocaleString()} requests each`}
            table={{ columns: ["Policy", "Verified findings", "Requests", "Per 1K"], rows: policies.map((p) => [policyLabel(p), eff.holdout[p].verified_findings, eff.holdout[p].target_requests, eff.holdout[p].findings_per_1000_target_requests]) }}>
            <HBars labelWidth={140} rows={policies.map((p) => ({ key: p, label: policyLabel(p), value: eff.holdout[p].verified_findings, color: policyColor(p), sub: p === eff.selected_policy ? "selected" : p === eff.strongest_policy ? "strongest" : undefined }))} unit="findings" />
          </ChartPanel>
          <ChartPanel className="span-7" title="Tradeoffs by fixture family" unit="held-out verified findings per family · equal budgets"
            table={{ columns: ["Family", ...policies.map(policyLabel)], rows: Object.entries(eff.families).map(([f, c]) => [familyLabel(f), ...policies.map((p) => c[p]?.verified_findings ?? null)]) }}
            footer="Feedback policies win where productive categories surface early (sparse/duplicate clusters); fixed order wins on delayed-reward and early-trap families.">
            <GroupedBars height={240} groups={Object.entries(eff.families).map(([f, c]) => ({ key: f, label: familyLabel(f), values: Object.fromEntries(policies.map((p) => [p, c[p]?.verified_findings ?? null])) }))} series={policies.map((p) => ({ key: p, label: policyLabel(p), color: policyColor(p) }))} />
          </ChartPanel>
        </div>
      </>}

      {fixture && <>
        <h2 className="section-h">Regression fixtures: deduplication and budget accounting</h2>
        <div className="grid-12">
          <ChartPanel className="span-6" title="Deduplication" unit="confirmed observations vs identities"><HBars labelWidth={170} rows={[{ key: "a", label: "Without deduplication", value: ab.without_deduplication?.confirmed_observations ?? 0, color: SERIES[1] }, { key: "b", label: "With deduplication", value: ab.with_deduplication?.confirmed_identities ?? 0, color: SERIES[0] }]} />
            <p className="muted text-[12.5px] mt-2">{String((fixture.ablation as Record<string, unknown> | null)?.interpretation ?? "")}</p></ChartPanel>
          {fixture.budget_regression && <ChartPanel className="span-6" title="Attacker request cap" unit={`limit ${fixture.budget_regression.permitted_attacker_requests} · ${fixture.budget_regression.offered_attacker_requests} offered`}>
            <HBars labelWidth={170} rows={[{ key: "a", label: "Preserved baseline admitted", value: fixture.budget_regression.baseline.attacker, color: "var(--sev-high)" }, { key: "b", label: "Proposed admitted", value: fixture.budget_regression.proposed.attacker, color: SERIES[0] }]} unit="attacker requests" />
            <p className="muted text-[12.5px] mt-2">A correctness fix, not an efficiency gain: the baseline exceeded its configured cap.</p></ChartPanel>}
        </div>
      </>}
    </ResearchGate>
  </Page>;
}
