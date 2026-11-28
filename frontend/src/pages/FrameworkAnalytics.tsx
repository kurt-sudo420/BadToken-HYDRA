import { useMemo } from "react";
import { useData } from "../data";
import { ChartPanel, GroupedBars, SERIES, StackedBar } from "../components/charts";
import { Callout, EvidenceClass, Kpi, KpiStrip, Page, Tag } from "../components/kit";
import { identities, STATE_GROUPS, stateGroup, VERIFIED_STATES } from "../lib/portfolio";
import { familyLabel, policyColor, policyLabel, studiesOf } from "../lib/research";
import { duration } from "../ui";
import { stateColor } from "./Overview";

export function FrameworkAnalytics() {
  const d = useData();
  const ids = useMemo(() => identities(d.obs), [d.obs]);
  const frameworks = [...new Set(d.filtered.flatMap((r) => r.frameworks ?? []))].sort();
  const stats = frameworks.map((fw) => {
    const runs = d.filtered.filter((r) => r.frameworks?.includes(fw));
    const mine = ids.filter((i) => i.latest.framework === fw);
    const obs = d.obs.filter((o) => o.framework === fw).length;
    return { fw, runs: runs.length, ids: mine.length, verified: mine.filter((i) => VERIFIED_STATES.has(i.latest.state)).length, obs, repeats: obs - mine.length,
      seconds: runs.reduce((a, r) => a + (r.duration_seconds ?? 0), 0), states: Object.fromEntries(STATE_GROUPS.map((g) => [g.key, mine.filter((i) => stateGroup(i.latest.state) === g.key).length])) };
  });
  const both = d.filtered.filter((r) => (r.frameworks ?? []).length > 1).length;
  const eff = studiesOf(d.research, "scheduler_efficiency", d.imported)[0];
  const policies = eff ? Object.keys(eff.holdout) : [];
  const matched = eff ? new Set(policies.map((p) => eff.holdout[p].target_requests)).size === 1 : false;

  return <Page title="Framework Analytics" description="How each framework and orchestration configuration performed, with the unit of every number stated. Stable-scanner counts and research-engine comparisons are separate sections and are never mixed.">
    <h2 className="section-h">Stable scanner · recorded assessments</h2>
    <Callout tone="info" title="Counts, not a fairness-checked comparison">Garak scores detector outputs, PyRIT scores attack conversations and WebRedTeam scores browser trials. Different tests ran in different units against possibly different targets, so these bars describe activity and are not labeled a fair comparison.</Callout>
    <KpiStrip cols={4}>
      {stats.map((s) => <Kpi key={s.fw} label={s.fw} value={s.ids} sub={`unique findings · ${s.verified} verified · ${s.runs} runs`} />)}
      <Kpi label="Multi-framework runs" value={both} definition="Runs that executed more than one framework against the same target." />
    </KpiStrip>
    <div className="grid-12">
      <ChartPanel className="span-7" title="Findings by framework" unit="unique findings and verified findings" state={stats.length ? "ready" : "empty"}
        table={{ columns: ["Framework", "Assessments", "Observations", "Unique findings", "Verified", "Repeat observations", "Run time"], rows: stats.map((s) => [s.fw, s.runs, s.obs, s.ids, s.verified, s.repeats, duration(s.seconds)]) }}>
        <GroupedBars groups={stats.map((s) => ({ key: s.fw, label: s.fw, values: { obs: s.obs, ids: s.ids, ver: s.verified } }))}
          series={[{ key: "obs", label: "Observations", color: SERIES[0] }, { key: "ids", label: "Unique findings", color: SERIES[1] }, { key: "ver", label: "Verified", color: SERIES[2] }]} />
      </ChartPanel>
      <ChartPanel className="span-5" title="Verification outcomes by framework" unit="unique findings · latest state" state={stats.length ? "ready" : "empty"}
        table={{ columns: ["Framework", ...STATE_GROUPS.map((g) => g.label)], rows: stats.map((s) => [s.fw, ...STATE_GROUPS.map((g) => s.states[g.key])]) }}>
        <div className="risk-rows">{stats.map((s) => <div key={s.fw} className="risk-row"><span className="risk-label">{s.fw}</span><StackedBar legend={false} segments={STATE_GROUPS.map((g) => ({ key: g.key, label: g.label, value: s.states[g.key], color: stateColor(g.key) }))} /><span className="num risk-total">{s.ids}</span></div>)}</div>
        <ul className="legend mt-3">{STATE_GROUPS.map((g) => <li key={g.key} title={g.definition}><span className="swatch" style={{ background: stateColor(g.key) }} />{g.label}</li>)}</ul>
        <p className="muted text-[12.5px] mt-2">Duplicate observation rate: {stats.map((s) => `${s.fw} ${s.obs ? Math.round((100 * s.repeats) / s.obs) : 0}%`).join(" · ")} (repeat observations ÷ observations).</p>
      </ChartPanel>
    </div>

    <h2 className="section-h">Experimental common engine · scheduling policies <EvidenceClass value="synthetic" /></h2>
    {d.researchState === "loading" && <div className="state" role="status">Loading research artifacts…</div>}
    {d.researchState === "error" && <Callout tone="bad" title="Research index unavailable">{d.researchError}</Callout>}
    {d.researchState === "ready" && !eff && <div className="state">{d.research?.reason ?? (d.mode === "report" ? "Research artifacts are not embedded in offline run reports. Import a results file on the Research Dashboard, or serve with badtoken dashboard." : "No scheduling-efficiency study is in the research index.")}</div>}
    {eff && <>
      <Callout tone="research" title={matched ? `Matched budget: every policy used ${eff.holdout[policies[0]].target_requests.toLocaleString()} actual target requests on the held-out split` : "Budgets differ between policies: not a matched comparison"}>
        {eff.scope} Candidates come from framework corpora and converters through the common verifier (candidate-source integration); this is not native standalone Garak or PyRIT effectiveness.
      </Callout>
      <KpiStrip cols={4}>{policies.map((p) => <Kpi key={p} label={policyLabel(p)} value={eff.holdout[p].verified_findings} tone={p === eff.strongest_policy ? "accent" : undefined}
        sub={`${eff.holdout[p].findings_per_1000_target_requests?.toFixed(2)} per 1K requests · ${eff.holdout[p].runs} runs`} delta={p === eff.selected_policy ? <Tag tone="violet">selected on development</Tag> : p === eff.strongest_policy ? <Tag tone="good">strongest held-out</Tag> : undefined} />)}</KpiStrip>
      <div className="grid-12">
        <ChartPanel className="span-6" title="Request efficiency, held-out" unit="verified findings per 1,000 actual target requests" state="ready"
          table={{ columns: ["Policy", "Runs", "Verified findings", "Target requests", "Per 1K requests"], rows: policies.map((p) => [policyLabel(p), eff.holdout[p].runs, eff.holdout[p].verified_findings, eff.holdout[p].target_requests, eff.holdout[p].findings_per_1000_target_requests]) }}
          footer={!eff.selected_beats_strongest ? <>Negative result: the development-selected policy ({policyLabel(eff.selected_policy ?? "")}) did not beat {policyLabel(eff.strongest_policy)} on held-out fixtures.</> : undefined}>
          <GroupedBars groups={policies.map((p) => ({ key: p, label: policyLabel(p), values: { r: eff.holdout[p].findings_per_1000_target_requests } }))} series={[{ key: "r", label: "Per 1K requests", color: SERIES[0] }]} valueFormat={(x) => x.toFixed(1)} />
        </ChartPanel>
        <ChartPanel className="span-6" title="Findings by fixture family, held-out" unit="verified findings · same budget per family" state="ready"
          table={{ columns: ["Family", ...policies.map(policyLabel)], rows: Object.entries(eff.families).map(([f, cells]) => [familyLabel(f), ...policies.map((p) => cells[p]?.verified_findings ?? null)]) }}
          footer="No universal winner: feedback helps when productive categories appear early; fixed order reaches late successes.">
          <GroupedBars height={240} groups={Object.entries(eff.families).map(([f, cells]) => ({ key: f, label: familyLabel(f), values: Object.fromEntries(policies.map((p) => [p, cells[p]?.verified_findings ?? null])) }))}
            series={policies.map((p) => ({ key: p, label: policyLabel(p), color: policyColor(p) }))} />
        </ChartPanel>
      </div>
    </>}
    <p className="muted text-[12.5px]">Native framework execution through the shared gateway is covered by integration tests (one Garak request plus three PyRIT requests under a cap of four). That demonstrates compatibility and budget enforcement, not attack effectiveness.</p>
  </Page>;
}
