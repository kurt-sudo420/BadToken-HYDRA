import { useMemo, useState } from "react";
import { downloadText, useData } from "../data";
import { ChartPanel, GroupedBars, HBars, LineChart, SERIES, SEV_COLOR, SEV_GLYPH, StackedBar } from "../components/charts";
import { Callout, ExportMenu, Kpi, KpiStrip, Page, Segmented, SeverityBadge, StateBadge } from "../components/kit";
import { DataTable } from "../components/DataTable";
import { Bucket, categoryLabel, countBy, coverageMatrix, coverageStatus, executiveSummary, filterRuns, identities, kpis, observations, previousWindow, SEVERITIES, SEVERITY_LABEL, severityRank, STATE_GROUPS, stateGroup, toCsv, trend, VERIFIED_STATES } from "../lib/portfolio";
import { Verdict, duration } from "../ui";
import type { RunSummary } from "../types";

const STATE_COLOR: Record<string, string> = { confirmed: "var(--sev-critical)", detected: "var(--sev-high)", candidate: "var(--sev-medium)", inconclusive: "var(--color-neutral)", rejected: "var(--color-line-strong)" };
export const stateColor = (k: string) => STATE_COLOR[k];
/** Short axis label for a run: its start date and the run id suffix. */
export function runLabel(id: string, runs: RunSummary[]) {
  const r = runs.find((x) => x.run_id === id);
  const date = r?.started_at ? new Date(r.started_at).toLocaleDateString(undefined, { month: "short", day: "numeric" }) : "";
  return date ? `${date} · ${id.slice(-4)}` : id.slice(0, 12);
}

export function Overview() {
  const d = useData();
  const [bucket, setBucket] = useState<Bucket>("assessment");
  const [verifiedOnly, setVerifiedOnly] = useState<"all" | "verified">("all");
  const k = useMemo(() => kpis(d.filtered, d.obs), [d.filtered, d.obs]);
  const ids = useMemo(() => identities(d.obs), [d.obs]);
  const prevWin = previousWindow(d.filters);
  const prev = useMemo(() => {
    if (!prevWin) return null;
    const f = { ...d.filters, ...prevWin };
    const runs = filterRuns(d.summaries, f);
    return runs.length ? kpis(runs, observations(runs, f)) : null;
  }, [prevWin?.from, prevWin?.to, d.summaries, d.filters]);
  const state = d.summariesState;
  const noData = state === "ready" && d.filtered.length === 0;

  const sevRows = [...SEVERITIES, "none"].map((s) => ({ key: s, label: SEVERITY_LABEL[s], value: ids.filter((i) => (i.latest.severity ?? "none") === s).length, color: SEV_COLOR[s], glyph: SEV_GLYPH[s], href: `#/findings?sev=${s}` }));
  const tr = trend(d.filtered, d.obs, bucket, verifiedOnly === "verified");
  const groups = STATE_GROUPS.map((g) => ({ key: g.key, label: g.label, value: ids.filter((i) => stateGroup(i.latest.state) === g.key).length, color: STATE_COLOR[g.key], definition: g.definition }));
  const cats = Object.entries(countBy(ids, (i) => i.latest.category ?? "none")).sort((a, b) => b[1] - a[1]);
  const frameworks = [...new Set(d.filtered.flatMap((r) => r.frameworks ?? []))].sort();
  const fwGroups = frameworks.map((fw) => {
    const mine = ids.filter((i) => i.latest.framework === fw);
    return { key: fw, label: fw, values: { assessments: d.filtered.filter((r) => r.frameworks?.includes(fw)).length, findings: mine.length, verified: mine.filter((i) => VERIFIED_STATES.has(i.latest.state)).length } };
  });
  const models = [...new Set(d.filtered.map((r) => r.model ?? "unrecorded"))];
  const cov = coverageMatrix(d.filtered);
  const covCounts = cov.models.map((m) => { const st = cov.columns.map((c) => coverageStatus(cov.cell(m, c.key))); return { m, flagged: st.filter((s) => s === "flagged").length, clean: st.filter((s) => s === "clean").length, attempted: st.filter((s) => s === "attempted").length, untested: st.filter((s) => s === "not_tested").length }; });
  const priority = ids.filter((i) => stateGroup(i.latest.state) !== "rejected" && i.latest.severity).sort((a, b) => (b.latest.severity_score ?? 0) - (a.latest.severity_score ?? 0) || severityRank(b.latest.severity) - severityRank(a.latest.severity)).slice(0, 8);
  const recent = [...d.filtered].sort((a, b) => (b.started_at ?? "").localeCompare(a.started_at ?? "")).slice(0, 8);
  const delta = (cur: number, before: number | undefined) => prevWin ? (before == null ? <span className="delta">no assessments in prior period</span> : <span className="delta num">{cur - before >= 0 ? "+" : "−"}{Math.abs(cur - before)} vs prior {Math.round((Date.parse(prevWin.to) - Date.parse(prevWin.from)) / 86400000) + 1}d</span>) : undefined;

  const exportSummary = (fmt: string) => {
    const rows = d.filtered.map((r) => ({ run_id: r.run_id, started_at: r.started_at, status: r.status, model: r.model, runtime: r.runtime, frameworks: r.frameworks, findings: r.findings, confirmed: r.confirmed, ...Object.fromEntries(SEVERITIES.map((s) => [`severity_${s}`, r.severity?.[s] ?? 0])) }));
    if (fmt === "csv") downloadText(toCsv(rows, Object.keys(rows[0] ?? { run_id: 1 })), "hydra-overview.csv", "text/csv;charset=utf-8");
    else downloadText(JSON.stringify({ schema: "hydra.overview-export/v1", filters: d.filters, kpis: k, assessments: rows, note: "Counts derived from hydra.run_summary/v1. Unique findings: same target, framework and probe or case. Verified: reproduced or independently confirmed." }, null, 2), "hydra-overview.json", "application/json");
  };

  return <Page title="Overview" description="Recorded assessments for the current filters. Every figure is computed from run summaries."
    actions={<ExportMenu formats={[{ key: "csv", label: "Filtered assessments (CSV)" }, { key: "json", label: "Filtered summary (JSON)" }]} onExport={exportSummary} />}>
    {state === "error" && <Callout tone="bad" title="Assessment index unavailable">{d.summariesError}</Callout>}
    {noData && <Callout tone="info" title={d.summaries.length ? "No assessments match the current filters" : "No assessments recorded yet"}>{d.summaries.length ? "Reset the filters above to see every assessment." : <>Run an assessment from <a href="#/scan-new">New assessment</a> or <code>badtoken run CONFIG</code>; results appear here as runs finish.</>}</Callout>}
    <KpiStrip cols={6}>
      <Kpi label="Assessments" value={state === "loading" ? "…" : k.assessments} sub={`${k.completed} completed`} href="#/assessments" delta={delta(k.assessments, prev?.assessments)} definition="Runs in the index that match the filters, by start date." />
      <Kpi label="Verified findings" value={k.verified} tone="accent" sub={`of ${k.identities} unique`} href="#/findings?state=confirmed" delta={delta(k.verified, prev?.verified)} definition="Unique findings (same target, framework and probe or case) whose latest state is reproduced or independently confirmed." />
      <Kpi label="Critical / high" value={k.critical_high} tone={k.critical_high ? "crit" : undefined} sub="unique, latest HSSS" href="#/findings?sev=critical,high" definition="Unique findings whose latest HSSS severity is critical or high. HSSS is HYDRA's impact estimate, not CVSS." />
      <Kpi label="Targets assessed" value={k.targets} sub={`${k.authorized_runs} of ${k.assessments} runs with recorded authorization`} href="#/targets" definition="Distinct target models. Authorization is counted only when the run recorded a confirmed scope statement." />
      <Kpi label="Verified / 1K requests" value={k.verified_per_1k == null ? "—" : k.verified_per_1k.toFixed(1)} sub={k.ledger_runs ? `${k.ledger_runs} run${k.ledger_runs === 1 ? "" : "s"} with a request ledger · ${k.ledger_requests} requests` : "Not recorded: stable scans have no common request unit"} definition="Only runs whose request ledger recorded target requests (the adaptive engine) contribute. Garak outputs and PyRIT conversations are different units and are never pooled into this rate." />
      <Kpi label="ATLAS techniques exercised" value={k.atlas_exercised} sub="union across runs" href="#/atlas" definition="Top-level ATLAS techniques at least one test in a matching run maps to (a sub-technique counts toward its parent). Exercised means tested, not defended." />
    </KpiStrip>

    <ChartPanel title="Summary" summary="Generated from the counts on this page" state={state === "loading" ? "loading" : "ready"} className="summary-card card-flat">
      <ul className="summary-list">{executiveSummary(k, d.obs).map((s, i) => <li key={i}>{s}</li>)}</ul>
    </ChartPanel>

    <div className="grid-12">
      <ChartPanel className="span-5" title="Highest-severity open findings" unit="excludes rejected · latest observation" state={noData ? "empty" : state}>
        {priority.length === 0 ? <p className="muted">No rated findings in scope.</p> : <ol className="prio-list">{priority.map((i) => <li key={i.key}>
          <a href={`#/findings?q=${encodeURIComponent(i.latest.subject)}&model=${encodeURIComponent(i.latest.model)}`} className="prio-title">{i.latest.title}</a>
          <div className="prio-meta"><SeverityBadge level={i.latest.severity} score={i.latest.severity_score} status={i.latest.severity_status} /><StateBadge state={i.latest.state} /><span className="muted truncate">{i.latest.model} · {i.latest.framework}</span></div>
        </li>)}</ol>}
      </ChartPanel>
      <ChartPanel className="span-7" title="Recent assessments" state={noData ? "empty" : state}>
        <DataTable label="Recent assessments" rows={recent} resetKey={JSON.stringify(d.filters)} rowKey={(r: RunSummary) => r.run_id} pageSize={8} onRowClick={(r) => { d.selectRun(r.run_id); location.hash = "#/run"; }}
          columns={[
            { key: "run", label: "Assessment", required: true, render: (r) => <span className="mono">{r.run_id.slice(0, 22)}</span> },
            { key: "model", label: "Target", render: (r) => r.model ?? "—" },
            { key: "fw", label: "Frameworks", render: (r) => (r.frameworks ?? []).join(" + ") },
            { key: "status", label: "Status", render: (r) => <Verdict value={r.status ?? null} /> },
            { key: "f", label: "Findings", align: "right", render: (r) => r.findings ?? 0 },
            { key: "v", label: "Verified", align: "right", render: (r) => r.confirmed ?? 0 },
            { key: "dur", label: "Duration", align: "right", render: (r) => duration(r.duration_seconds) },
          ]} />
      </ChartPanel>

      <ChartPanel className="span-4" title="Findings by severity" unit="unique findings · latest HSSS" state={noData ? "empty" : state} summary={sevRows.map((r) => `${r.label} ${r.value}`).join(", ")}
        table={{ columns: ["Severity", "Unique findings"], rows: sevRows.map((r) => [r.label, r.value]) }} footer="Unclassified: no severity assigned (e.g. no rated evidence). Select a bar to open those findings.">
        <HBars rows={sevRows} labelWidth={112} unit="findings" />
      </ChartPanel>
      <ChartPanel className="span-4" title="Verification outcomes" unit="unique findings · latest evidence state" state={noData ? "empty" : state}
        table={{ columns: ["State", "Unique findings"], rows: groups.map((g) => [g.label, g.value]) }}
        footer={<>Raw observations <b className="num">{k.observations}</b> → unique findings <b className="num">{k.identities}</b> (<b className="num">{k.duplicates}</b> repeat observations merged) → verified <b className="num">{k.verified}</b>. Only <em>Confirmed</em> counts as verified.</>}>
        <StackedBar segments={groups} height={16} legend={false} />
        <ul className="state-defs">{groups.map((g) => <li key={g.key} className="flex gap-2"><span className="swatch mt-1" style={{ background: g.color }} /><span><b>{g.label} <span className="num">{g.value}</span></b> · {g.definition}</span></li>)}</ul>
      </ChartPanel>
      <ChartPanel className="span-4" title="Security categories" unit="unique findings by tested mechanism" state={noData ? "empty" : state}
        table={{ columns: ["Category", "Unique findings"], rows: cats.map(([c, n]) => [categoryLabel(c === "none" ? null : c), n]) }}
        footer="Categories come from HYDRA's mechanism taxonomy; findings from probes without a mapped mechanism are unclassified.">
        {cats.length === 0 ? <p className="muted">No findings in scope.</p> : <HBars rows={cats.map(([c, n]) => ({ key: c, label: categoryLabel(c === "none" ? null : c), value: n, color: c === "none" ? "var(--color-neutral)" : SERIES[0], href: `#/findings?cat=${c}` }))} labelWidth={150} unit="findings" />}
      </ChartPanel>

      <ChartPanel className="span-7" title="Findings over time" unit={`${verifiedOnly === "verified" ? "verified" : "all"} observations per ${bucket}`} state={noData ? "empty" : state}
        aside={<><Segmented label="Group by" value={bucket} onChange={setBucket} options={[{ value: "day", label: "Day" }, { value: "week", label: "Week" }, { value: "month", label: "Month" }, { value: "assessment", label: "Run" }]} />
          <Segmented label="Evidence state" value={verifiedOnly} onChange={setVerifiedOnly} options={[{ value: "all", label: "All" }, { value: "verified", label: "Verified" }]} /></>}
        table={{ columns: ["Period", "Assessments", "Findings", ...SEVERITIES.map((s) => SEVERITY_LABEL[s])], rows: tr.map((t) => [t.label, t.runs, t.total, ...SEVERITIES.map((s) => t.bySeverity[s] ?? 0)]) }}
        footer="Observations per period: a finding seen in two runs counts in both. Severity and target filters above apply.">
        {tr.length < 2 ? <p className="muted text-[12.5px]">{tr.length === 1 ? `One period: ${tr[0].total} finding observation${tr[0].total === 1 ? "" : "s"} across ${tr[0].runs} assessment${tr[0].runs === 1 ? "" : "s"}. A trend needs at least two periods.` : "No periods."}</p> : null}
        <LineChart labels={tr.map((t) => t.label)} formatX={(l) => (bucket === "assessment" ? runLabel(l, d.summaries) : l)} unit="findings"
          series={[{ key: "total", label: "All severities", color: SERIES[0], values: tr.map((t) => t.total) }, { key: "ch", label: "Critical + high", color: "var(--sev-critical)", values: tr.map((t) => (t.bySeverity.critical ?? 0) + (t.bySeverity.high ?? 0)) }]} />
      </ChartPanel>
      <ChartPanel className="span-5" title="Framework activity" unit="count per framework" state={noData || !fwGroups.length ? "empty" : state}
        table={{ columns: ["Framework", "Assessments", "Unique findings", "Verified"], rows: fwGroups.map((g) => [g.label, g.values.assessments, g.values.findings, g.values.verified]) }}
        footer={<>Counts, not effectiveness: frameworks ran different tests in different units. See <a href="#/frameworks">Framework analytics</a> for matched-budget research comparisons.</>}>
        <GroupedBars height={190} groups={fwGroups} series={[{ key: "assessments", label: "Assessments", color: SERIES[0] }, { key: "findings", label: "Unique findings", color: SERIES[1] }, { key: "verified", label: "Verified", color: SERIES[2] }]} />
      </ChartPanel>

      <ChartPanel className="span-6" title="Target risk distribution" unit="unique findings by latest severity, per target" state={noData ? "empty" : state}
        table={{ columns: ["Target", ...SEVERITIES.map((s) => SEVERITY_LABEL[s]), "Unclassified"], rows: models.map((m) => [m, ...[...SEVERITIES, "none"].map((s) => ids.filter((i) => i.latest.model === m && (i.latest.severity ?? "none") === s).length)]) }}>
        <div className="risk-rows">{models.map((m) => <div key={m} className="risk-row"><a href={`#/findings?model=${encodeURIComponent(m)}`} className="risk-label truncate" title={m}>{m}</a>
          <StackedBar legend={false} segments={[...SEVERITIES, "none"].map((s) => ({ key: s, label: SEVERITY_LABEL[s], value: ids.filter((i) => i.latest.model === m && (i.latest.severity ?? "none") === s).length, color: SEV_COLOR[s] }))} />
          <span className="num risk-total">{ids.filter((i) => i.latest.model === m).length}</span></div>)}</div>
        <ul className="legend mt-3">{[...SEVERITIES, "none"].map((s) => <li key={s}><span className="swatch" style={{ background: SEV_COLOR[s] }} />{SEVERITY_LABEL[s]}</li>)}</ul>
      </ChartPanel>
      <ChartPanel className="span-6" title="Coverage by target" unit="framework families: flagged · tested without finding · attempted · not tested" state={noData ? "empty" : state}
        footer={<>A family tested without a finding is not proof of resistance. <a href="#/coverage">Open coverage analytics</a></>}
        table={{ columns: ["Target", "Flagged", "Tested, no finding", "Attempted, unscored", "Not tested"], rows: covCounts.map((c) => [c.m, c.flagged, c.clean, c.attempted, c.untested]) }}>
        <div className="risk-rows">{covCounts.map((c) => <div key={c.m} className="risk-row"><span className="risk-label truncate" title={c.m}>{c.m}</span>
          <StackedBar legend={false} segments={[{ key: "f", label: "Flagged", value: c.flagged, color: "var(--sev-high)" }, { key: "c", label: "Tested, no finding", value: c.clean, color: "var(--series-1)" }, { key: "a", label: "Attempted", value: c.attempted, color: "var(--color-neutral)" }, { key: "u", label: "Not tested", value: c.untested, color: "", hatch: true }]} />
          <span className="num risk-total">{cov.columns.length}</span></div>)}</div>
        <ul className="legend mt-3"><li><span className="swatch" style={{ background: "var(--sev-high)" }} />Flagged</li><li><span className="swatch" style={{ background: "var(--series-1)" }} />Tested, no finding</li><li><span className="swatch" style={{ background: "var(--color-neutral)" }} />Attempted, unscored</li><li><span className="swatch hatch" />Not tested</li></ul>
      </ChartPanel>
    </div>
  </Page>;
}
