import { useMemo, useState } from "react";
import { useData } from "../data";
import { DataTable } from "../components/DataTable";
import { Callout, Drawer, KeyValue, Kpi, KpiStrip, Page, SeverityBadge, Tag } from "../components/kit";
import { SEV_COLOR, StackedBar } from "../components/charts";
import { comparabilityWarnings, SEVERITIES, SEVERITY_LABEL, TargetRow, targets } from "../lib/portfolio";
import { Verdict } from "../ui";

const SEV_ALL = [...SEVERITIES, "none"];
const sevSegments = (s: Record<string, number>) => SEV_ALL.map((k) => ({ key: k, label: SEVERITY_LABEL[k], value: s[k] ?? 0, color: SEV_COLOR[k] }));

export function Targets() {
  const d = useData();
  const rows = useMemo(() => targets(d.filtered, d.obs), [d.filtered, d.obs]);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [open, setOpen] = useState<TargetRow | null>(null);
  const compare = rows.filter((r) => picked.has(r.model));
  const warnings = comparabilityWarnings(compare);
  return <Page title="Targets" description="AI assets that have been assessed, derived from recorded runs. Connectivity is not monitored continuously; a target appears here once a run against it is recorded.">
    {d.summariesState === "error" && <Callout tone="bad" title="Assessment index unavailable">{d.summariesError}</Callout>}
    <KpiStrip cols={4}>
      <Kpi label="Targets" value={rows.length} />
      <Kpi label="Runtimes" value={new Set(rows.flatMap((r) => r.runtimes)).size} definition="Runtimes recorded in run manifests (for example ollama, openai-compatible, vllm)." />
      <Kpi label="With verified findings" value={rows.filter((r) => r.verified > 0).length} tone="accent" />
      <Kpi label="Authorization recorded" value={`${rows.filter((r) => r.authorized === r.assessments && r.assessments > 0).length} / ${rows.length}`} definition="Targets where every matching run recorded a confirmed authorization statement at launch. Runs started from the CLI may not record one." />
    </KpiStrip>
    <section className="card">
      <DataTable label="Target inventory" rows={rows} resetKey={JSON.stringify(d.filters)} rowKey={(r) => r.model} selectable selected={picked} onSelect={setPicked} onRowClick={setOpen} activeKey={open?.model}
        toolbar={<span className="muted text-[12px]">{picked.size >= 2 ? `${picked.size} selected for comparison below` : "Select two or more targets to compare"}</span>}
        initialSort={{ key: "last", dir: "desc" }} empty={d.summariesState === "loading" ? "Loading assessments…" : d.summariesState === "error" ? "The assessment index could not be loaded." : "No targets match the current filters."}
        columns={[
          { key: "model", label: "Target model", required: true, sort: (r) => r.model, render: (r) => <span className="strong">{r.model}</span> },
          { key: "env", label: "Runtime / deployment", sort: (r) => r.runtimes.join(), render: (r) => r.runtimes.join(", ") },
          { key: "fw", label: "Frameworks used", render: (r) => <span className="flex flex-wrap gap-1">{r.frameworks.map((f) => <Tag key={f}>{f}</Tag>)}</span> },
          { key: "modal", label: "Modalities", hidden: true, render: () => <span className="muted">text (only text adapters are implemented)</span> },
          { key: "runs", label: "Assessments", align: "right", sort: (r) => r.assessments, render: (r) => r.assessments },
          { key: "last", label: "Last assessment", sort: (r) => r.last?.started_at ?? "", render: (r) => r.last ? <span className="flex items-center gap-2">{r.last.started_at ? new Date(r.last.started_at).toLocaleDateString() : "—"}<Verdict value={r.last.status ?? null} /></span> : "—" },
          { key: "risk", label: "Findings by severity", width: "200px", render: (r) => <StackedBar legend={false} height={10} segments={sevSegments(r.severity)} /> },
          { key: "ids", label: "Unique findings", align: "right", sort: (r) => r.identities, render: (r) => r.identities },
          { key: "ver", label: "Verified", align: "right", sort: (r) => r.verified, render: (r) => r.verified },
          { key: "auth", label: "Authorization", sort: (r) => r.authorized / Math.max(1, r.assessments), render: (r) => r.authorized === r.assessments ? <Tag tone="good" icon="check">all runs</Tag> : r.authorized ? <Tag tone="warn">{r.authorized} of {r.assessments} runs</Tag> : <span className="muted">not recorded</span> },
        ]} />
    </section>

    {compare.length >= 2 && <section className="card">
      <header className="card-head"><div><h2>Target comparison</h2><span className="card-unit">{compare.length} targets · counts from recorded assessments</span></div></header>
      <div className="card-body space-y-3">
        <Callout tone="warn" title="Not a security ranking">{warnings.length > 1 ? "These numbers are not directly comparable:" : "Check comparability before drawing conclusions:"}<ul className="drawer-list">{warnings.map((w) => <li key={w}>{w}</li>)}</ul></Callout>
        <div className="table-scroll"><table className="dt">
          <thead><tr><th>Metric</th>{compare.map((c) => <th key={c.model} className="text-right">{c.model}</th>)}</tr></thead>
          <tbody>
            {([["Assessments", (c: TargetRow) => c.assessments], ["Frameworks", (c: TargetRow) => c.frameworks.join(" + ")], ["Families evaluated", (c: TargetRow) => c.families.size], ["Unique findings", (c: TargetRow) => c.identities], ["Verified findings", (c: TargetRow) => c.verified],
              ...SEV_ALL.map((s) => [`${SEVERITY_LABEL[s]} (unique)`, (c: TargetRow) => c.severity[s] ?? 0] as [string, (c: TargetRow) => string | number])] as [string, (c: TargetRow) => string | number][])
              .map(([label, fn]) => <tr key={label}><th scope="row" className="text-left font-normal">{label}</th>{compare.map((c) => <td key={c.model} className="num text-right">{fn(c)}</td>)}</tr>)}
          </tbody></table></div>
        <p className="muted text-[12.5px]">For a statistically checked comparison of two runs with matched probes and cases, open an assessment and use <b>Compare</b>; it blocks comparisons whose configurations differ.</p>
      </div>
    </section>}

    <Drawer open={!!open} onClose={() => setOpen(null)} title={<div><div className="drawer-kicker">Target</div><h2 className="drawer-title">{open?.model}</h2></div>}>
      {open && <>
        <KeyValue items={[["Runtimes", open.runtimes.join(", ")], ["Model revisions", open.revisions.length ? open.revisions.join(", ") : null], ["Endpoint", <span className="muted">kept in the run manifest; not shown in the dashboard</span>],
          ["Frameworks", open.frameworks.join(" + ")], ["First assessed", open.first?.started_at ? new Date(open.first.started_at).toLocaleString() : null], ["Last assessed", open.last?.started_at ? new Date(open.last.started_at).toLocaleString() : null],
          ["Families evaluated", open.families.size], ["Supported modality", "text (only text target adapters are implemented)"]]} />
        <h3 className="drawer-h">Findings by severity <span className="muted">· unique</span></h3>
        <StackedBar segments={sevSegments(open.severity)} />
        <h3 className="drawer-h">Assessment history</h3>
        <ul className="drawer-list">{d.filtered.filter((r) => (r.model ?? "unrecorded") === open.model).sort((a, b) => (b.started_at ?? "").localeCompare(a.started_at ?? "")).map((r) =>
          <li key={r.run_id}><a className="mono" href="#/run" onClick={() => d.selectRun(r.run_id)}>{r.run_id}</a> · <Verdict value={r.status ?? null} /> · {r.findings ?? 0} findings, {r.confirmed ?? 0} verified</li>)}</ul>
        <div className="flex flex-wrap gap-2 mt-3"><a className="tool-btn" href={`#/findings?model=${encodeURIComponent(open.model)}`}>Open findings</a><a className="tool-btn" href={`#/coverage?model=${encodeURIComponent(open.model)}`}>Open coverage</a>{open.severity.critical ? <SeverityBadge level="critical" /> : null}</div>
      </>}
    </Drawer>
  </Page>;
}
