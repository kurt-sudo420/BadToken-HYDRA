import { useMemo, useState } from "react";
import { downloadText, useData } from "../data";
import { DataTable } from "../components/DataTable";
import { Callout, ExportMenu, Kpi, KpiStrip, MultiSelect, Page, Tag } from "../components/kit";
import { Icon } from "../components/Icon";
import { countBy, toCsv } from "../lib/portfolio";
import { Verdict, duration } from "../ui";
import type { RunSummary } from "../types";

export function Assessments() {
  const d = useData();
  const [status, setStatus] = useState<string[]>([]);
  const [experiment, setExperiment] = useState<string[]>([]);
  const rows = useMemo(() => d.filtered.filter((r) => (!status.length || status.includes(r.status ?? "unknown")) && (!experiment.length || experiment.includes(r.experiment ?? "none")))
    .sort((a, b) => (b.started_at ?? "").localeCompare(a.started_at ?? "")), [d.filtered, status, experiment]);
  const statuses = countBy(d.filtered, (r) => r.status ?? "unknown");
  const launch = d.catalog?.launch;
  const canLaunch = d.mode === "live" && !!launch?.enabled;
  const reason = d.mode === "report" ? "This is an offline report; launching needs the dashboard server." : d.catalogState === "loading" ? "Checking whether this server can launch scans…" : launch?.reason ?? d.catalogError ?? null;
  const open = (r: RunSummary, tab = "run") => { d.selectRun(r.run_id); location.hash = `#/${tab}`; };
  const exportRows = (fmt: string) => {
    const data = rows.map((r) => ({ run_id: r.run_id, started_at: r.started_at, status: r.status, model: r.model, revision: r.revision, runtime: r.runtime, frameworks: r.frameworks, experiment: r.experiment, condition: r.condition, trial: r.trial,
      findings: r.findings, verified: r.confirmed, ledger_target_requests: r.engine_target_requests, duration_seconds: r.duration_seconds, authorization_recorded: r.authorization }));
    if (fmt === "csv") downloadText(toCsv(data, Object.keys(data[0] ?? { run_id: 1 })), "hydra-assessments.csv", "text/csv;charset=utf-8");
    else downloadText(JSON.stringify({ schema: "hydra.assessments-export/v1", filters: d.filters, assessments: data }, null, 2), "hydra-assessments.json", "application/json");
  };
  return <Page title="Assessments" description="Every recorded assessment run. Open one for its timeline, coverage, framework analysis, evidence chains and methods."
    actions={<>
      <ExportMenu formats={[{ key: "csv", label: "Filtered assessments (CSV)" }, { key: "json", label: "Filtered assessments (JSON)" }]} onExport={exportRows} />
      {canLaunch ? <a className="btn-primary" href="#/scan-new"><Icon name="play" size={14} />New assessment</a> : <span className="btn-primary is-disabled" aria-disabled="true" title={reason ?? undefined}><Icon name="play" size={14} />New assessment</span>}
    </>}>
    {!canLaunch && reason && <Callout tone="info" title="Launching is unavailable here">{reason}</Callout>}
    {d.summariesState === "error" && <Callout tone="bad" title="Assessment index unavailable">{d.summariesError}</Callout>}
    <KpiStrip cols={6}>
      <Kpi label="Assessments" value={d.filtered.length} />
      <Kpi label="Completed" value={statuses.completed ?? 0} />
      <Kpi label="Running" value={statuses.running ?? 0} tone={statuses.running ? "accent" : undefined} definition="Runs whose manifest says running and whose process is still alive." />
      <Kpi label="Interrupted" value={statuses.interrupted ?? 0} tone={statuses.interrupted ? "warn" : undefined} definition="Runs that stopped before finishing, including a manifest still marked running whose process is gone. Completed work is kept; resume continues it." />
      <Kpi label="Partial / failed" value={(statuses.partial ?? 0) + (statuses.failed ?? 0) + (statuses.error ?? 0)} tone={(statuses.failed ?? 0) + (statuses.error ?? 0) ? "crit" : undefined} />
      <Kpi label="With request ledger" value={d.filtered.filter((r) => typeof r.engine_target_requests === "number").length} definition="Runs whose adaptive engine recorded target requests. Other runs do not report a common request count." />
    </KpiStrip>
    <section className="card">
      <DataTable label="Assessments" rows={rows} resetKey={JSON.stringify([d.filters, status, experiment])} rowKey={(r) => r.run_id} onRowClick={(r) => open(r)} initialSort={{ key: "start", dir: "desc" }}
        toolbar={<>
          <MultiSelect label="Status" options={Object.keys(statuses).sort()} value={status} onChange={setStatus} />
          <MultiSelect label="Experiment" options={[...new Set(d.filtered.map((r) => r.experiment ?? "none"))].sort()} value={experiment} onChange={setExperiment} format={(s) => (s === "none" ? "No experiment id" : s)} />
        </>}
        empty={d.summariesState === "loading" ? "Loading assessments…" : d.summariesState === "error" ? "The assessment index could not be loaded." : d.summaries.length ? "No assessments match these filters." : "No assessments recorded yet."}
        columns={[
          { key: "id", label: "Assessment ID", required: true, sort: (r) => r.run_id, render: (r) => <span className="mono">{r.run_id}</span> },
          { key: "target", label: "Target", sort: (r) => r.model ?? "", render: (r) => <span className="strong">{r.model ?? "—"}</span> },
          { key: "rev", label: "Model revision", hidden: true, sort: (r) => r.revision ?? "", render: (r) => r.revision ?? <span className="muted">not recorded</span> },
          { key: "env", label: "Environment", sort: (r) => r.runtime ?? "", render: (r) => r.runtime ?? "—" },
          { key: "fw", label: "Frameworks", sort: (r) => (r.frameworks ?? []).join(), render: (r) => <span className="flex flex-wrap gap-1">{(r.frameworks ?? []).map((f) => <Tag key={f}>{f}</Tag>)}</span> },
          { key: "profile", label: "Experiment / condition", hidden: true, sort: (r) => r.experiment ?? "", render: (r) => r.experiment ? `${r.experiment}${r.condition ? ` · ${r.condition}` : ""}${r.trial != null ? ` · trial ${r.trial}` : ""}` : <span className="muted">—</span> },
          { key: "status", label: "Status", sort: (r) => r.status ?? "", render: (r) => <span className="flex items-center gap-2"><Verdict value={r.status ?? null} />{r.status === "running" && <a href="#/live" onClick={(e) => { e.stopPropagation(); open(r, "live"); }} className="link-sm">progress</a>}</span> },
          { key: "verified", label: "Verified", align: "right", sort: (r) => r.confirmed ?? 0, render: (r) => r.confirmed ?? 0, title: "Reproduced or independently confirmed findings" },
          { key: "findings", label: "Findings", align: "right", sort: (r) => r.findings ?? 0, render: (r) => r.findings ?? 0 },
          { key: "req", label: "Ledger requests", align: "right", sort: (r) => r.engine_target_requests ?? null, render: (r) => r.engine_target_requests ?? <span className="muted">—</span>, title: "Target requests recorded by the adaptive engine ledger; blank when the run has no ledger" },
          { key: "dur", label: "Duration", align: "right", sort: (r) => r.duration_seconds ?? null, render: (r) => duration(r.duration_seconds) },
          { key: "start", label: "Started", sort: (r) => r.started_at ?? "", render: (r) => r.started_at ? new Date(r.started_at).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "—" },
          { key: "auth", label: "Authorization", hidden: true, sort: (r) => (r.authorization ? 1 : 0), render: (r) => (r.authorization ? <Tag tone="good" icon="check">recorded</Tag> : <span className="muted">not recorded</span>) },
        ]} />
    </section>
  </Page>;
}
