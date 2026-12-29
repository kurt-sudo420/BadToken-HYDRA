import { useState } from "react";
import { useData } from "../data";
import { DataTable } from "../components/DataTable";
import { Callout, Page, Tag } from "../components/kit";
import { downloadRunReport, exportFindings } from "../findingsExport";
import { Verdict } from "../ui";
import { artifactHref } from "./researchShared";
import type { RunSummary } from "../types";

type Avail = "available" | "cli" | "research" | "none";
const TYPES: { name: string; what: string; formats: string; avail: Avail; how: string }[] = [
  { name: "Executive security assessment", what: "Self-contained HYDRA report for one assessment: summary, findings, evidence, methods.", formats: "HTML (offline, CSP-locked)", avail: "available", how: "Per-assessment HTML below; written to report.html when a run finishes." },
  { name: "Technical findings report", what: "Every finding with state, confidence, severity, limitations and adaptive follow-ups.", formats: "JSON · CSV", avail: "available", how: "Per-assessment JSON/CSV below, or Findings → Export for the filtered portfolio." },
  { name: "Individual target assessment", what: "The assessment report and findings export scoped to one target.", formats: "HTML · JSON · CSV", avail: "available", how: "Filter by Target, then export an assessment." },
  { name: "Framework / run comparison", what: "Paired comparison of two runs with blocking comparability checks.", formats: "HTML · JSON", avail: "cli", how: "Assessment → Compare in the dashboard, or badtoken hydra-compare A B." },
  { name: "PDF report", what: "The HYDRA report printed through a local headless browser.", formats: "PDF", avail: "cli", how: "badtoken hydra-pdf RUN (needs Chrome or Edge)." },
  { name: "Research benchmark report", what: "Scheduling-efficiency comparison with every family and the strongest-policy loss.", formats: "HTML · JSON · CSV", avail: "research", how: "artifacts/efficiency-study-001/report.html" },
  { name: "Experimental methodology", what: "Arms, metrics, protocol and analysis plan.", formats: "Markdown", avail: "research", how: "EXPERIMENTAL_METHODOLOGY.md" },
  { name: "Ablation study report", what: "Component ablations, including null and negative results.", formats: "Markdown", avail: "research", how: "ABLATION_STUDY.md" },
  { name: "Evidence verification report", what: "Verifier fixture cases, labels and raw evidence.", formats: "JSON", avail: "research", how: "artifacts/fixture-study-001/evidence.json" },
  { name: "Coverage report", what: "Selected probes and strategies with what each did, plus investigation chains.", formats: "JSON (in findings export)", avail: "available", how: "Assessment → Coverage & chains → Export." },
];
const RESEARCH_PATH: Record<string, string> = { "Research benchmark report": "artifacts/efficiency-study-001/report.html", "Experimental methodology": "EXPERIMENTAL_METHODOLOGY.md", "Ablation study report": "ABLATION_STUDY.md", "Evidence verification report": "artifacts/fixture-study-001/evidence.json" };

export function Reports() {
  const d = useData();
  const live = d.mode === "live";
  const runs = [...d.filtered].sort((a, b) => (b.started_at ?? "").localeCompare(a.started_at ?? ""));
  const link = (r: RunSummary, fmt: "json" | "csv") => live ? `/api/runs/${encodeURIComponent(r.run_id)}/export/${fmt}` : undefined;
  // A live HTML report is fetched and downloaded, as in Coverage: navigating to it would leave the dashboard for the
  // server's raw JSON error when the run has not written report.html yet. One download at a time.
  const [htmlBusy, setHtmlBusy] = useState<string | null>(null);
  const [htmlError, setHtmlError] = useState<string | null>(null);
  const downloadHtml = (runId: string) => {
    if (htmlBusy) return;
    setHtmlError(null);
    setHtmlBusy(runId);
    void downloadRunReport(runId).then(setHtmlError, () => setHtmlError("The HTML report could not be downloaded.")).finally(() => setHtmlBusy(null));
  };
  const researchOk = (path: string) => !!d.research?.artifacts.find((a) => a.path === path && a.servable);
  return <Page title="Reports" description="Report types HYDRA can produce today, and exports for each assessment. Reports keep raw evidence and methodology sections; nothing is removed for presentation.">
    {d.summariesState === "error" && <Callout tone="bad" title="Assessment index unavailable">{d.summariesError}</Callout>}
    <section className="card"><header className="card-head"><div><h2>Report types</h2><span className="card-unit">availability reflects implemented exports</span></div></header>
      <div className="table-scroll"><table className="dt"><thead><tr><th>Report</th><th>Formats</th><th>Availability</th><th>Where</th></tr></thead>
        <tbody>{TYPES.map((t) => { const path = RESEARCH_PATH[t.name]; return <tr key={t.name}><td><b>{t.name}</b><div className="muted text-[12px]">{t.what}</div></td><td className="text-[12.5px]">{t.formats}</td>
          <td>{t.avail === "available" ? <Tag tone="good" icon="check">In dashboard</Tag> : t.avail === "cli" ? <Tag tone="info">CLI / workspace</Tag> : <Tag tone="violet">Research artifact</Tag>}</td>
          <td className="text-[12.5px]">{path && live && researchOk(path) ? <a href={artifactHref(path)} target="_blank" rel="noreferrer noopener" className="mono">{path}</a> : <span className={path ? "mono" : ""}>{t.how}</span>}</td></tr>; })}</tbody></table></div></section>
    {!live && <Callout tone="info" title="Offline report">This page is itself the HTML report for {d.view?.run.id}. JSON and CSV exports below are generated in the browser from the embedded data.</Callout>}
    {htmlError && <Callout tone="bad" title="HTML report not downloaded">{htmlError}</Callout>}
    <section className="card"><header className="card-head"><div><h2>Assessment reports</h2><span className="card-unit">{runs.length} assessments in scope</span></div></header>
      <DataTable label="Assessment reports" rows={runs} resetKey={JSON.stringify(d.filters)} rowKey={(r) => r.run_id} empty={d.summariesState === "loading" ? "Loading assessments…" : d.summariesState === "error" ? "The assessment index could not be loaded." : "No assessments in scope."}
        columns={[
          { key: "id", label: "Assessment", required: true, sort: (r) => r.run_id, render: (r) => <span className="mono">{r.run_id}</span> },
          { key: "target", label: "Target", sort: (r) => r.model ?? "", render: (r) => r.model ?? "—" },
          { key: "type", label: "Type", render: () => "Security assessment" },
          { key: "date", label: "Created", sort: (r) => r.finished_at ?? r.started_at ?? "", render: (r) => (r.finished_at ?? r.started_at) ? new Date((r.finished_at ?? r.started_at)!).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "—" },
          { key: "status", label: "Run status", render: (r) => <Verdict value={r.status ?? null} /> },
          { key: "exp", label: "Export", render: (r) => live ? <span className="flex flex-wrap gap-1.5">
            <button type="button" className="tool-btn" disabled={htmlBusy !== null} aria-busy={htmlBusy === r.run_id} onClick={() => downloadHtml(r.run_id)} title="Self-contained HTML report (written when the run finishes)">{htmlBusy === r.run_id ? "HTML…" : "HTML"}</button><a className="tool-btn" href={link(r, "json")}>JSON</a><a className="tool-btn" href={link(r, "csv")}>CSV</a></span>
            : r.run_id === d.view?.run.id ? <span className="flex gap-1.5">{(["json", "csv", "html"] as const).map((f) => <button key={f} type="button" className="tool-btn" onClick={() => void exportFindings(d.view!, f, false)}>{f.toUpperCase()}</button>)}</span> : <span className="muted">not embedded</span> },
        ]} />
      <footer className="card-foot">Exports escape spreadsheet formulas and render evidence as inert text. Reports render on desktop and mobile; print styles hide navigation.</footer></section>
  </Page>;
}
