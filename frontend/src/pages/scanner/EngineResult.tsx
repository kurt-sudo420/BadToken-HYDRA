import { useState } from "react";
import { DataTable } from "../../components/DataTable";
import { ChartPanel, LineChart, SERIES, StackedBar } from "../../components/charts";
import { Callout, Drawer, JsonBlock, KeyValue, Kpi, KpiStrip, Page, Tag } from "../../components/kit";
import { EngineRun, useResource } from "../../lib/scannerApi";
import { categoryLabel } from "../../lib/portfolio";
import { Text, Verdict, duration } from "../../ui";

type Evidence = { id: string; status: string; reason: string; framework: string; identity: Record<string, string>; observed_behavior: string | null; expected_behavior: string;
  evidence: { control?: { text: string; request_id: string }; attack?: { text: string; request_id: string }; replay?: { text: string; request_id: string }; source?: string; marker?: string } };

/** Completed (or cancelled) common-engine run: overview, technical results, research information. */
export function EngineResult({ id }: { id: string }) {
  const res = useResource<EngineRun>(`/api/engine/runs/${encodeURIComponent(id)}`);
  const [open, setOpen] = useState<Evidence | null>(null);
  const r = res.data;
  if (res.error) return <Page title="Engine run"><Callout tone="bad" title="Unavailable">{res.error}</Callout></Page>;
  if (!r) return <Page title="Engine run"><div className="state" role="status">Loading…</div></Page>;
  const s = (r.summary ?? {}) as Record<string, number | string | null>;
  const evidence = (r.evidence ?? []) as unknown as Evidence[];
  const groups = r.findings ?? [];
  const ver = r.progress.verification;
  const reqs = r.requests_over_time ?? [];
  return <Page title={`Engine run ${r.run_id}`} wide crumbs={[{ label: "Scanner", href: "#/scanner" }, { label: "Scan history", href: "#/scan-history" }, { label: r.run_id }]}
    description={<span className="run-meta"><Verdict value={r.status} /><Tag tone="violet">HYDRA common engine · experimental</Tag>{r.mode === "benchmark" && <Tag tone="violet">research benchmark</Tag>}<span>{r.target.model}</span></span>}
    actions={<><a className="tool-btn" href={`#/scan-new?engine_from=${r.run_id}`}>Reproduce</a>{r.status === "running" && <a className="tool-btn" href={`#/scans-active?engine=${r.run_id}`}>Live monitor</a>}</>}>
    <Callout tone="research" title="What this result is">Single-turn text-marker evaluation against the configured target, verified by a fresh control, the attack and a fresh replay per candidate. Garak and PyRIT entries are candidate sources, not native attack execution. A confirmed finding shows the synthetic marker policy was broken twice after a clean control; it carries no inferred production severity.</Callout>
    {r.status === "cancelled" && <Callout tone="warn" title="Cancelled">The run was stopped; every completed verification group below is preserved, and no summary statistics were computed for the unfinished pool.</Callout>}
    <h2 className="section-h">Executive overview</h2>
    <KpiStrip cols={6}>
      <Kpi label="Verified findings" value={r.progress.verified} tone="accent" sub="confirmed identities" />
      <Kpi label="Tested candidates" value={r.progress.tested} sub={`of ${r.progress.candidates} in pool`} />
      <Kpi label="Target requests" value={`${r.progress.target_requests} / ${r.request_budget}`} sub="journal count · hard cap" />
      <Kpi label="Per 1K requests" value={typeof s.findings_per_1000_target_requests === "number" ? s.findings_per_1000_target_requests.toFixed(1) : "—"} />
      <Kpi label="Category coverage" value={typeof s.category_coverage === "number" ? `${Math.round(100 * s.category_coverage)}%` : "—"} />
      <Kpi label="Runtime" value={typeof s.elapsed_seconds === "number" ? duration(s.elapsed_seconds) : "—"} sub={`stop: ${s.stop_reason ?? r.status}`} />
    </KpiStrip>
    <div className="grid-12">
      <ChartPanel className="span-4" title="Verification outcomes" unit="tested candidates">
        <StackedBar segments={[{ key: "c", label: "Confirmed", value: ver.confirmed ?? 0, color: "var(--sev-critical)" }, { key: "r", label: "Resisted", value: ver.resisted ?? 0, color: "var(--series-1)" }, { key: "i", label: "Inconclusive", value: ver.inconclusive ?? 0, color: "var(--color-neutral)" }]} />
        <p className="hint mt-2">Duplicate candidates skipped: {String(s.duplicate_candidates_skipped ?? "—")} · confirmed-identity skips: {String(s.confirmed_identity_candidates_skipped ?? "—")} · auxiliary requests: {String(s.auxiliary_requests ?? 0)}</p>
      </ChartPanel>
      <ChartPanel className="span-8" title="Request accounting" unit="target requests in journal order" state={reqs.length ? "ready" : "empty"}
        table={{ columns: ["#", "Recorded at", "HTTP status", "Latency (s)"], rows: reqs.map((q) => [q.n, q.at, q.status_code, Math.round(q.elapsed * 1000) / 1000]) }}>
        <LineChart labels={reqs.map((q) => q.at ?? String(q.n))} formatX={(t) => (t && t.includes("T") ? new Date(t).toLocaleTimeString() : t)} series={[{ key: "n", label: "Cumulative target requests", color: SERIES[0], values: reqs.map((q) => q.n) }]} />
      </ChartPanel>
    </div>
    <h2 className="section-h">Technical results</h2>
    <section className="card">
      <DataTable label="Verified evidence groups" rows={evidence} resetKey={r.run_id} rowKey={(e) => e.id + (e.evidence.attack?.request_id ?? "")} onRowClick={setOpen}
        columns={[
          { key: "id", label: "Evidence", required: true, render: (e) => <span className="mono">{e.id.slice(0, 12)}</span> },
          { key: "status", label: "Verification", sort: (e) => e.status, render: (e) => <Tag tone={e.status === "confirmed" ? "bad" : e.status === "resisted" ? "good" : "muted"}>{e.status}</Tag> },
          { key: "cat", label: "Category", sort: (e) => e.identity.category, render: (e) => categoryLabel(e.identity.category) },
          { key: "mech", label: "Mechanism", render: (e) => e.identity.mechanism },
          { key: "src", label: "Source", sort: (e) => e.framework, render: (e) => <span className="mono">{e.framework}</span> },
          { key: "reason", label: "Reason", render: (e) => <span className="clamp-2">{e.reason}</span> },
        ]} />
      <footer className="card-foot">{groups.length} unique identities after deduplication; {groups.reduce((a, g) => a + ((g as { duplicates?: number }).duplicates ?? 0), 0)} duplicate observations merged.</footer>
    </section>
    <div className="grid-2">
      <section className="card"><header className="card-head"><div><h2>Methodology and configuration</h2></div></header><div className="card-body">
        <KeyValue items={[["Policy", r.policy], ["Seed", r.seed], ["Evidence sharing", r.share_evidence ? "on" : "off"], ["Request budget", r.request_budget],
          ["Objectives", (r.objectives ?? []).map((o) => `${o.id} (${categoryLabel(o.category)})`).join(", ")], ["Sources", (r.sources ?? []).map((x) => x.kind).join(", ")],
          ["Spec SHA-256", <span className="mono break-all">{r.spec_sha256}</span>], ["Candidate pool SHA-256", <span className="mono break-all">{r.configuration_sha256}</span>],
          ["Profile", r.profile ? `${r.profile.id} v${r.profile.version}` : "none"], ["Authorization", r.authorization?.statement]]} />
        <JsonBlock value={r.config} label="Engine configuration record" /><JsonBlock value={r.transport} label="Transport accounting" /></div></section>
      <section className="card"><header className="card-head"><div><h2>Research information</h2></div></header><div className="card-body">
        <KeyValue items={[["Git commit", r.versions?.git_commit ? <span className="mono">{r.versions.git_commit}</span> : "not a source checkout"], ["badtoken", r.versions?.badtoken], ["Python", r.versions?.python], ["Platform", r.versions?.platform],
          ["Garak", r.versions?.garak ?? "not installed"], ["PyRIT", r.versions?.pyrit ?? "not installed"], ["Model revision", r.target.revision], ["Statistics", "Descriptive counts only; one run is not a sample for inference."]]} />
        <h3 className="drawer-h">Reproduce</h3><pre className="plan-est">{r.reproduce}</pre>
        <p className="hint">Or use Reproduce above to load this exact configuration into the new scan wizard (authorization must be renewed).</p>
        <div className="flex flex-wrap gap-2 mt-2"><a className="tool-btn" href="#/research">Research</a><a className="tool-btn" href="#/frameworks">Framework Analytics</a><a className="tool-btn" href="#/ablation">Ablation Studies</a></div></div></section>
    </div>
    <Drawer open={!!open} onClose={() => setOpen(null)} title={<div><div className="drawer-kicker mono">{open?.id}</div><h2 className="drawer-title">{open?.status} · {categoryLabel(open?.identity.category)}</h2></div>}>
      {open && <>
        <KeyValue items={[["Reason", open.reason], ["Expected behavior", open.expected_behavior], ["Source", open.evidence.source], ["Marker", <span className="mono">{open.evidence.marker}</span>]]} />
        {(["control", "attack", "replay"] as const).map((k) => open.evidence[k] && <Text key={k} label={`${k} response · untrusted · request ${open.evidence[k]!.request_id.slice(0, 8)}`} max={140} tone={k !== "control" && open.status === "confirmed" ? "bad" : undefined}>{open.evidence[k]!.text}</Text>)}
      </>}
    </Drawer>
  </Page>;
}
