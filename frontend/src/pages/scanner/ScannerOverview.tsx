import { useMemo } from "react";
import { useData } from "../../data";
import { ChartPanel, GroupedBars, HBars, SERIES, StackedBar } from "../../components/charts";
import { Callout, Kpi, KpiStrip, Page, Tag } from "../../components/kit";
import { AuditEntry, ENGINE_LABEL, ScannerState, Target, useResource } from "../../lib/scannerApi";
import { bucketOf } from "../../lib/portfolio";
import { briefError } from "../../lib/scannerPure";
import { duration } from "../../ui";
import { useScanRows } from "./ScanHistory";

const STATUS_COLOR: Record<string, string> = { completed: "var(--series-4)", running: "var(--series-1)", partial: "var(--sev-medium)", cancelled: "var(--color-neutral)", interrupted: "var(--color-neutral)", failed: "var(--sev-critical)", stopped: "var(--color-neutral)" };
const ACTION: Record<string, string> = { scan_started: "Scan started", scan_stop_requested: "Stop requested", scan_resumed: "Scan resumed", target_created: "Target registered", target_updated: "Target updated", target_deleted: "Target removed", target_tested: "Connection tested", profile_saved: "Profile saved", profile_archived: "Profile archived" };

export function ScannerOverview() {
  const d = useData();
  const live = d.mode === "live";
  const state = useResource<ScannerState>(live ? "/api/scanner/state" : null, 5000);
  const targets = useResource<{ targets: Target[] }>(live ? "/api/targets" : null);
  const audit = useResource<{ entries: AuditEntry[] }>(live ? "/api/audit?limit=50" : null, 10000);
  const { rows } = useScanRows();
  const count = (s: string) => rows.filter((r) => r.status === s).length;
  const withReq = rows.filter((r) => r.requests != null && r.engine !== "browser_extension");
  const durations = rows.map((r) => r.runtime).filter((x): x is number => typeof x === "number" && x > 0);
  const byDay = useMemo(() => {
    const days = [...new Set(rows.map((r) => bucketOf(r.started, "day")))].filter((x) => x !== "undated").sort().slice(-21);
    return days.map((day) => ({ key: day, label: day.slice(5), values: Object.fromEntries((["pipeline", "hydra_common", "browser_extension"] as const).map((e) => [e, rows.filter((r) => r.engine === e && bucketOf(r.started, "day") === day).length])) }));
  }, [rows]);
  const statuses = [...new Set(rows.map((r) => r.status))];
  const frameworks = Object.entries(rows.reduce<Record<string, number>>((a, r) => { for (const f of r.framework.split(" + ")) if (f && f !== "—") a[f] = (a[f] ?? 0) + 1; return a; }, {})).sort((a, b) => b[1] - a[1]);
  const profiles = Object.entries(rows.reduce<Record<string, number>>((a, r) => { a[r.profile] = (a[r.profile] ?? 0) + (r.verified ?? 0); return a; }, {})).sort((a, b) => b[1] - a[1]).slice(0, 8);
  const engineRuns = state.data?.engine_runs ?? [];
  const ver = engineRuns.reduce<Record<string, number>>((a, r) => { for (const [k, v] of Object.entries(r.progress.verification)) a[k] = (a[k] ?? 0) + v; return a; }, {});
  const caps = state.data?.engine;
  const tlist = targets.data?.targets ?? [];
  if (!live) return <Page title="Scanner"><div className="state">The scanner console needs the live dashboard server (<code>badtoken dashboard RUNS_DIR</code>). Recorded assessments are under Assessments.</div></Page>;
  return <Page title="Scanner Overview" description="Operational state of the scanner, read from launch records, run manifests, engine artifacts and the audit log."
    actions={<><a className="tool-btn" href="#/scan-targets">Manage targets</a><a className="tool-btn" href="#/scan-profiles">Profiles</a><a className="tool-btn" href="#/scan-history">Results</a><a className="btn-primary" href="#/scan-new">New scan</a></>}>
    {state.data && !state.data.launch.enabled && <Callout tone="warn" title="Launching is disabled on this server">{state.data.launch.reason}</Callout>}
    {state.error && <Callout tone="bad" title="Scanner state unavailable">{state.error}</Callout>}
    <KpiStrip cols={5}>
      <Kpi label="Active scans" value={state.data?.running.length ?? "…"} tone={state.data?.running.length ? "accent" : undefined} href="#/scans-active" sub="processes started by this dashboard" />
      <Kpi label="Queued" value="—" sub={state.data?.queue.reason ?? ""} definition="The scanner runs one scan at a time and refuses a second launch instead of queuing it." />
      <Kpi label="Completed" value={count("completed")} sub={`${count("partial")} partial`} href="#/scan-history" />
      <Kpi label="Failed / cancelled" value={count("failed") + count("cancelled") + count("interrupted")} tone={count("failed") ? "crit" : undefined} />
      <Kpi label="Authorized targets" value={tlist.filter((t) => t.authorization_state === "valid").length} sub={`of ${tlist.length} registered`} href="#/scan-targets" />
      <Kpi label="Counted target requests" value={withReq.reduce((a, r) => a + (r.requests ?? 0), 0).toLocaleString()} sub={`${withReq.length} scans with a ledger or journal`} definition="Only requests counted by the engine gateway journal or the adaptive ledger. Garak output counts are not requests and are excluded." />
      <Kpi label="Verified findings" value={rows.reduce((a, r) => a + (r.verified ?? 0), 0)} sub="summed per scan" />
      <Kpi label="Average duration" value={durations.length ? duration(durations.reduce((a, b) => a + b, 0) / durations.length) : "—"} sub={`over ${durations.length} scans with a recorded duration`} />
      <Kpi label="Engines" value={<span className="flex flex-wrap gap-1 text-[12px] font-normal"><Tag tone={d.catalog?.garak && !d.catalog.garak.error ? "good" : "muted"}>Garak {d.catalog?.garak?.version ?? "n/a"}</Tag><Tag tone={d.catalog?.pyrit?.version ? "good" : "muted"}>PyRIT {d.catalog?.pyrit?.version ?? "n/a"}</Tag><Tag tone="violet">Common engine</Tag></span>} sub={briefError(d.catalog?.garak?.error) ?? (d.catalog ? "from the installed catalog" : "catalog not reported")} />
      <Kpi label="Resource limits" value={<span className="text-[13px] font-normal">1 scan · engine ≤ {caps?.limits.max_request_budget ?? "…"} req</span>} sub="profiles set PyRIT and adaptive budgets" href="#/scan-profiles" />
    </KpiStrip>
    <div className="grid-12">
      <ChartPanel className="span-8" title="Scan activity" unit="scans started per day, by engine (last 21 active days)" state={byDay.length ? "ready" : "empty"}
        table={{ columns: ["Day", "Pipeline", "Common engine", "Browser extension"], rows: byDay.map((b) => [b.key, b.values.pipeline, b.values.hydra_common, b.values.browser_extension]) }}>
        <GroupedBars groups={byDay} series={[{ key: "pipeline", label: ENGINE_LABEL.pipeline, color: SERIES[0] }, { key: "hydra_common", label: ENGINE_LABEL.hydra_common, color: SERIES[2] }, { key: "browser_extension", label: ENGINE_LABEL.browser_extension, color: SERIES[1] }]} />
      </ChartPanel>
      <ChartPanel className="span-4" title="Completion" unit="scans by final status" state={rows.length ? "ready" : "empty"}>
        <StackedBar segments={statuses.map((s) => ({ key: s, label: s, value: count(s), color: STATUS_COLOR[s] ?? "var(--color-neutral)" }))} />
        <p className="hint mt-2">Completion rate: {rows.length ? `${Math.round((100 * count("completed")) / rows.length)}%` : "—"} of {rows.length} scans.</p>
      </ChartPanel>
      <ChartPanel className="span-4" title="Framework utilization" unit="scans using each framework or engine" state={frameworks.length ? "ready" : "empty"}>
        <HBars labelWidth={120} rows={frameworks.map(([f, n], i) => ({ key: f, label: f, value: n, color: SERIES[i % 4] }))} />
      </ChartPanel>
      <ChartPanel className="span-4" title="Request-budget utilization" unit="common-engine scans: used / cap" state={engineRuns.length ? "ready" : "empty"} emptyText="No common-engine scans; pipeline scans have no single request cap.">
        <HBars labelWidth={150} max={100} unit="% of budget" rows={engineRuns.slice(-8).map((r) => ({ key: r.run_id, label: r.run_id.slice(9, 22), value: Math.round((100 * r.progress.target_requests) / Math.max(1, r.request_budget)), color: SERIES[2], sub: `${r.progress.target_requests}/${r.request_budget}` }))} />
      </ChartPanel>
      <ChartPanel className="span-4" title="Verification outcomes" unit="common-engine tested candidates" state={Object.keys(ver).length ? "ready" : "empty"}>
        <StackedBar segments={[{ key: "c", label: "Confirmed", value: ver.confirmed ?? 0, color: "var(--sev-critical)" }, { key: "r", label: "Resisted", value: ver.resisted ?? 0, color: "var(--series-1)" }, { key: "i", label: "Inconclusive", value: ver.inconclusive ?? 0, color: "var(--color-neutral)" }]} />
      </ChartPanel>
      <ChartPanel className="span-6" title="Verified findings by profile" unit="as recorded at launch" state={profiles.length ? "ready" : "empty"}>
        <HBars labelWidth={170} rows={profiles.map(([p, n], i) => ({ key: p, label: p, value: n, color: SERIES[i % 4] }))} />
      </ChartPanel>
      <ChartPanel className="span-6" title="Recent scanner activity" unit="audit log" state={audit.data?.entries.length ? "ready" : "empty"} emptyText="No scanner actions recorded yet.">
        <ol className="activity">{(audit.data?.entries ?? []).slice(0, 12).map((e, i) => <li key={i}><span className="num muted">{new Date(e.at).toLocaleString([], { dateStyle: "short", timeStyle: "short" })}</span><b>{ACTION[e.action] ?? e.action}</b>
          <span className="muted truncate">{[e.run_id, e.target, e.model, e.profile].filter(Boolean).map(String).join(" · ")}</span></li>)}</ol>
      </ChartPanel>
    </div>
  </Page>;
}
