import { useMemo, useState } from "react";
import { useData } from "../../data";
import { DataTable } from "../../components/DataTable";
import { Callout, MultiSelect, Page, Tag } from "../../components/kit";
import { AuditEntry, BrowserScan, ENGINE_LABEL, ScannerState, useResource } from "../../lib/scannerApi";
import { Verdict, duration } from "../../ui";

export interface ScanRow { id: string; engine: "pipeline" | "hydra_common" | "browser_extension"; target: string; model: string; framework: string; profile: string; status: string;
  verified: number | null; requests: number | null; runtime: number | null; started: string; version: string; href: string; reproduce: string | null }

/** One list of every scan the dashboard can see: pipeline runs, common-engine runs and browser-extension scans. */
export function useScanRows() {
  const d = useData();
  const live = d.mode === "live";
  const state = useResource<ScannerState>(live ? "/api/scanner/state" : null);
  const browser = useResource<{ scans: BrowserScan[] }>(live ? "/api/browser-scans" : null);
  const audit = useResource<{ entries: AuditEntry[] }>(live ? "/api/audit?limit=1000" : null);
  const profileOf = useMemo(() => new Map((audit.data?.entries ?? []).filter((e) => e.action === "scan_started").map((e) => [String(e.run_id), String((e.profile_ref as { id?: string } | null)?.id ?? e.profile ?? e.policy ?? "")])), [audit.data]);
  const rows = useMemo<ScanRow[]>(() => [
    ...d.summaries.map((s) => ({ id: s.run_id, engine: "pipeline" as const, target: s.model ?? "—", model: s.model ?? "—", framework: (s.frameworks ?? []).join(" + "),
      profile: profileOf.get(s.run_id) || (s.experiment ? `experiment ${s.experiment}` : "CLI / not recorded"), status: s.status ?? "unknown", verified: s.confirmed ?? 0,
      requests: s.engine_target_requests ?? null, runtime: s.duration_seconds ?? null, started: s.started_at ?? "", version: s.revision ?? "—", href: "#/run", reproduce: `#/scan-new?from=${s.run_id}` })),
    ...(state.data?.engine_runs ?? []).map((r) => ({ id: r.run_id, engine: "hydra_common" as const, target: r.target.endpoint ?? "—", model: r.target.model ?? "—", framework: "common engine",
      profile: r.profile ? `${r.profile.id} v${r.profile.version}` : `${r.mode ?? "assessment"} · ${r.policy}`, status: r.status, verified: r.progress.verified, requests: r.progress.target_requests,
      runtime: typeof r.summary?.elapsed_seconds === "number" ? (r.summary.elapsed_seconds as number) : null, started: r.created_at, version: r.versions?.git_commit?.slice(0, 10) ?? r.versions?.badtoken ?? "—",
      href: `#/engine-run/${r.run_id}`, reproduce: `#/scan-new?engine_from=${r.run_id}` })),
    ...(browser.data?.scans ?? []).map((b) => ({ id: b.id, engine: "browser_extension" as const, target: b.target ?? "—", model: "web application", framework: b.framework ?? "—", profile: b.profile ?? "—",
      status: b.status, verified: b.verified, requests: b.reserved, runtime: null, started: b.created_at ?? b.modified_at, version: "—", href: `#/browser-scanner?scan=${encodeURIComponent(b.id)}`, reproduce: null })),
  ], [d.summaries, state.data, browser.data, profileOf]);
  return { rows, loading: state.loading, error: state.error ?? browser.error };
}

export function ScanHistory() {
  const d = useData();
  const { rows, error } = useScanRows();
  const [engine, setEngine] = useState<string[]>([]), [status, setStatus] = useState<string[]>([]), [q, setQ] = useState("");
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const shown = rows.filter((r) => (!engine.length || engine.includes(r.engine)) && (!status.length || status.includes(r.status)) && (!q || `${r.id} ${r.model} ${r.target} ${r.profile}`.toLowerCase().includes(q.toLowerCase())));
  const pickedRows = rows.filter((r) => picked.has(r.id));
  const comparable = pickedRows.length === 2 && pickedRows.every((r) => r.engine === "pipeline");
  return <Page title="Scan history" crumbs={[{ label: "Scanner", href: "#/scanner" }, { label: "Scan history" }]}
    description="Every scan this dashboard can see, across the stable pipeline, the experimental common engine and the browser extension. Reproduce loads a scan's original configuration into the wizard; authorization must be renewed.">
    {error && <Callout tone="bad" title="Some scan sources are unavailable">{error}</Callout>}
    {pickedRows.length === 2 && <Callout tone={comparable ? "info" : "warn"} title={comparable ? "Compare these two pipeline runs" : "These scans are not directly comparable"}>
      {comparable ? <a href={`#/compare?a=${encodeURIComponent(pickedRows[0].id)}`} onClick={() => d.selectRun(pickedRows[1].id)}>Open the checked comparison (blocking checks run first)</a> : "Comparisons are supported between two stable pipeline runs; engines record different units."}</Callout>}
    <section className="card">
      <DataTable label="Scan history" rows={shown} resetKey={JSON.stringify([engine, status, q])} rowKey={(r) => r.id} selectable selected={picked} onSelect={setPicked}
        onRowClick={(r) => { if (r.engine === "pipeline") d.selectRun(r.id); if (r.href) location.hash = r.href; }} initialSort={{ key: "started", dir: "desc" }}
        toolbar={<><input className="select" placeholder="Search scans" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search scans" />
          <MultiSelect label="Engine" options={["pipeline", "hydra_common", "browser_extension"]} value={engine} onChange={setEngine} format={(e) => ENGINE_LABEL[e] ?? e} />
          <MultiSelect label="Status" options={[...new Set(rows.map((r) => r.status))].sort()} value={status} onChange={setStatus} /></>}
        columns={[
          { key: "id", label: "Scan ID", required: true, sort: (r) => r.id, render: (r) => <span className="mono">{r.id.slice(0, 24)}</span> },
          { key: "engine", label: "Engine", sort: (r) => r.engine, render: (r) => <Tag tone={r.engine === "hydra_common" ? "violet" : r.engine === "browser_extension" ? "warn" : "good"}>{ENGINE_LABEL[r.engine]}</Tag> },
          { key: "target", label: "Target", sort: (r) => r.target, render: (r) => <span className="mono">{r.target.slice(0, 40)}</span>, hidden: true },
          { key: "model", label: "Model", sort: (r) => r.model, render: (r) => r.model },
          { key: "fw", label: "Framework", render: (r) => r.framework },
          { key: "profile", label: "Profile", sort: (r) => r.profile, render: (r) => r.profile },
          { key: "status", label: "Status", sort: (r) => r.status, render: (r) => <Verdict value={r.status} /> },
          { key: "verified", label: "Verified", align: "right", sort: (r) => r.verified, render: (r) => r.verified ?? "—" },
          { key: "requests", label: "Actual requests", align: "right", sort: (r) => r.requests, render: (r) => r.requests ?? <span className="muted" title="This run has no request ledger">—</span>, title: "Target requests counted by a ledger or gateway journal; blank when the run did not record one" },
          { key: "runtime", label: "Runtime", align: "right", sort: (r) => r.runtime, render: (r) => duration(r.runtime) },
          { key: "started", label: "Started", sort: (r) => r.started, render: (r) => (r.started ? new Date(r.started).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "—") },
          { key: "version", label: "Engine version", hidden: true, render: (r) => <span className="mono">{r.version}</span> },
          { key: "repro", label: "", render: (r) => (r.reproduce && d.mode === "live" ? <a className="link-sm" href={r.reproduce} onClick={(e) => e.stopPropagation()}>Reproduce</a> : null) },
        ]} />
      <footer className="card-foot">Browser-extension scans are listed read-only from the broker's directory; open their reports from the extension. Pipeline reproduction needs the run to have been launched from the dashboard (its request is recorded).</footer>
    </section>
  </Page>;
}
