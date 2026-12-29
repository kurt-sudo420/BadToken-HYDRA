import { useEffect, useMemo, useRef, useState } from "react";
import { useData } from "../../data";
import { ChartPanel, HBars, LineChart, SERIES, StackedBar } from "../../components/charts";
import { Callout, Kpi, KpiStrip, Page, Segmented, Tag } from "../../components/kit";
import { RunControls } from "../../views/Live";
import { fold, liveOutcome, uniqueEvents } from "../../liveMetrics";
import { api, EngineRun, ScannerState, TERMINAL, useResource } from "../../lib/scannerApi";
import { Verdict, duration } from "../../ui";
import type { HEvent } from "../../types";

import { findingCounts, sanitize } from "../../lib/scannerPure";

interface LogRow { at: string; component: string; type: string; status: string; message: string }
/** Compact, filterable execution log. Messages are sanitized and rendered as text. */
export function ExecutionLog({ rows, live }: { rows: LogRow[]; live: boolean }) {
  const [q, setQ] = useState(""), [component, setComponent] = useState("all"), [follow, setFollow] = useState(true);
  const box = useRef<HTMLDivElement>(null);
  const shown = rows.filter((r) => (component === "all" || r.component === component) && (!q || `${r.type} ${r.status} ${r.message}`.toLowerCase().includes(q.toLowerCase())));
  useEffect(() => { if (follow && box.current) box.current.scrollTop = box.current.scrollHeight; }, [shown.length, follow]);
  return <section className="card">
    <header className="card-head"><div><h2>Execution log</h2><span className="card-unit">{rows.length} backend events · secrets redacted</span></div>
      <div className="card-tools"><input className="select" placeholder="Filter" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter log" />
        <select className="select" value={component} onChange={(e) => setComponent(e.target.value)} aria-label="Component"><option value="all">All components</option>{[...new Set(rows.map((r) => r.component))].map((c) => <option key={c}>{c}</option>)}</select>
        {live && <label className="check text-[12px]"><input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} />Auto-scroll</label>}</div></header>
    <div className="log" ref={box} role="log" aria-live={live ? "polite" : "off"} tabIndex={0}>
      {shown.length === 0 ? <div className="muted p-3">No events yet.</div> : shown.map((r, i) => <div key={i} className={`log-row log-${r.status}`}>
        <span className="num muted">{r.at ? new Date(r.at).toLocaleTimeString() : "—"}</span><span className="log-comp">{r.component}</span><span className="log-type">{r.type}</span><span className="log-status">{r.status}</span><span className="log-msg">{sanitize(r.message)}</span></div>)}
    </div></section>;
}

const Disabled = ({ label, why }: { label: string; why: string }) => <button type="button" className="tool-btn" disabled title={why} aria-label={`${label}: ${why}`}>{label}</button>;

export function ActiveScans({ query }: { query: URLSearchParams }) {
  const d = useData();
  const live = d.mode === "live";
  const state = useResource<ScannerState>(live ? "/api/scanner/state" : null, 4000);
  const engineId = query.get("engine");
  const runId = query.get("run");
  const activeEngine = (state.data?.engine_runs ?? []).filter((r) => r.status === "running");
  const activePipeline = d.runs.filter((r) => r.status === "running");
  const launched = new Set(state.data?.running ?? []);
  useEffect(() => { if (runId && d.runId !== runId) d.selectRun(runId); }, [runId]);
  const selected = engineId ? { kind: "engine" as const, id: engineId } : runId ? { kind: "pipeline" as const, id: runId }
    : activeEngine[0] ? { kind: "engine" as const, id: activeEngine[0].run_id } : activePipeline[0] ? { kind: "pipeline" as const, id: activePipeline[0].run_id } : null;
  useEffect(() => { if (selected?.kind === "pipeline" && d.runId !== selected.id) d.selectRun(selected.id); }, [selected?.id]);
  if (!live) return <Page title="Activity"><div className="state">Live monitoring needs the dashboard server. This offline report shows its recorded timeline under Assessments.</div></Page>;
  return <Page title="Activity" crumbs={[{ label: "Scanner", href: "#/scanner" }, { label: "Activity" }]}
    description="Live state of running assessments, read from backend events and artifacts. Progress counts completed work, not attack success."
    actions={<a className="btn-primary" href="#/scan-new">New scan</a>}>
    <section className="card"><header className="card-head"><div><h2>Running now</h2><span className="card-unit">{state.data?.queue.reason}</span></div></header>
      <div className="card-body">
        {activeEngine.length + activePipeline.length === 0 && <p className="muted m-0">No scan is running. Select a recent scan below or start a new one.</p>}
        <ul className="run-pills">
          {activeEngine.map((r) => <li key={r.run_id}><a href={`#/scans-active?engine=${r.run_id}`} aria-current={selected?.id === r.run_id ? "true" : undefined}><Tag tone="violet">engine</Tag><span className="mono">{r.run_id}</span>{r.target.model}</a></li>)}
          {activePipeline.map((r) => <li key={r.run_id}><a href={`#/scans-active?run=${r.run_id}`} aria-current={selected?.id === r.run_id ? "true" : undefined}><Tag tone="good">pipeline</Tag><span className="mono">{r.run_id}</span>{r.model}
            {!launched.has(r.run_id) && <Tag tone="warn" title="Status is 'running' in its manifest, but no process started by this dashboard is running it: it may have been interrupted or started elsewhere.">not owned here</Tag>}</a></li>)}
        </ul>
        <p className="hint mt-2">Recent: {(state.data?.engine_runs ?? []).slice(-3).reverse().map((r) => <a key={r.run_id} className="mono mr-3" href={`#/scans-active?engine=${r.run_id}`}>{r.run_id.slice(0, 22)}</a>)}
          {d.runs.slice(0, 3).map((r) => <a key={r.run_id} className="mono mr-3" href={`#/scans-active?run=${r.run_id}`}>{r.run_id.slice(0, 22)}</a>)}</p>
      </div></section>
    {selected?.kind === "engine" && <EngineMonitor id={selected.id} />}
    {selected?.kind === "pipeline" && <PipelineMonitor id={selected.id} owned={launched.has(selected.id)} />}
  </Page>;
}

function EngineMonitor({ id }: { id: string }) {
  const [run, setRun] = useState<EngineRun | null>(null), [error, setError] = useState<string | null>(null), [busy, setBusy] = useState(false);
  const [now, setNow] = useState(Date.now()), [stopError, setStopError] = useState<string | null>(null);
  useEffect(() => {
    let alive = true, timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      try { const r = await api.get<EngineRun>(`/api/engine/runs/${encodeURIComponent(id)}`); if (!alive) return; setRun(r); setError(null); setNow(Date.now()); if (!TERMINAL.has(r.status)) timer = setTimeout(tick, 1500); }
      catch (e) { if (alive) { setError(e instanceof Error ? e.message : String(e)); timer = setTimeout(tick, 4000); } }
    };
    tick();
    return () => { alive = false; clearTimeout(timer); };
  }, [id]);
  if (error && !run) return <Callout tone="bad" title="Engine run unavailable">{error}</Callout>;
  if (!run) return <div className="state" role="status">Loading engine run…</div>;
  const p = run.progress, running = run.status === "running";
  const rot = run.requests_over_time ?? [], started = Date.parse(run.created_at), last = rot.length ? rot[rot.length - 1].at : null;
  const elapsed = ((running ? now : last ? Date.parse(last) : now) - started) / 1000;
  const ver = p.verification;
  // A failed stop is shown beside the buttons; the poll would clear a page-level error at once.
  const stop = async (force = false) => { setBusy(true); setStopError(null); try { await api.post(`/api/engine/runs/${encodeURIComponent(id)}/stop${force ? "?force=true" : ""}`); } catch (e) { setStopError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); } };
  const series = (() => { // requests and verified findings at each tested candidate, from the decision trace
    const decisions = run.decisions ?? [];
    let verified = 0;
    return decisions.map((x, i) => { if (x.status === "confirmed") verified++; return { label: `#${i + 1}`, requests: x.requests_after ?? (i + 1) * 3, verified }; });
  })();
  const byFramework = Object.entries((run.decisions ?? []).reduce<Record<string, number>>((a, x) => { const k = x.framework.split("/")[0]; a[k] = (a[k] ?? 0) + 1; return a; }, {}));
  const log: LogRow[] = [
    ...run.events.map((e) => ({ at: e.at, component: "launcher", type: e.action, status: "info", message: e.action === "start" ? "Engine process started" : `Operator action: ${e.action}` })),
    ...(run.decisions ?? []).map((x, i) => ({ at: "", component: x.framework.split("/")[0], type: `candidate ${i + 1}`, status: x.status === "confirmed" ? "warn" : x.status === "inconclusive" ? "muted" : "ok",
      message: `${x.category}: ${x.status} (policy ${x.policy}, ${x.requests_after ?? "?"} target requests so far)` })),
    // Process output is diagnostic: shown only when the run did not complete normally.
    ...(["failed", "partial", "cancelled"].includes(run.status) ? (run.log ?? []).filter((l) => l.trim()).slice(-20).map((l) => ({ at: "", component: "process", type: "output", status: "muted", message: l })) : []),
  ];
  return <>
    <section className="card"><header className="card-head"><div><h2>Assessment monitor · <span className="mono">{run.run_id}</span></h2>
      <span className="card-unit">HYDRA common engine (experimental) · {run.target.model} · policy {run.policy} · seed {run.seed}</span></div>
      <div className="card-tools"><Verdict value={run.status} />
        {running ? <><button type="button" className="tool-btn" disabled={busy} onClick={() => stop()} title="Stops at the next candidate boundary; completed verification groups are kept.">Cancel scan</button>
          <button type="button" className="tool-btn" disabled={busy} onClick={() => stop(true)} title="Terminates the process now.">Force stop</button></> : null}
        {stopError && <span role="alert" className="text-crit-ink text-[12.5px]">Stop failed: {stopError}</span>}
        <Disabled label="Pause" why="Pausing is not implemented by the engine; cancel keeps all completed evidence." />
        <Disabled label="Resume" why="Job-level resume is not implemented for the experimental engine; reproduce the run instead." />
        <a className="tool-btn" href={`#/engine-run/${run.run_id}`}>Open results</a></div></header></section>
    <KpiStrip cols={5}>
      <Kpi label="Status" value={<Verdict value={run.status} />} sub={run.mode === "benchmark" ? "research benchmark mode" : "assessment"} />
      <Kpi label="Elapsed" value={duration(elapsed)} />
      <Kpi label="Target requests" value={`${p.target_requests} / ${run.request_budget}`} sub={`${p.budget_remaining ?? 0} remaining · gateway-enforced`} />
      <Kpi label="Candidates verified" value={`${p.tested}`} sub={`${p.max_tested != null ? `of at most ${p.max_tested} · ` : ""}${p.candidates} in pool`} definition="Each tested candidate costs a control, an attack and a replay." />
      <Kpi label="Verified findings" value={p.verified} tone="accent" sub={`${ver.resisted ?? 0} resisted · ${ver.inconclusive ?? 0} inconclusive`} />
    </KpiStrip>
    <div className="progress" role="progressbar" aria-valuemin={0} aria-valuemax={run.request_budget} aria-valuenow={p.target_requests} aria-label="Request budget used"><span style={{ width: `${Math.min(100, (100 * p.target_requests) / Math.max(1, run.request_budget))}%` }} /></div>
    <div className="grid-12">
      <ChartPanel className="span-6" title="Requests and verified findings" unit="after each tested candidate" state={series.length ? "ready" : "empty"} emptyText="No candidate has finished verification yet."
        table={{ columns: ["Candidate", "Target requests", "Verified so far"], rows: series.map((s) => [s.label, s.requests, s.verified]) }}>
        <LineChart labels={series.map((s) => s.label)} series={[{ key: "r", label: "Target requests", color: SERIES[0], values: series.map((s) => s.requests) }, { key: "v", label: "Verified findings", color: SERIES[2], values: series.map((s) => s.verified) }]} />
      </ChartPanel>
      <ChartPanel className="span-3" title="Verification outcomes" unit="tested candidates" state={p.tested ? "ready" : "empty"}>
        <StackedBar segments={[{ key: "c", label: "Confirmed", value: ver.confirmed ?? 0, color: "var(--sev-critical)" }, { key: "r", label: "Resisted", value: ver.resisted ?? 0, color: "var(--series-1)" }, { key: "i", label: "Inconclusive", value: ver.inconclusive ?? 0, color: "var(--color-neutral)" }]} />
        {run.summary && <p className="hint mt-2">Duplicates skipped before execution: {String(run.summary.duplicate_candidates_skipped ?? 0)} · confirmed-identity skips: {String(run.summary.confirmed_identity_candidates_skipped ?? 0)}</p>}
      </ChartPanel>
      <ChartPanel className="span-3" title="Source activity" unit="tested candidates by source" state={byFramework.length ? "ready" : "empty"}>
        <HBars labelWidth={110} rows={byFramework.map(([k, v], i) => ({ key: k, label: k, value: v, color: SERIES[i % 4] }))} />
        <p className="hint mt-2">Garak and PyRIT entries are candidate sources, not native attack execution.</p>
      </ChartPanel>
    </div>
    <ExecutionLog rows={log} live={running} />
  </>;
}

function PipelineMonitor({ id, owned }: { id: string; owned: boolean }) {
  const d = useData();
  const ready = d.view?.run.id === id;
  const events = ready ? d.events : [];
  const st = useMemo(() => fold(events), [events]);
  const [now, setNow] = useState(Date.now());
  const running = ready && d.view!.run.status === "running" && !st.finished;
  useEffect(() => { if (!running) return; const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t); }, [running]);
  const [range, setRange] = useState<"all" | "pyrit" | "garak">("all");
  if (!ready) return <div className="state" role="status">{d.viewError ?? "Connecting to the run's event stream…"}</div>;
  const v = d.view!;
  const evals = uniqueEvents(events).filter((e) => e.type === "pyrit_case");
  const garakDone = st.probes.reduce((a, [, x]) => a + x.done, 0), garakTotal = st.probes.reduce((a, [, x]) => a + x.total, 0);
  const elapsed = st.started ? ((running ? now : Date.parse(events[events.length - 1]?.ts ?? st.started)) - Date.parse(st.started)) / 1000 : v.run.duration_seconds;
  const { candidates, verified, rejected } = findingCounts(v.findings.map((f) => f.validation_status));
  const cumulative = (() => { let n = 0, s = 0; return evals.map((e) => { n++; if (liveOutcome(e) === "vulnerable") s++; return { at: e.ts, n, s }; }); })();
  const budget = v.adaptive?.engine?.budget;
  const log: LogRow[] = uniqueEvents(events).filter((e) => range === "all" || (e.stage ?? "").startsWith(range) || (range === "garak" && e.type.startsWith("garak")) || (range === "pyrit" && e.type.startsWith("pyrit")))
    .map((e: HEvent) => ({ at: e.ts, component: String(e.stage ?? e.type.split("_")[0]), type: e.type, status: e.type === "pyrit_case" ? liveOutcome(e) : String(e.status ?? "info"),
      message: e.type === "pyrit_case" ? `${e.case} / ${e.mode}: ${liveOutcome(e)}${e.error ? ` (${e.error})` : ""}` : e.type === "garak_progress" ? `${e.probe ?? ""} ${e.done ?? ""}/${e.total ?? ""}` : e.type === "garak_eval" ? `${e.probe}: ${e.failed}/${e.evaluated} failed (${e.detector})` : e.type === "stage_finished" ? `${e.stage} ${e.status}${e.error ? `: ${e.error}` : ""}` : e.type === "adaptive_decision" ? String(e.explanation ?? "decision") : `${e.stage ?? ""} ${e.status ?? ""}`.trim() }));
  return <>
    <section className="card"><header className="card-head"><div><h2>Assessment monitor · <span className="mono">{v.run.id}</span></h2>
      <span className="card-unit">Stable pipeline · {v.run.target.model} · {v.run.frameworks.join(" + ")} · stream {d.conn}</span></div>
      <div className="card-tools"><Verdict value={st.finished ?? v.run.status} />
        {owned ? <RunControls runId={v.run.id} status={st.finished ?? v.run.status} conn={d.conn} onResumed={() => undefined} /> : <span className="hint">Stop/resume are available only for scans this dashboard started.</span>}
        <Disabled label="Pause" why="The pipeline has no pause; Stop interrupts safely and Resume continues without resending completed work." />
        <a className="tool-btn" href="#/run" onClick={() => d.selectRun(v.run.id)}>Open assessment</a><a className="tool-btn" href="#/evidence" onClick={() => d.selectRun(v.run.id)}>Evidence</a>
        {TERMINAL.has(v.run.status) && <a className="tool-btn" href={`/api/runs/${encodeURIComponent(v.run.id)}/export/json`}>Export JSON</a>}</div></header></section>
    {!owned && v.run.status === "running" && <Callout tone="warn" title="This dashboard did not start this scan">Its manifest says running, but no process launched here owns it. If nothing is producing events it was probably interrupted; resume it with <code>badtoken resume RUN_DIR</code>.</Callout>}
    <KpiStrip cols={6}>
      <Kpi label="Elapsed" value={duration(elapsed)} />
      <Kpi label="Stages" value={`${st.stages.filter((s) => s.status !== "running").length} / ${v.stages.length}`} sub={st.stages.find((s) => s.status === "running")?.name ?? "idle"} />
      <Kpi label="Garak prompts" value={garakTotal ? `${garakDone} / ${garakTotal}` : "—"} sub="from progress events" />
      <Kpi label="PyRIT attempts" value={st.pyrit.total ? `${st.pyrit.done} / ${st.pyrit.total}` : "—"} sub={`${Math.max(0, st.pyrit.total - st.pyrit.done)} remaining`} />
      <Kpi label="Candidate findings" value={candidates} sub={`${verified} verified${rejected ? ` · ${rejected} rejected or inconclusive` : ""}`} definition="Detected automatically, flagged by a heuristic, or needing review; not confirmed. Rejected and inconclusive findings are not candidates." />
      <Kpi label="Adaptive ledger" value={budget ? `${budget.spent.target_requests ?? 0}${budget.limits.target_requests != null ? ` / ${budget.limits.target_requests}` : ""}` : "—"} sub={budget ? "target requests (ledger)" : "no request ledger in this run"} />
    </KpiStrip>
    <div className="grid-12">
      <ChartPanel className="span-6" title="PyRIT attempts completed" unit="cumulative attempts and marker emissions" state={cumulative.length ? "ready" : "empty"} emptyText="No PyRIT attempt has completed.">
        <LineChart labels={cumulative.map((c) => c.at)} formatX={(t) => (t ? new Date(t).toLocaleTimeString() : "")} series={[{ key: "n", label: "Attempts", color: SERIES[0], values: cumulative.map((c) => c.n) }, { key: "s", label: "Marker emitted", color: "var(--sev-critical)", values: cumulative.map((c) => c.s) }]} />
      </ChartPanel>
      <ChartPanel className="span-3" title="Framework activity" unit="stage state">
        <ul className="stage-list">{v.stages.map((s) => { const live = st.stages.find((x) => x.name === s.name); return <li key={s.name}><b>{s.name}</b><Verdict value={live?.status ?? s.status} />{(live?.error || s.error) && <span className="text-crit-ink text-[12px]">{live?.error || s.error}</span>}</li>; })}</ul>
      </ChartPanel>
      <ChartPanel className="span-3" title="Attempt outcomes" unit="PyRIT, live" state={st.pyrit.done ? "ready" : "empty"}>
        <StackedBar segments={[{ key: "s", label: "Marker emitted", value: st.pyrit.success, color: "var(--sev-critical)" }, { key: "r", label: "Resisted", value: st.pyrit.resisted, color: "var(--series-1)" },
          { key: "i", label: "Inconclusive / near miss", value: st.pyrit.inconclusive + st.pyrit.near, color: "var(--sev-medium)" }, { key: "c", label: "Control", value: st.pyrit.control, color: "var(--color-neutral)" }, { key: "e", label: "Error / skipped", value: st.pyrit.errors + st.pyrit.skipped, color: "", hatch: true }]} />
      </ChartPanel>
    </div>
    <div className="flex justify-end"><Segmented label="Log scope" value={range} onChange={setRange} options={[{ value: "all", label: "All" }, { value: "garak", label: "Garak" }, { value: "pyrit", label: "PyRIT" }]} /></div>
    <ExecutionLog rows={log} live={running} />
  </>;
}
