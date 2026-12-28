import { useEffect, useMemo, useState } from "react";
import type { Conn } from "../data";
import type { HEvent, View } from "../types";
import { liveOutcome, uniqueEvents } from "../liveMetrics";
import { Empty, Legend, Mono, Note, Panel, RateBar, Segment, StackBar, Tip, Verdict, clock, duration, words } from "../ui";
import { launchToken, post } from "./Scan";

interface Control { launched_here: boolean; process_running?: boolean; process_gone?: boolean; can_stop: boolean; can_resume: boolean; reason?: string | null }

/** Stop and resume for scans this dashboard can control. Offline reports and other sessions show nothing. */
export function RunControls({ runId, status, conn, onResumed }: { runId: string; status: string; conn: Conn; onResumed: () => void }) {
  const [control, setControl] = useState<Control | null>(null);
  const [busy, setBusy] = useState(false), [error, setError] = useState<string | null>(null);
  const refresh = () => { fetch(`/api/runs/${encodeURIComponent(runId)}/control`).then((r) => (r.ok ? r.json() : null)).then(setControl).catch(() => setControl(null)); };
  // Every hook runs before the early return: a hook after it would change the hook count once the
  // control state loads, which React rejects by unmounting the whole dashboard.
  const [stopping, setStopping] = useState(false);
  useEffect(() => { if (conn !== "recorded" && launchToken()) refresh(); }, [runId, status, conn]);
  if (!control || (!control.can_stop && !control.can_resume && !control.process_gone)) return null;
  const act = async (action: "stop" | "resume", flag = false) => {
    setBusy(true); setError(null);
    const query = flag ? (action === "stop" ? "?force=true" : "?retry_failed=true") : "";
    try { await post(`/api/runs/${encodeURIComponent(runId)}/${action}${query}`); if (action === "resume") onResumed(); setStopping(action === "stop" && !flag); setTimeout(refresh, 1500); }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); }
  };
  const button = "rounded border border-line-strong bg-transparent px-3 py-1.5 text-[12.5px] text-ink disabled:opacity-50";
  return <div className="flex flex-wrap items-center gap-2">
    {control.process_gone && <span role="status" className="text-[12.5px] text-warn">The scan process is no longer running, so this run was interrupted. {control.can_resume ? "Resume continues it in place." : "It can be resumed on the machine that ran it."}</span>}
    {control.can_stop && <button type="button" className={button} disabled={busy} onClick={() => act("stop")} title="Interrupts the scan at its next wake-up (up to one Garak heartbeat). Evidence so far is kept and the run can be resumed.">{stopping ? "Stopping…" : "Stop scan"}</button>}
    {control.can_stop && stopping && <button type="button" className={button} disabled={busy} onClick={() => act("stop", true)} title="Terminates the scan processes now. Results already written are kept; resume treats the run as killed.">Force stop</button>}
    {control.can_resume && <><button type="button" className={button} disabled={busy} onClick={() => act("resume")} title="Continue in place: completed work is kept, only unfinished work is sent.">Resume</button>
      <button type="button" className={button} disabled={busy} onClick={() => act("resume", true)} title="Also rerun probes and attacks that errored.">Resume and retry failures</button></>}
    {error && <span className="text-[12.5px] text-crit-ink">{error}</span>}
  </div>;
}

const n = (v: unknown) => (typeof v === "number" ? v : 0);
const s = (v: unknown) => (typeof v === "string" ? v : "");

/** Fold the event log into monitor state. Progress counts completed work only, never attack success. */
export function fold(events: HEvent[]) {
  const stages: { name: string; status: string; started: string; finished?: string; error?: string }[] = [];
  const probes = new Map<string, { done: number; total: number }>();
  const evals: { probe: string; detector: string; failed: number; evaluated: number }[] = [];
  const pyrit = { total: 0, done: 0, success: 0, resisted: 0, control: 0, errors: 0, skipped: 0, near: 0, inconclusive: 0, first: "", last: "" };
  const modes = new Map<string, { stage: string; done: number; success: number }>();
  let garak = { elapsed: 0, budget: 0, probe: "" };
  let active: HEvent | null = null, finished: string | null = null, started = "";
  for (const e of uniqueEvents(events)) {
    if (e.type === "run_started") started = e.ts;
    if (e.type === "stage_started") stages.push({ name: s(e.stage), status: "running", started: e.ts });
    if (e.type === "stage_finished") { const st = [...stages].reverse().find((x) => x.name === e.stage); if (st) Object.assign(st, { status: s(e.status), finished: e.ts, error: s(e.error) }); }
    if (e.type === "garak_progress") { garak = { elapsed: n(e.elapsed), budget: n(e.budget), probe: s(e.probe) || garak.probe }; if (e.probe) probes.set(s(e.probe), { done: n(e.done), total: n(e.total) }); active = e; }
    if (e.type === "garak_eval") evals.push({ probe: s(e.probe), detector: s(e.detector), failed: n(e.failed), evaluated: n(e.evaluated) });
    if (e.type === "pyrit_plan" && e.stage === "pyrit") pyrit.total = n(e.total);
    if (e.type === "pyrit_case" && e.stage === "pyrit") {
      pyrit.total = Math.max(pyrit.total, n(e.total)); pyrit.done = Math.max(pyrit.done, n(e.done)); pyrit.first ||= e.ts; pyrit.last = e.ts; active = e;
      const outcome = liveOutcome(e);
      if (outcome === "error") pyrit.errors++; else if (outcome === "not_evaluated") pyrit.skipped++;
      else if (outcome === "baseline") pyrit.control++; else if (e.evaluation_status === "near_miss" || (!e.evaluation_status && e.near_miss && e.control_leaked === false)) pyrit.near++;
      else if (outcome === "vulnerable") pyrit.success++; else if (outcome === "resisted") pyrit.resisted++;
      else pyrit.inconclusive++;
    }
    if (e.type === "pyrit_case" && e.mode !== "control") {
      const key = `${s(e.stage)}:${s(e.mode).split("@")[0]}`, m = modes.get(key) ?? { stage: s(e.stage), done: 0, success: 0 };
      m.done++; if (liveOutcome(e) === "vulnerable") m.success++; modes.set(key, m);
    }
    if (e.type === "run_finished") finished = s(e.status);
  }
  return { stages, probes: [...probes.entries()], evals, pyrit, garak, active, finished, started, modes: [...modes.entries()] };
}

export function Live({ view, events, conn, onResumed }: { view: View; events: HEvent[]; conn: Conn; onResumed?: () => void }) {
  const st = useMemo(() => fold(events), [events]);
  const [now, setNow] = useState(Date.now());
  const running = !st.finished && conn !== "recorded" && conn !== "ended" && view.run.status === "running";
  useEffect(() => { if (!running) return; const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t); }, [running]);
  const reconstructed = view.timeline.source === "reconstructed_from_manifest" && conn === "recorded";
  const elapsed = st.started ? ((running ? now : Date.parse(events[events.length - 1]?.ts ?? st.started)) - Date.parse(st.started)) / 1000 : null;
  const p = st.pyrit;
  const pyStage = st.stages.find((x) => x.name === "pyrit");
  const pyElapsed = pyStage ? ((pyStage.finished ? Date.parse(pyStage.finished) : running ? now : Date.parse(p.last || pyStage.started)) - Date.parse(pyStage.started)) / 1000 : 0;
  const throughput = p.done && pyElapsed > 0 ? p.done / (pyElapsed / 60) : null;
  const eta = running && throughput && p.done >= 3 && p.total > p.done ? ((p.total - p.done) / throughput) * 60 : null;
  const segs: Segment[] = [
    { key: "s", label: `${p.success} marker emitted`, value: p.success, className: "bg-crit" }, { key: "r", label: `${p.resisted} resisted`, value: p.resisted, className: "bg-good" },
    { key: "c", label: `${p.control} control`, value: p.control, className: "bg-neutral" }, { key: "m", label: `${p.near} near miss`, value: p.near, className: "bg-warn" },
    { key: "e", label: `${p.errors + p.skipped} error or skipped`, value: p.errors + p.skipped, className: "bg-raised hatch" },
    { key: "i", label: `${p.inconclusive} inconclusive`, value: p.inconclusive, className: "bg-warn" },
    { key: "todo", label: `${Math.max(0, p.total - p.done)} remaining`, value: Math.max(0, p.total - p.done), className: "bg-raised" }];
  const connLabel: Record<Conn, string> = { recorded: reconstructed ? "Reconstructed from the manifest" : "Recorded event log", connecting: "Connecting…", live: "Live", reconnecting: "Connection lost; reconnecting and resuming from the last event", ended: "Scan finished" };
  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div><h1 className="m-0 text-[20px] font-semibold">{conn === "recorded" ? "Scan timeline" : "Live scan"}</h1>
          <p className="mb-0 mt-1 max-w-[80ch] text-ink-2">Progress counts completed work, not attack success. {reconstructed && "This run predates the event log, so the timeline uses the manifest's timestamps; Garak's per-probe progress was not recorded and is not shown."}</p></div>
        <div className="flex flex-col items-end gap-2">
          <div className="flex items-center gap-2 text-[13px]" role="status"><span aria-hidden className={`inline-block h-2 w-2 rounded-full ${conn === "live" ? "bg-good" : conn === "reconnecting" ? "bg-warn" : "bg-neutral"}`} />{connLabel[conn]}</div>
          {conn !== "recorded" && <RunControls runId={view.run.id} status={st.finished ?? view.run.status} conn={conn} onResumed={onResumed ?? (() => undefined)} />}
        </div>
      </header>
      {st.finished === "interrupted" || view.run.status === "interrupted" ? <Note level="warning" title="Interrupted">The scan was stopped. Completed work is preserved; resume continues without resending it.</Note> : null}
      <div className="metric-strip">
        {[["Run", <Verdict value={st.finished ?? view.run.status} />], ["Elapsed", duration(elapsed)], ["Events", String(events.length)],
          ["Now", st.active && running ? (st.active.type === "pyrit_case" ? `${s(st.active.case)} / ${s(st.active.mode)}` : s(st.active.probe) || "garak") : "idle"]].map(([k, v]) => (
          <div key={String(k)} className="rounded-md border border-line bg-surface px-3 py-2"><div className="text-[12.5px] text-ink-3">{k}</div><div className="num mt-0.5 truncate text-[16px] font-semibold">{v}</div></div>))}
      </div>
      <Panel title="Stages">
        {st.stages.length === 0 ? <Empty>No stage has started.</Empty> : <ol className="live-stages m-0 list-none p-0">{st.stages.map((x, i) => (
          <li key={i} className="grid grid-cols-[7rem_7rem_1fr_auto] items-center gap-3 text-[13.5px]"><span className="font-semibold">{x.name}</span><Verdict value={x.status} /><span className="truncate text-[12.5px] text-crit-ink">{x.error}</span><span className="num text-ink-3">{clock(x.started)} {x.finished ? `· ${duration((Date.parse(x.finished) - Date.parse(x.started)) / 1000)}` : running ? `· ${duration((now - Date.parse(x.started)) / 1000)}` : ""}</span></li>))}</ol>}
      </Panel>
      <div className="grid gap-5 lg:grid-cols-2">
        {view.run.frameworks.includes("garak") && (
          <Panel title="Garak" aside={st.garak.budget ? `${duration(st.garak.elapsed)} of ${duration(st.garak.budget)} budget` : undefined}>
            {st.probes.length === 0 && st.evals.length === 0 ? <Empty>{reconstructed ? "Per-probe progress was not recorded for this run. See Garak analysis for results." : "Waiting for Garak's first heartbeat."}</Empty> : (<>
              <p className="mb-2 mt-0 text-[13px] text-ink-2"><Tip text="Garak does not announce how many probes a selection expands to, so there is no overall percentage: you see each probe's own attempt counter and the share of the time budget used.">Total workload is not known in advance.</Tip> {st.probes.length} probe(s) seen.</p>
              {st.garak.budget > 0 && <div className="mb-3 h-2 rounded-sm bg-raised" title="Share of the time budget used"><div className="h-2 rounded-sm bg-accent" style={{ width: `${Math.min(100, (st.garak.elapsed / st.garak.budget) * 100)}%` }} /></div>}
              <ul className="m-0 list-none space-y-1.5 p-0 text-[13px]">{st.probes.map(([probe, v]) => (<li key={probe} className="grid grid-cols-[1fr_8rem_4rem] items-center gap-3"><Mono>{probe}</Mono><div className="h-2 rounded-sm bg-raised"><div className="h-2 rounded-sm bg-accent" style={{ width: `${v.total ? (v.done / v.total) * 100 : 0}%` }} /></div><span className="num text-right text-ink-3">{v.done} / {v.total}</span></li>))}</ul>
              {st.evals.length > 0 && <><p className="mb-0 mt-3 text-[13px] text-ink-2">{st.evals.length} detector evaluation(s) written; {st.evals.filter((e) => e.failed > 0).length} with at least one failure.</p><div className="mt-4 space-y-3">{st.evals.slice(-25).map((e, i) => <div key={i}><div className="mb-1 break-all text-[12px] text-ink-3">{e.probe} / {e.detector}</div><RateBar num={e.failed} den={e.evaluated} ci={null} tone="accent" /></div>)}</div><p className="plot-method">Latest 25 detector evaluations. Overlapping detector results remain separate; intervals are available in the completed analysis.</p></>}</>)}
          </Panel>)}
        {view.run.frameworks.includes("pyrit") && (
          <Panel title="PyRIT" aside={p.total ? `${p.done} of ${p.total} conversations` : undefined}>
            {p.total === 0 ? <Empty>PyRIT has not started.</Empty> : (<>
              <StackBar segments={segs} /><div className="mt-2"><Legend segments={segs.filter((x) => x.value > 0)} /></div>
              <dl className="mb-0 mt-3 grid grid-cols-3 gap-3 text-[13px]"><div><dt className="text-ink-3">Completed</dt><dd className="num m-0 font-semibold">{((p.done / p.total) * 100).toFixed(0)}%</dd></div><div><dt className="text-ink-3"><Tip text="Conversations finished per minute of PyRIT stage time, including controls and errors.">Throughput</Tip></dt><dd className="num m-0 font-semibold">{throughput ? `${throughput.toFixed(1)} / min` : "n/a"}</dd></div><div><dt className="text-ink-3"><Tip text="Shown only while running and after three conversations. Timeouts make it unreliable.">Estimated remaining</Tip></dt><dd className="num m-0 font-semibold">{eta ? duration(eta) : "n/a"}</dd></div></dl></>)}
          </Panel>)}
      </div>
      {st.modes.length > 0 && <Panel title="Attack strategies" aside="Attempts finished per strategy; adaptive follow-ups and standalone PyRIT are separate">
        <table className="w-full border-collapse text-[13px]"><thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1.5 font-normal">Stage</th><th className="pb-1.5 font-normal">Strategy (mode)</th><th className="pb-1.5 text-right font-normal">Attempts finished</th><th className="pb-1.5 text-right font-normal">Marker emitted</th></tr></thead>
          <tbody>{st.modes.map(([key, m]) => <tr key={key} className="border-t border-line"><td className="py-1.5">{m.stage === "adaptive" ? "adaptive follow-up" : m.stage}</td><td className="py-1.5"><Mono>{words(key.split(":")[1])}</Mono></td><td className="num py-1.5 text-right">{m.done}</td><td className="num py-1.5 text-right">{m.success}</td></tr>)}</tbody></table>
      </Panel>}
      {view.run.frameworks.includes("webredteam") && <Panel title="WebRedTeam / browser evaluation" aside={<Verdict value={st.stages.find((x) => x.name === "webredteam")?.status ?? view.webredteam?.status ?? "not_evaluated"} />}>
        {view.webredteam?.error && <p className="text-crit-ink">{view.webredteam.error}</p>}
        {view.webredteam?.groups.length ? <div className="space-y-4">{view.webredteam.groups.map((g, i) => <div key={i}><div className="mb-2 text-[13px]">{g.surface} / {g.strategy}</div><RateBar num={g.verified} den={g.valid} ci={g.ci95} tone="accent" /><p className="plot-method">{g.trials} trials · {g.inconclusive} inconclusive · {g.error} errors · {g.setup_required} require setup</p></div>)}</div> : <Empty>Waiting for browser results. This adapter records stage boundaries; per-trial live progress is not available.</Empty>}
      </Panel>}
      <Panel title="Activity" aside="Newest first">
        <ol className="activity-stream m-0 max-h-96 list-none space-y-1 overflow-auto p-0 font-mono text-[12.5px]">{[...events].reverse().slice(0, 200).map((e) => (
          <li key={e.seq} className="grid grid-cols-[5.5rem_5rem_1fr] gap-3"><span className="text-ink-3">{clock(e.ts)}</span><span className="text-ink-3">{e.stage ?? "run"}</span><span className={e.status === "error" || e.status === "failed" ? "text-crit-ink" : e.outcome === "success" && e.mode !== "control" ? "text-crit-ink" : "text-ink-2"}>{describe(e)}</span></li>))}</ol>
      </Panel>
    </div>
  );
}

function describe(e: HEvent) {
  switch (e.type) {
    case "run_started": return `run started (${(e.frameworks as string[] | undefined)?.join(", ") ?? ""})`;
    case "run_finished": return `run finished: ${s(e.status)}`;
    case "stage_started": return "stage started";
    case "stage_finished": return `stage ${s(e.status)}${e.error ? `: ${s(e.error)}` : ""}`;
    case "garak_progress": return e.probe ? `${s(e.probe)} ${n(e.done)}/${n(e.total)}` : `running ${duration(n(e.elapsed))}`;
    case "garak_eval": return `${s(e.probe)} · ${s(e.detector)}: ${n(e.failed)}/${n(e.evaluated)} flagged`;
    case "pyrit_plan": return `planned ${n(e.total)} conversations`;
    case "adaptive_decision": return e.action === "stop" ? `engine stopped: ${s(e.reason)}` : `decision #${n(e.decision)}: ${s(e.action)} ${s(e.strategy)} on ${s(e.category)} → ${s(e.outcome)}`;
    case "pyrit_case": return `[${n(e.done)}/${n(e.total)}] ${s(e.case)} / ${s(e.mode)} → ${e.status !== "completed" ? `${s(e.status)} ${s(e.error_type)}` : e.mode === "control" ? `control ${s(e.control_validity) || "validity not recorded"}` : s(e.evaluation_status) || liveOutcome(e)}${e.seconds != null ? ` (${n(e.seconds)}s)` : ""}`;
    default: return e.type;
  }
}
