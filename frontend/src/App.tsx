import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Comparison, HEvent, History, RunEntry, View } from "./types";
import { Verdict, clock } from "./ui";
import { Overview } from "./views/Overview";
import { Live } from "./views/Live";
import { Findings } from "./views/Findings";
import { Garak, Pyrit } from "./views/Frameworks";
import { Adaptive, Methods } from "./views/Other";
import { Atlas } from "./views/Atlas";
import { Compare, EvidenceExplorer, HistoryView, WebRedTeam } from "./views/Research";

type Embedded = { mode: "report"; view: View; comparison?: Comparison; history?: History } | null;
function embedded(): Embedded {
  try { return JSON.parse(document.getElementById("hydra-data")?.textContent || "null"); } catch { return null; }
}
const useHash = () => {
  const [hash, setHash] = useState(location.hash.slice(1) || "/overview");
  useEffect(() => { const on = () => setHash(location.hash.slice(1) || "/overview"); addEventListener("hashchange", on); return () => removeEventListener("hashchange", on); }, []);
  return hash;
};
export type Conn = "recorded" | "connecting" | "live" | "reconnecting" | "ended";

export default function App() {
  const report = useMemo(embedded, []);
  const hash = useHash();
  const [, section, arg] = hash.split("/");
  const [runs, setRuns] = useState<RunEntry[]>([]);
  const [runId, setRunId] = useState<string | null>(null);
  const [view, setView] = useState<View | null>(report?.view ?? null);
  const [events, setEvents] = useState<HEvent[]>(report?.view.timeline.events ?? []);
  const [conn, setConn] = useState<Conn>(report ? "recorded" : "connecting");
  const [error, setError] = useState<string | null>(null);
  const lastSeq = useRef(0);
  const [history, setHistory] = useState<History | null>(report?.history ?? null);
  useEffect(() => {
    if (report || section !== "history") return;
    let live = true;
    fetch("/api/history").then((r) => r.json()).then((d) => live && setHistory(d)).catch(() => undefined);
    return () => { live = false; };
  }, [report, section, runs.length, view?.run.status]);

  const loadView = useCallback(async (id: string) => {
    try {
      const r = await fetch(`/api/runs/${encodeURIComponent(id)}/view`);
      if (!r.ok) throw new Error(`The server returned ${r.status} for this run.`);
      setView(await r.json()); setError(null);
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  }, []);

  useEffect(() => {
    if (report) return;
    let stop = false;
    const tick = async () => {
      try {
        const r = await fetch("/api/runs"); const body = await r.json();
        if (stop) return;
        setRuns(body.runs); setRunId((current) => current ?? body.runs[0]?.run_id ?? null);
        if (!body.runs.length) setError("No runs in this directory yet. Start one with: badtoken run <config>");
      } catch { if (!stop) setError("Cannot reach the dashboard server. Is `badtoken dashboard` still running?"); }
    };
    tick(); const timer = setInterval(tick, 10000);
    return () => { stop = true; clearInterval(timer); };
  }, [report]);

  useEffect(() => {
    if (report || !runId) return;
    setEvents([]); setView(null); lastSeq.current = 0; setConn("connecting");
    loadView(runId);
    // EventSource reconnects by itself and resends Last-Event-ID, so progress history survives a dropped tunnel.
    const source = new EventSource(`/api/runs/${encodeURIComponent(runId)}/events`);
    source.addEventListener("open", () => setConn("live"));
    source.addEventListener("error", () => setConn((c) => (c === "ended" ? c : "reconnecting")));
    source.addEventListener("hydra", (message) => {
      const event: HEvent = JSON.parse((message as MessageEvent).data);
      if (event.seq <= lastSeq.current) return;
      lastSeq.current = event.seq;
      setEvents((all) => [...all, event]);
      if (event.type === "stage_finished" || event.type === "run_finished") loadView(runId);
    });
    source.addEventListener("end", () => { setConn("ended"); source.close(); loadView(runId); });
    return () => source.close();
  }, [report, runId, loadView]);

  const timeline = events.length ? events : view?.timeline.events ?? [];
  const nav: [string, string, number | null][] = [
    ["overview", "Overview", null], ["live", report ? "Scan timeline" : "Live scan", null],
    ["findings", "Findings", view?.findings.length ?? null],
    ...(view?.garak ? [["garak", "Garak analysis", null] as [string, string, null]] : []),
    ...(view?.pyrit ? [["pyrit", "PyRIT analysis", null] as [string, string, null]] : []),
    ...(view?.webredteam ? [["webredteam", "WebRedTeam analysis", null] as [string, string, null]] : []),
    ...(view?.adaptive ? [["adaptive", "Adaptive follow-ups", null] as [string, string, null]] : []),
    ["atlas", "MITRE ATLAS", null], ["evidence", "Evidence explorer", view?.evidence.length ?? null],
    ...(!report || report.comparison ? [["compare", "Comparison", null] as [string, string, null]] : []),
    ...(!report || report.history ? [["history", "History", null] as [string, string, null]] : []),
    ["methods", "Methods and provenance", null],
  ];

  return (
    <div className="mx-auto flex min-h-screen max-w-[1440px]">
      <nav aria-label="Sections" className="sticky top-0 flex h-screen w-56 shrink-0 flex-col border-r border-line px-3 py-4">
        <div className="px-2 pb-4">
          <div className="text-[17px] font-semibold tracking-tight">BadToken HYDRA</div>
          <div className="text-[12.5px] text-ink-3">LLM security assessment</div>
        </div>
        {!report && runs.length > 0 && (
          <label className="mb-3 block px-2 text-[12.5px] text-ink-3">Run
            <select value={runId ?? ""} onChange={(e) => setRunId(e.target.value)} className="mt-1 w-full rounded border border-line-strong bg-raised px-1.5 py-1 font-mono text-[12px] text-ink">
              {runs.map((r) => <option key={r.run_id} value={r.run_id}>{r.run_id.slice(0, 16)} {r.model ?? ""} {r.status ?? ""}</option>)}
            </select>
          </label>
        )}
        <ul className="m-0 flex list-none flex-col gap-0.5 p-0">
          {nav.map(([key, label, count]) => (
            <li key={key}><a href={`#/${key}`} aria-current={section === key ? "page" : undefined}
              className={`flex items-center justify-between rounded-md px-2 py-1.5 text-[14px] no-underline ${section === key ? "bg-raised font-semibold text-ink" : "text-ink-2 hover:bg-raised/60"}`}>
              {label}{count != null && <span className="num text-[12.5px] text-ink-3">{count}</span>}</a></li>
          ))}
        </ul>
        {view && (
          <div className="mt-auto space-y-1 border-t border-line px-2 pt-3 text-[12.5px] text-ink-3">
            <div className="font-mono text-[12px] text-ink-2">{view.run.id}</div>
            <div>{view.run.target.model}</div>
            <div className="flex items-center gap-2"><Verdict value={view.run.status} /><span>{clock(view.run.started_at)}</span></div>
          </div>
        )}
      </nav>
      <main className="min-w-0 flex-1 px-7 py-6">
        {error && !view && <p className="rounded-md border border-line bg-surface p-4 text-ink-2">{error}</p>}
        {!view && !error && <p className="text-ink-3">Loading run…</p>}
        {view && section === "overview" && <Overview view={view} />}
        {view && section === "live" && <Live view={view} events={timeline} conn={conn} />}
        {view && section === "findings" && <Findings view={view} selected={arg} />}
        {view?.garak && section === "garak" && <Garak view={view} focus={arg} />}
        {view?.pyrit && section === "pyrit" && <Pyrit view={view} focus={arg} />}
        {view?.adaptive && section === "adaptive" && <Adaptive view={view} />}
        {view?.webredteam && section === "webredteam" && <WebRedTeam view={view} />}
        {view && section === "atlas" && <Atlas view={view} />}
        {view && section === "evidence" && <EvidenceExplorer view={view} />}
        {view && section === "compare" && <Compare view={view} runs={runs} embedded={report?.comparison ?? null} />}
        {view && section === "history" && <HistoryView history={history} current={view.run.id} />}
        {view && section === "methods" && <Methods view={view} />}
      </main>
    </div>
  );
}
