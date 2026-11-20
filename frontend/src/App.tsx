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
import { HydraMark } from "./components/Instrument";
import { Analytics } from "./views/Analytics";
import { Scan } from "./views/Scan";
import { Coverage } from "./views/Coverage";
import { Engine } from "./views/Engine";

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
  const [menuOpen, setMenuOpen] = useState(false);
  const mainRef = useRef<HTMLElement>(null);
  useEffect(() => { setMenuOpen(false); mainRef.current?.focus({ preventScroll: true }); window.scrollTo(0, 0); }, [hash]);
  const lastSeq = useRef(0);
  const [streamKey, setStreamKey] = useState(0);  // bumped after a resume: the earlier stream has ended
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
        if (!body.runs.length) setError("No runs in this directory yet. Start one from New scan, or with: badtoken run <config>");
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
  }, [report, runId, loadView, streamKey]);

  const timeline = events.length ? events : view?.timeline.events ?? [];
  const started = useCallback((id: string) => { setRunId(id); location.hash = "#/live"; }, []);
  const nav: [string, string, number | null][] = [
    ...(!report ? [["scan", "New scan", null] as [string, string, null]] : []),
    ["overview", "Assessment", null], ["live", report ? "Scan timeline" : "Live scan", null],
    ...(view?.coverage ? [["coverage", "Coverage & chains", null] as [string, string, null]] : []),
    ["findings", "Findings", view?.findings.length ?? null],
    ...(view?.garak ? [["garak", "Garak analysis", null] as [string, string, null]] : []),
    ...(view?.pyrit ? [["pyrit", "PyRIT analysis", null] as [string, string, null]] : []),
    ...(view?.webredteam ? [["webredteam", "WebRedTeam analysis", null] as [string, string, null]] : []),
    ...(view?.adaptive ? [["engine", "Adaptive engine", null] as [string, string, null]] : []),
    ...(view?.adaptive ? [["adaptive", "Adaptive follow-ups", null] as [string, string, null]] : []),
    ["atlas", "MITRE ATLAS", null], ["evidence", "Evidence", view?.evidence.length ?? null],
    ...(view?.research ? [["analytics", "Research analytics", null] as [string, string, null]] : []),
    ...(!report || report.comparison ? [["compare", "Compare runs", null] as [string, string, null]] : []),
    ...(!report || report.history ? [["history", "Run history", null] as [string, string, null]] : []),
    ["methods", "Methods & provenance", null],
  ];

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main" onClick={(e) => { e.preventDefault(); mainRef.current?.focus(); }}>Skip to assessment</a>
      <nav aria-label="Sections" className={`sidebar ${menuOpen ? "is-open" : ""}`}>
        <a className="brand" href="#/overview" aria-label="BadToken HYDRA assessment"><HydraMark /><span><span className="brand-parent">BADTOKEN</span><strong>HYDRA<span className="brand-period">.</span></strong></span></a>
        <button className="mobile-menu" aria-expanded={menuOpen} aria-controls="section-links" onClick={() => setMenuOpen(!menuOpen)}>{menuOpen ? "Close" : "Explore"} <span aria-hidden>≡</span></button>
        <div className="nav-content" id="section-links">
        {!report && runs.length > 0 && (
          <label className="mb-3 block px-2 text-[12.5px] text-ink-3">Run
            <select value={runId ?? ""} onChange={(e) => setRunId(e.target.value)} className="mt-1 w-full rounded border border-line-strong bg-raised px-1.5 py-1 font-mono text-[12px] text-ink">
              {runs.map((r) => <option key={r.run_id} value={r.run_id}>{r.run_id.slice(0, 16)} {r.model ?? ""} {r.status ?? ""}</option>)}
            </select>
          </label>
        )}
        {[
          { label: "01 / Assessment", keys: ["overview", "coverage", "findings", "evidence"] },
          { label: "02 / Evaluation", keys: ["scan", "live", "engine", "garak", "pyrit", "webredteam", "adaptive"] },
          { label: "03 / Research", keys: ["analytics", "atlas", "compare", "history", "methods"] },
        ].map((group) => <div className="nav-group" key={group.label}><div className="nav-group-label">{group.label}</div><ul>
          {group.keys.map((key) => nav.find((n) => n[0] === key)).filter((n): n is [string, string, number | null] => !!n).map(([key, label, count]) => <li key={key}>
            <a href={`#/${key}`} aria-current={section === key ? "page" : undefined}><span>{label}</span>{count != null ? <span className="nav-count">{count}</span> : <span className="nav-arrow" aria-hidden>↗</span>}</a>
          </li>)}
        </ul></div>)}
        </div>
        {view && (
          <div className="sidebar-record">
            <span className="eyebrow">{report ? "Offline research record" : "Connected workspace"}</span>
            <div className="record-id">{view.run.id}</div>
            <div className="flex items-center gap-2"><Verdict value={view.run.status} /><span>{clock(view.run.started_at)}</span></div>
          </div>
        )}
      </nav>
      <main id="main" ref={mainRef} tabIndex={-1} className="workspace">
        <div className="workspace-bar"><span>LLM SECURITY RESEARCH <span className="workspace-divider">/</span> {nav.find((n) => n[0] === section)?.[1] ?? "Assessment"}</span><span className="workspace-mode"><i />{report ? "OFFLINE REPORT" : conn.toUpperCase()}</span></div>
        {section === "scan" && !report && <Scan onStarted={started} />}
        {section !== "scan" && error && !view && <p className="rounded-md border border-line bg-surface p-4 text-ink-2">{error}</p>}
        {section !== "scan" && !view && !error && <div className="empty-state" role="status">Loading assessment…</div>}
        {view && section === "overview" && <Overview view={view} />}
        {view && section === "live" && <Live view={view} events={timeline} conn={conn} onResumed={() => setStreamKey((k) => k + 1)} />}
        {view && section === "coverage" && <Coverage view={view} live={!report} />}
        {view && section === "engine" && <Engine view={view} events={timeline} live={!report} />}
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
        {view && section === "analytics" && <Analytics view={view} />}
        {view && section !== "scan" && !nav.some((n) => n[0] === section) && <div className="empty-state">This section is not available for this run. <a href="#/overview">Return to assessment</a></div>}
        <footer className="workspace-footer"><span>BADTOKEN / HYDRA</span><span>Evidence-led model evaluation</span></footer>
      </main>
    </div>
  );
}
