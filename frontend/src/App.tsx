import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Catalog, Comparison, HEvent, History, RunEntry, RunSummary, View } from "./types";
import { AppData, Conn, DataContext } from "./data";
import { NAV_ITEMS, navGroup, navLabel, navParent, Sidebar, TopBar } from "./components/Shell";
import { filterRuns, observations, parseFilters, serializeFilters, summarizeView, Filters } from "./lib/portfolio";
import type { ResearchIndex, Study } from "./lib/research";
import type { PanelState } from "./components/charts";
import { usePrefs } from "./lib/prefs";
import { RUN_POLL_RETRIES, eventStreamUrl, newestOnly, pollRetry, runRetryDelay, runsFrom } from "./lib/requests";
import { RunWorkspace, RUN_TABS } from "./pages/RunWorkspace";
import { Overview } from "./pages/Overview";
import { Assessments } from "./pages/Assessments";
import { FindingsExplorer } from "./pages/FindingsExplorer";
import { Targets } from "./pages/Targets";
import { CoverageAnalytics } from "./pages/CoverageAnalytics";
import { EvidencePage } from "./pages/EvidencePage";
import { FrameworkAnalytics } from "./pages/FrameworkAnalytics";
import { AtlasPage } from "./pages/AtlasPage";
import { Owasp } from "./pages/Owasp";
import { ResearchDashboard } from "./pages/ResearchDashboard";
import { Benchmarks } from "./pages/Benchmarks";
import { Experiments } from "./pages/Experiments";
import { Ablation } from "./pages/Ablation";
import { Reports } from "./pages/Reports";
import { Integrations } from "./pages/Integrations";
import { Settings } from "./pages/Settings";
import { ScannerOverview } from "./pages/scanner/ScannerOverview";
import { NewScan } from "./pages/scanner/NewScan";
import { ActiveScans } from "./pages/scanner/ActiveScans";
import { ScanHistory } from "./pages/scanner/ScanHistory";
import { ScanProfiles } from "./pages/scanner/Profiles";
import { ProbeLibrary } from "./pages/scanner/ProbeLibrary";
import { ScanTargets } from "./pages/scanner/Targets";
import { EngineResult } from "./pages/scanner/EngineResult";
import { BrowserScanner } from "./pages/scanner/BrowserScanner";

declare const __APP_VERSION__: string;
type Embedded = { mode: "report"; view: View; comparison?: Comparison; history?: History } | null;
function embedded(): Embedded {
  try { return JSON.parse(document.getElementById("hydra-data")?.textContent || "null"); } catch { return null; }
}
function useHash() {
  const read = () => location.hash.slice(1) || "";
  const [hash, setHash] = useState(read);
  useEffect(() => { const on = () => setHash(read()); addEventListener("hashchange", on); return () => removeEventListener("hashchange", on); }, []);
  return hash;
}
/** Pages that read the cross-assessment summaries and so show the global filter bar. */
const PORTFOLIO = new Set(["overview", "assessments", "findings", "targets", "coverage", "frameworks", "atlas", "owasp", "reports"]);
const RESEARCH = new Set(["research", "benchmarks", "experiments", "ablation", "frameworks", "reports"]);
const RUN_SECTIONS = new Set(["run", ...RUN_TABS.map((t) => t.key), "scan"]);

export default function App() {
  const report = useMemo(embedded, []);
  const prefs = usePrefs();
  const hash = useHash();
  const [path, query = ""] = hash.split("?");
  const [, rawSection, arg] = path.split("/");
  const section = rawSection || prefs.landing || "overview";
  const filters = useMemo(() => parseFilters(query), [query]);
  const setFilters = useCallback((f: Filters) => { const q = serializeFilters(f); location.hash = `#/${section}${arg ? `/${arg}` : ""}${q ? `?${q}` : ""}`; }, [section, arg]);

  const [runs, setRuns] = useState<RunEntry[]>([]);
  const [runId, setRunId] = useState<string | null>(report?.view.run.id ?? null);
  const [view, setView] = useState<View | null>(report?.view ?? null);
  const [viewError, setViewError] = useState<string | null>(null);
  const [events, setEvents] = useState<HEvent[]>(report?.view.timeline.events ?? []);
  const [conn, setConn] = useState<Conn>(report ? "recorded" : "connecting");
  const [backend, setBackend] = useState<AppData["backend"]>(report ? "offline" : "connected");
  const [history, setHistory] = useState<RunSummary[] | null>(null);
  const [historyDoc, setHistoryDoc] = useState<History | null>(null);
  const [historyState, setHistoryState] = useState<PanelState>(report ? "ready" : "loading");
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [research, setResearch] = useState<ResearchIndex | null>(null);
  const [researchState, setResearchState] = useState<PanelState>("loading");
  const [researchError, setResearchError] = useState<string | null>(null);
  const [imported, setImported] = useState<Study[]>([]);
  const [catalog, setCatalog] = useState<Catalog | null>(null);
  const [catalogState, setCatalogState] = useState<PanelState>("loading");
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const [menuOpen, setMenuOpen] = useState(false);
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [streamKey, setStreamKey] = useState(0);
  const mainRef = useRef<HTMLElement>(null);
  const lastSeq = useRef(0);
  // Only the newest view request may answer: a slow view for run A never replaces run B's.
  const viewRequest = useRef(newestOnly());
  // Retries for a run whose manifest or event log does not exist yet (just launched): per selected run.
  const retry = useRef<{ run: string | null; view: number; stream: number; poll: number; viewMissing: boolean; streamClosed: boolean; timers: ReturnType<typeof setTimeout>[] }>(
    { run: null, view: 0, stream: 0, poll: 0, viewMissing: false, streamClosed: false, timers: [] });

  useEffect(() => { const d = document.documentElement.dataset; d.theme = prefs.theme; d.density = prefs.density; d.motion = prefs.reducedMotion ? "reduced" : "full"; }, [prefs.theme, prefs.density, prefs.reducedMotion]);
  useEffect(() => { setMenuOpen(false); mainRef.current?.focus({ preventScroll: true }); window.scrollTo(0, 0); }, [path]);
  useEffect(() => { document.title = `${navLabel(section) ?? (RUN_SECTIONS.has(section) ? "Assessment" : "HYDRA")} · BadToken HYDRA`; }, [section]);

  const loadView = useCallback(async (id: string) => {
    const newest = viewRequest.current();
    try {
      const r = await fetch(`/api/runs/${encodeURIComponent(id)}/view`);
      if (!r.ok) {
        const state = retry.current;
        if (r.status === 404 && newest() && state.run === id) {
          state.viewMissing = true;
          const delay = runRetryDelay(r.status, state.view);
          // Just launched: the run is listed before its manifest is written. Keep "Loading" and try again.
          if (delay != null) { state.view += 1; state.timers.push(setTimeout(() => { if (retry.current.run === id) loadView(id); }, delay)); return; }
        }
        throw new Error(`The server returned ${r.status} for this run.`);
      }
      const body: View = await r.json();
      if (newest()) { setView(body); setViewError(null); if (retry.current.run === id) retry.current.viewMissing = false; }
    } catch (e) { if (newest()) setViewError(e instanceof Error ? e.message : String(e)); }
  }, []);
  const loadRuns = useCallback(async () => {
    try {
      const r = await fetch("/api/runs"); const listed = runsFrom(r.ok, r.status, await r.json().catch(() => null));
      // The server answered, so it is reachable; a list it could not produce is reported, never rendered.
      setBackend("connected");
      if ("error" in listed) { setViewError(listed.error); return; }
      const list = listed.runs;
      setRuns(list);
      // A run whose view or stream was not found yet, and whose backoff is spent: retry while the list still has it,
      // and say the stream is unavailable once the run drops out of the list or every retry is spent.
      const state = retry.current;
      const next = state.run ? pollRetry(state, list.some((r) => r.run_id === state.run)) : null;
      if (next === "unavailable") setConn("unavailable");
      else if (next && state.run) {
        state.poll += 1;
        if (next === "stream") setStreamKey((k) => k + 1);  // reopens the stream and reloads the view
        else loadView(state.run);
      }
      setRunId((current) => current ?? list[0]?.run_id ?? null);
      if (!list.length) setViewError("No assessments in this runs directory yet. Start one with New scan, or with: badtoken run <config>");
    } catch { setBackend("unreachable"); setViewError("Cannot reach the dashboard server. Is `badtoken dashboard` still running?"); }
  }, [loadView]);
  const loadHistory = useCallback(async () => {
    try {
      const r = await fetch("/api/history");
      if (!r.ok) throw new Error(`The server returned ${r.status}.`);
      const body: History = await r.json();
      setHistory(body.runs); setHistoryDoc(body); setHistoryState("ready"); setHistoryError(null); setUpdatedAt(Date.now());
    } catch (e) { setHistoryState("error"); setHistoryError(e instanceof Error ? e.message : String(e)); }
  }, []);
  const loadResearch = useCallback(() => {
    if (report) { setResearchState("ready"); return; }
    setResearchState("loading");
    fetch("/api/research").then((r) => { if (!r.ok) throw new Error(`The server returned ${r.status}.`); return r.json(); })
      .then((d: ResearchIndex) => { setResearch(d); setResearchState("ready"); setResearchError(null); })
      .catch((e) => { setResearchState("error"); setResearchError(e instanceof Error ? e.message : String(e)); });
  }, [report]);
  const loadCatalog = useCallback(() => {
    if (report) { setCatalogState("ready"); return; }
    setCatalogState("loading");
    fetch("/api/catalog").then(async (r) => { if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail ?? `Catalog unavailable (${r.status})`); return r.json(); })
      .then((c: Catalog) => { setCatalog(c); setCatalogState("ready"); setCatalogError(null); })
      .catch((e) => { setCatalogState("error"); setCatalogError(e instanceof Error ? e.message : String(e)); });
  }, [report]);

  useEffect(() => {
    if (report) return;
    loadRuns(); loadHistory();
    const timer = setInterval(loadRuns, 10000);
    return () => clearInterval(timer);
  }, [report, loadRuns, loadHistory]);
  // Re-read summaries when the set of runs or any run's status changes.
  const runSignature = runs.map((r) => `${r.run_id}:${r.status}`).join("|");
  useEffect(() => { if (!report && runSignature) loadHistory(); }, [report, runSignature, loadHistory]);
  const live = !report;
  const researchNeeded = RESEARCH.has(section);
  useEffect(() => { if (researchNeeded && research == null && researchState === "loading") loadResearch(); }, [researchNeeded, research, researchState, loadResearch]);
  const catalogNeeded = ["integrations", "settings", "assessments", "coverage", "scanner", "scan-new", "probe-library", "scan-targets", "scan-profiles", "scan-history", "scans-active", "browser-scanner"].includes(section) || live;
  useEffect(() => { if (catalogNeeded && catalog == null && catalogState === "loading") loadCatalog(); }, [catalogNeeded, catalog, catalogState, loadCatalog]);

  useEffect(() => {
    if (report || !runId) return;
    const state = retry.current;
    // A newly selected run starts from nothing. A reopen of the same run's stream (a streamKey bump) keeps the view
    // and the events already shown, so the monitor does not flash back to Loading on every retry; the reopened
    // stream sends only later events (eventStreamUrl), and the seq check below drops any it sends twice.
    if (state.run !== runId) {
      Object.assign(state, { run: runId, view: 0, stream: 0, poll: 0 });
      setEvents([]); setView(null); setViewError(null); lastSeq.current = 0;
    }
    // Every open, a reopen included, starts as connecting: a reopen after Resume or a retry must not keep the last
    // stream's "Scan finished" or "Event stream unavailable" (Live treats anything but "ended" as running).
    setConn("connecting");
    state.viewMissing = false; state.streamClosed = false;
    loadView(runId);
    // EventSource reconnects by itself and resends Last-Event-ID, so progress history survives a dropped tunnel.
    // It gives up for good after a non-200 answer (a run listed before its event log exists answers 404):
    // then this effect reopens it with a bounded backoff, and later only from the run-list poll.
    const source = new EventSource(eventStreamUrl(runId, lastSeq.current));
    source.addEventListener("open", () => { setConn("live"); state.streamClosed = false; });
    // "ended" is this stream's own end, never an earlier stream's: an error on a reopened stream reads as reconnecting.
    let ended = false;
    source.addEventListener("error", () => {
      if (!ended) setConn("reconnecting");
      if (source.readyState !== EventSource.CLOSED || state.run !== runId) return;
      state.streamClosed = true;
      const delay = runRetryDelay(404, state.stream);
      if (delay != null) { state.stream += 1; state.timers.push(setTimeout(() => { if (retry.current.run === runId) setStreamKey((k) => k + 1); }, delay)); }
      else if (state.poll >= RUN_POLL_RETRIES) setConn("unavailable");  // every retry spent: say so, never "reconnecting" forever
    });
    source.addEventListener("hydra", (message) => {
      const event: HEvent = JSON.parse((message as MessageEvent).data);
      if (event.seq <= lastSeq.current) return;
      lastSeq.current = event.seq;
      setEvents((all) => [...all, event]);
      if (event.type === "stage_finished" || event.type === "run_finished") loadView(runId);
    });
    source.addEventListener("end", () => { ended = true; setConn("ended"); source.close(); loadView(runId); });
    return () => { source.close(); state.timers.forEach(clearTimeout); state.timers = []; };
  }, [report, runId, loadView, streamKey]);

  const refresh = useCallback(async () => {
    setRefreshing(true);
    try { await Promise.all([loadRuns(), loadHistory(), runId ? loadView(runId) : Promise.resolve()]); if (research) loadResearch(); }
    finally { setRefreshing(false); }
  }, [loadRuns, loadHistory, loadView, runId, research, loadResearch]);

  // Summaries: the server's index or the report's embedded history, with the loaded run summarized fresh from its view.
  const summaries = useMemo(() => {
    const base = report ? (report.history?.runs ?? []) : (history ?? []);
    const current = view ? summarizeView(view) : null;
    const list = base.filter((s) => !current || s.run_id !== current.run_id);
    if (current) list.push(current);
    return list.sort((a, b) => (a.started_at ?? "").localeCompare(b.started_at ?? ""));
  }, [report, history, view]);
  const filtered = useMemo(() => filterRuns(summaries, filters), [summaries, filters]);
  const obs = useMemo(() => observations(filtered, filters), [filtered, filters]);
  const selectRun = useCallback((id: string) => setRunId(id), []);
  const timeline = events.length ? events : view?.timeline.events ?? [];

  const data: AppData = {
    mode: report ? "report" : "live", runs, runId, selectRun, view, viewError, conn, events: timeline,
    summaries, summariesState: historyState === "error" && summaries.length ? "ready" : historyState, summariesError: historyError, filters, setFilters, filtered, obs,
    research, researchState, researchError, loadResearch,
    imported, addImport: (s) => setImported((all) => [...all.filter((x) => x.id !== s.id), s]), removeImport: (id) => setImported((all) => all.filter((x) => x.id !== id)),
    catalog, catalogState, catalogError, loadCatalog, embeddedComparison: report?.comparison ?? null, embeddedHistory: report?.history ?? null, historyDoc: report?.history ?? historyDoc, backend,
  };
  const options = useMemo(() => ({
    models: [...new Set(summaries.map((s) => s.model ?? "unrecorded"))].sort(),
    frameworks: [...new Set(summaries.flatMap((s) => s.frameworks ?? []))].sort(),
    runtimes: [...new Set(summaries.map((s) => s.runtime ?? "unrecorded"))].sort(),
  }), [summaries]);
  const isRun = RUN_SECTIONS.has(section) || (section === "findings" && !!arg);
  const active = isRun ? (section === "scan" ? "scan-new" : "assessments") : section === "engine-run" ? "scan-history" : section;
  const counts = { assessments: summaries.length || null, findings: summaries.length ? obs.length : null };
  const title = isRun ? "Assessment workspace" : section === "engine-run" ? "Scan results" : navLabel(section) ?? "HYDRA";
  const known = NAV_ITEMS.some((i) => i.key === section) || RUN_SECTIONS.has(section) || section === "engine-run";
  const parentItem = navParent(section);
  const parent = isRun ? { label: "Assessments", href: "#/assessments" } : section === "engine-run" ? { label: "Scan history", href: "#/scan-history" }
    : parentItem ? { label: parentItem.label, href: `#/${parentItem.key}` } : navGroup(section) ? { label: navGroup(section)! } : undefined;

  const page = (() => {
    if (section === "findings" && arg) return <RunWorkspace tab="finding" arg={decodeURIComponent(arg)} onResumed={() => setStreamKey((k) => k + 1)} />;
    if (RUN_SECTIONS.has(section)) return <RunWorkspace tab={section} arg={arg ? decodeURIComponent(arg) : undefined} onResumed={() => setStreamKey((k) => k + 1)} onStarted={(id) => { setRunId(id); location.hash = "#/live"; }} />;
    switch (section) {
      case "overview": return <Overview />;
      case "assessments": return <Assessments />;
      case "findings": return <FindingsExplorer />;
      case "targets": return <Targets />;
      case "coverage": return <CoverageAnalytics />;
      case "evidence": return <EvidencePage />;
      case "frameworks": return <FrameworkAnalytics />;
      case "atlas": return <AtlasPage />;
      case "owasp": return <Owasp />;
      case "research": return <ResearchDashboard />;
      case "benchmarks": return <Benchmarks />;
      case "experiments": return <Experiments />;
      case "ablation": return <Ablation />;
      case "reports": return <Reports />;
      case "integrations": return <Integrations />;
      case "settings": return <Settings />;
      case "scanner": return <ScannerOverview />;
      case "scan-new": return <NewScan query={new URLSearchParams(query)} />;
      case "scans-active": return <ActiveScans query={new URLSearchParams(query)} />;
      case "scan-history": return <ScanHistory />;
      case "browser-scanner": return <BrowserScanner query={new URLSearchParams(query)} />;
      case "scan-profiles": return <ScanProfiles />;
      case "probe-library": return <ProbeLibrary />;
      case "scan-targets": return <ScanTargets />;
      case "engine-run": return arg ? <EngineResult id={decodeURIComponent(arg)} /> : null;
      default: return null;
    }
  })();

  return (
    <DataContext.Provider value={data}>
      <div className={`app ${prefs.sidebar === "compact" ? "nav-compact" : ""}`}>
        <a className="skip-link" href="#main" onClick={(e) => { e.preventDefault(); mainRef.current?.focus(); }}>Skip to content</a>
        <Sidebar section={active} counts={counts} mobileOpen={menuOpen} onClose={() => setMenuOpen(false)}
          status={{ mode: report ? "report" : "live", backend, stream: conn, runId, version: typeof __APP_VERSION__ === "string" ? __APP_VERSION__ : "dev" }} />
        <div className="main-col">
          <TopBar title={title} parent={parent} filters={filters} setFilters={setFilters} options={options} showFilters={PORTFOLIO.has(section) && !isRun} onMenu={() => setMenuOpen(true)}
            onRefresh={report ? undefined : refresh} refreshing={refreshing} updatedAt={updatedAt}
            onSearch={(q) => { location.hash = `#/findings?${serializeFilters({ ...filters, q })}`; }}
            right={report ? <span className="tag tag-warn" title="This page is a saved report. Data is embedded and does not update.">Offline report</span> : undefined}
            newScan={report ? undefined : { enabled: !!catalog?.launch.enabled, reason: catalog?.launch.reason ?? (catalogState === "error" ? catalogError ?? "Scanner unavailable" : "Checking whether this server can launch scans") }} />
          <main id="main" ref={mainRef} tabIndex={-1} className="content">
            {known ? page : <div className="state">This page does not exist. <a href="#/overview">Go to the overview</a></div>}
          </main>
          <footer className="app-foot"><span>BadToken HYDRA</span><span>{report ? `Offline report · ${report.view.run.id}` : `${summaries.length} assessment${summaries.length === 1 ? "" : "s"} indexed`}</span></footer>
        </div>
      </div>
    </DataContext.Provider>
  );
}
