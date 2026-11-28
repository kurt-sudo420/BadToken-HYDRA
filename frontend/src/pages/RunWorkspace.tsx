// One assessment, in depth. Hosts the existing per-run views unchanged (their evidence,
// statistics and methodology were verified earlier), under a shared header and tab strip.
import { useData } from "../data";
import { Overview as RunSummaryView } from "../views/Overview";
import { Live } from "../views/Live";
import { Coverage } from "../views/Coverage";
import { Engine } from "../views/Engine";
import { Findings } from "../views/Findings";
import { Garak, Pyrit } from "../views/Frameworks";
import { Adaptive, Methods } from "../views/Other";
import { Compare, HistoryView, WebRedTeam } from "../views/Research";
import { Analytics } from "../views/Analytics";
import { Scan } from "../views/Scan";
import { Page, Tag } from "../components/kit";
import { Verdict, duration } from "../ui";
import type { View } from "../types";

export const RUN_TABS: { key: string; label: string; when?: (v: View) => boolean }[] = [
  { key: "run", label: "Summary" }, { key: "live", label: "Timeline" }, { key: "run-coverage", label: "Coverage & chains", when: (v) => !!v.coverage },
  { key: "garak", label: "Garak", when: (v) => !!v.garak }, { key: "pyrit", label: "PyRIT", when: (v) => !!v.pyrit }, { key: "webredteam", label: "WebRedTeam", when: (v) => !!v.webredteam },
  { key: "engine", label: "Adaptive engine", when: (v) => !!v.adaptive }, { key: "adaptive", label: "Follow-ups", when: (v) => !!v.adaptive },
  { key: "analytics", label: "Measurements", when: (v) => !!v.research }, { key: "compare", label: "Compare" }, { key: "history", label: "Run history" }, { key: "methods", label: "Methods & provenance" },
];

export function RunWorkspace({ tab, arg, onResumed, onStarted }: { tab: string; arg?: string; onResumed: () => void; onStarted?: (id: string) => void }) {
  const d = useData();
  const live = d.mode === "live";
  if (tab === "scan") {
    if (!live) return <Page title="New assessment" crumbs={[{ label: "Assessments", href: "#/assessments" }, { label: "New" }]}><div className="state">Launching assessments needs the live dashboard server (<code>badtoken dashboard RUNS_DIR</code>). This is an offline report.</div></Page>;
    return <Page title="New assessment" crumbs={[{ label: "Assessments", href: "#/assessments" }, { label: "New assessment" }]}
      description="Configure an authorized target, frameworks, budgets and follow-ups. The plan is validated by the server before anything is sent; options the installed frameworks cannot run are disabled with the reason.">
      <ol className="steps" aria-label="Assessment workflow">{["Authorized target", "Frameworks & probes", "Strategies & objectives", "Budgets & limits", "Adaptive follow-ups", "Review plan", "Start"].map((s, i) => <li key={s}><span className="num">{i + 1}</span>{s}</li>)}</ol>
      <div className="legacy"><Scan onStarted={(id) => onStarted?.(id)} /></div>
    </Page>;
  }
  const v = d.view;
  if (!v) return <Page title="Assessment"><div className={d.viewError ? "state state-error" : "state"} role="status">{d.viewError ?? "Loading assessment…"}</div></Page>;
  const tabs = RUN_TABS.filter((t) => !t.when || t.when(v));
  const current = tab === "finding" ? "run" : tab;
  const finding = tab === "finding" ? v.findings.find((f) => f.id === arg) : null;
  return <Page title={v.run.target.model || "Assessment"} wide
    crumbs={[{ label: "Assessments", href: "#/assessments" }, { label: v.run.id, href: "#/run" }, ...(finding ? [{ label: "Findings", href: `#/findings?run=${encodeURIComponent(v.run.id)}` }, { label: finding.id }] : [])]}
    description={<span className="run-meta"><Verdict value={v.run.status} /><span>{v.run.target.runtime || "runtime not recorded"}</span><span>{v.run.frameworks.join(" + ") || "no framework recorded"}</span><span>{duration(v.run.duration_seconds)}</span><span>{v.run.started_at ? new Date(v.run.started_at).toLocaleString() : "start not recorded"}</span>{live ? <Tag tone="accent">Stream {d.conn}</Tag> : <Tag tone="warn">Recorded</Tag>}</span>}
    actions={live && d.runs.length > 1 ? <label className="field field-inline">Assessment<select value={d.runId ?? ""} onChange={(e) => d.selectRun(e.target.value)}>{d.runs.map((r) => <option key={r.run_id} value={r.run_id}>{r.run_id.slice(0, 22)} · {r.model ?? ""} · {r.status ?? ""}</option>)}</select></label> : undefined}>
    <nav className="tabs" aria-label="Assessment sections">{tabs.map((t) => <a key={t.key} href={`#/${t.key}`} aria-current={current === t.key ? "page" : undefined}>{t.label}</a>)}</nav>
    <div className="legacy">
      {tab === "finding" && <Findings view={v} selected={arg} />}
      {tab === "run" && <RunSummaryView view={v} />}
      {tab === "live" && <Live view={v} events={d.events} conn={d.conn} onResumed={onResumed} />}
      {tab === "run-coverage" && <Coverage view={v} live={live} />}
      {tab === "engine" && <Engine view={v} events={d.events} live={live} />}
      {tab === "garak" && v.garak && <Garak view={v} focus={arg} />}
      {tab === "pyrit" && v.pyrit && <Pyrit view={v} focus={arg} />}
      {tab === "adaptive" && v.adaptive && <Adaptive view={v} />}
      {tab === "webredteam" && v.webredteam && <WebRedTeam view={v} />}
      {tab === "analytics" && <Analytics view={v} />}
      {tab === "compare" && <Compare view={v} runs={d.runs} embedded={d.embeddedComparison} />}
      {tab === "history" && <HistoryView history={d.historyDoc} current={v.run.id} />}
      {tab === "methods" && <Methods view={v} />}
      {!tabs.some((t) => t.key === tab) && tab !== "finding" && <div className="state">This section is not available for this assessment. <a href="#/run">Return to the summary</a></div>}
    </div>
  </Page>;
}
