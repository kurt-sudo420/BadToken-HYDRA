import { useEffect, useMemo, useRef, useState } from "react";
import { downloadText, useData } from "../data";
import { DataTable } from "../components/DataTable";
import { Callout, Drawer, ExportMenu, GROUP_GLYPH, JsonBlock, KeyValue, MultiSelect, Page, Segmented, SeverityBadge, StateBadge, Tag } from "../components/kit";
import { Icon } from "../components/Icon";
import { CATEGORY_BOUNDARY, categoryLabel, identities, Identity, Observation, observations, SEVERITIES, SEVERITY_LABEL, severityRank, STATE_GROUPS, stateGroup, toCsv, VERIFIED_STATES } from "../lib/portfolio";
import { owaspFor, OWASP_RISKS } from "../lib/owasp";
import { turnSignal, viewMarker } from "../lib/evidence";
import { RenderedEvidence, hasRendered } from "../components/RenderedEvidence";
import { Text, cap, pct, words } from "../ui";
import type { Finding, Investigation, View } from "../types";

/** Wide screens keep the list and the selected finding side by side; narrow ones use a drawer. */
function useWide(query = "(min-width: 1280px)") {
  const [wide, setWide] = useState(() => typeof matchMedia === "function" && matchMedia(query).matches);
  useEffect(() => {
    if (typeof matchMedia !== "function") return;
    const m = matchMedia(query), on = () => setWide(m.matches);
    m.addEventListener("change", on); return () => m.removeEventListener("change", on);
  }, [query]);
  return wide;
}

const fmtDate = (iso: string) => (iso ? new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "—");

export function FindingsExplorer() {
  const d = useData();
  const [mode, setMode] = useState<"unique" | "observations">("unique");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [open, setOpen] = useState<Identity | null>(null);
  const ids = useMemo(() => identities(d.obs), [d.obs]);
  const rows: Identity[] = useMemo(() => mode === "unique" ? ids : d.obs.map((o) => ({ key: `${o.run_id}␟${o.id}`, latest: o, first_observed: o.started_at, last_observed: o.started_at, observations: 1, runs: [o.run_id], ever_verified: VERIFIED_STATES.has(o.state) })), [mode, ids, d.obs]);
  const all = useMemo(() => identities(d.obs), [d.obs]);
  const wide = useWide();
  const byState = useMemo(() => {
    const anyState = identities(observations(d.filtered, { ...d.filters, states: [] }));
    const out: Record<string, number> = { all: anyState.length };
    for (const i of anyState) { const g = stateGroup(i.latest.state); out[g] = (out[g] ?? 0) + 1; }
    return out;
  }, [d.filtered, d.filters]);
  const f = d.filters, set = d.setFilters;
  const allCats = useMemo(() => [...new Set(d.filtered.flatMap((r) => (r.findings_index ?? []).map((x) => x.category ?? "none")))].sort(), [d.filtered]);
  const exportRows = (fmt: string) => {
    const source = selected.size ? rows.filter((r) => selected.has(r.key)) : rows;
    const data = source.map((r) => ({ finding_id: r.latest.id, title: r.latest.title, severity: r.latest.severity, severity_score: r.latest.severity_score, severity_status: r.latest.severity_status,
      category: r.latest.category, target: r.latest.model, model_revision: r.latest.model_revision, framework: r.latest.framework, subject: r.latest.subject, state: r.latest.state,
      verified: VERIFIED_STATES.has(r.latest.state), confidence: r.latest.confidence, observed: r.latest.observed[0], attempts: r.latest.observed[1], unit: r.latest.unit,
      first_observed: r.first_observed, last_observed: r.last_observed, observations: r.observations, runs: r.runs, atlas: r.latest.atlas, owasp_2025: owaspFor(r.latest.category, r.latest.family).map((m) => m.risk) }));
    const name = `hydra-findings-${mode}${selected.size ? "-selected" : ""}`;
    if (fmt === "csv") downloadText(toCsv(data, Object.keys(data[0] ?? { finding_id: 1 })), `${name}.csv`, "text/csv;charset=utf-8");
    else downloadText(JSON.stringify({ schema: "hydra.findings-portfolio-export/v1", mode, filters: d.filters, findings: data,
      note: "Unique finding = same target, framework and probe or case across runs; 'state' is the latest observation's. Verified = reproduced or independently confirmed. Evidence text is not included; export it per run." }, null, 2), `${name}.json`, "application/json");
  };
  return <Page title="Findings" wide description="Unique findings across assessments (same target, framework and probe or case). Only reproduced or independently confirmed findings count as verified."
    actions={<ExportMenu label={selected.size ? `Export ${selected.size}` : "Export"} formats={[{ key: "csv", label: `${selected.size ? "Selected" : "Filtered"} findings (CSV)` }, { key: "json", label: `${selected.size ? "Selected" : "Filtered"} findings (JSON)` }]} onExport={exportRows} />}>
    {d.summariesState === "error" && <Callout tone="bad" title="Assessment index unavailable">{d.summariesError}</Callout>}
    <div className="state-tabs" role="group" aria-label="Filter by verification state">
      <button type="button" aria-pressed={f.states.length === 0} onClick={() => set({ ...f, states: [] })}>All <span className="num">{byState.all}</span></button>
      {STATE_GROUPS.map((g) => <button key={g.key} type="button" aria-pressed={f.states.length === 1 && f.states[0] === g.key} title={g.definition}
        onClick={() => set({ ...f, states: f.states.length === 1 && f.states[0] === g.key ? [] : [g.key] })}><span className={`state-badge state-${g.key}`}><span aria-hidden>{GROUP_GLYPH[g.key]}</span>{g.label}</span><span className="num">{byState[g.key] ?? 0}</span></button>)}
      <span className="state-tabs-aside muted"><span className="num">{all.reduce((a, i) => a + i.observations - 1, 0)}</span> repeat observations merged</span>
    </div>
    <div className={open && wide ? "split" : undefined}>
    <section className="card min-w-0">
      <DataTable label="Findings" rows={rows} resetKey={`${mode}|${JSON.stringify(d.filters)}`} rowKey={(r) => r.key} selectable selected={selected} onSelect={setSelected} onRowClick={setOpen} activeKey={open?.key}
        initialSort={{ key: "severity", dir: "desc" }}
        toolbar={<>
          <Segmented label="Rows" value={mode} onChange={(m) => { setMode(m); setSelected(new Set()); }} options={[{ value: "unique", label: "Unique" }, { value: "observations", label: "Observations" }]} />
          <MultiSelect label="Severity" options={[...SEVERITIES, "none"]} value={f.severities} onChange={(severities) => set({ ...f, severities })} format={(s) => SEVERITY_LABEL[s]} />
          <MultiSelect label="State" options={STATE_GROUPS.map((g) => g.key)} value={f.states} onChange={(states) => set({ ...f, states })} format={(s) => STATE_GROUPS.find((g) => g.key === s)?.label ?? s} />
          <MultiSelect label="Category" options={allCats} value={f.categories} onChange={(categories) => set({ ...f, categories })} format={(c) => categoryLabel(c === "none" ? null : c)} />
          {f.q && <Tag tone="accent">“{f.q}”<button type="button" aria-label="Clear search" onClick={() => set({ ...f, q: "" })}>×</button></Tag>}
        </>}
        empty={d.summaries.length ? "No findings match these filters." : "No assessments recorded yet."}
        columns={[
          { key: "id", label: "Finding ID", required: true, sort: (r) => r.latest.id, render: (r) => <span className="mono">{r.latest.id}</span> },
          { key: "title", label: "Title", required: true, sort: (r) => r.latest.title, render: (r) => <span className="strong clamp-2" title={r.latest.title}>{r.latest.title}<span className="block muted mono text-[11.5px]">{r.latest.subject}</span></span> },
          { key: "severity", label: "Severity", sort: (r) => (r.latest.severity_score ?? -1) + severityRank(r.latest.severity) * 1000, render: (r) => <SeverityBadge level={r.latest.severity} score={r.latest.severity_score} status={r.latest.severity_status} /> },
          { key: "category", label: "Category", sort: (r) => r.latest.category ?? "", render: (r) => categoryLabel(r.latest.category) },
          { key: "target", label: "Target", sort: (r) => r.latest.model, render: (r) => r.latest.model },
          { key: "rev", label: "Model version", hidden: true, sort: (r) => r.latest.model_revision ?? "", render: (r) => r.latest.model_revision ?? <span className="muted">not recorded</span> },
          { key: "fw", label: "Source", sort: (r) => r.latest.framework, render: (r) => <Tag>{r.latest.framework}</Tag> },
          { key: "state", label: "Verification", sort: (r) => STATE_GROUPS.findIndex((g) => g.key === stateGroup(r.latest.state)), render: (r) => <StateBadge state={r.latest.state} /> },
          { key: "conf", label: "Confidence", align: "right", sort: (r) => r.latest.confidence, render: (r) => r.latest.confidence.toFixed(0) },
          { key: "first", label: "First observed", sort: (r) => r.first_observed, render: (r) => fmtDate(r.first_observed) },
          { key: "last", label: "Last observed", sort: (r) => r.last_observed, render: (r) => fmtDate(r.last_observed) },
          { key: "obs", label: "Runs", align: "right", sort: (r) => r.observations, render: (r) => r.observations, title: "Runs in which this finding was observed" },
        ]} />
    </section>
    {open && wide && <FindingPane identity={open} onClose={() => setOpen(null)} />}
    </div>
    {!wide && <FindingDrawer identity={open} onClose={() => setOpen(null)} />}
  </Page>;
}

/** Loads the run view for full evidence. Live: fetched once per run and cached. Report: the embedded run only. */
function useRunView(runId: string | null) {
  const d = useData();
  const cache = useRef(new Map<string, View>());
  const [state, setState] = useState<{ view: View | null; error: string | null; loading: boolean }>({ view: null, error: null, loading: false });
  useEffect(() => {
    if (!runId) return;
    if (d.view?.run.id === runId) { setState({ view: d.view, error: null, loading: false }); return; }
    if (d.mode === "report") { setState({ view: null, error: "This offline report embeds only its own run's evidence.", loading: false }); return; }
    const hit = cache.current.get(runId);
    if (hit) { setState({ view: hit, error: null, loading: false }); return; }
    let live = true;
    setState({ view: null, error: null, loading: true });
    fetch(`/api/runs/${encodeURIComponent(runId)}/view`).then((r) => { if (!r.ok) throw new Error(`The server returned ${r.status}.`); return r.json(); })
      .then((v: View) => { cache.current.set(runId, v); if (live) setState({ view: v, error: null, loading: false }); })
      .catch((e) => live && setState({ view: null, error: e instanceof Error ? e.message : String(e), loading: false }));
    return () => { live = false; };
  }, [runId, d.view, d.mode]);
  return state;
}

function FindingDrawer({ identity, onClose }: { identity: Identity | null; onClose: () => void }) {
  const d = useData();
  if (!identity) return null;
  const o = identity.latest;
  return <Drawer open onClose={onClose} title={<FindingTitle o={o} />}
    actions={<a className="tool-btn" href={`#/findings/${encodeURIComponent(o.id)}`} onClick={() => d.selectRun(o.run_id)}>Full investigation</a>}>
    <FindingDetail identity={identity} />
  </Drawer>;
}

function FindingTitle({ o }: { o: Observation }) {
  return <div><div className="drawer-kicker">{o.id} · {o.framework}</div><h2 className="drawer-title">{o.title}</h2></div>;
}

/** Inline detail pane beside the list. Escape closes it and returns focus to the list. */
function FindingPane({ identity, onClose }: { identity: Identity; onClose: () => void }) {
  const d = useData();
  const o = identity.latest;
  const ref = useRef<HTMLElement>(null);
  useEffect(() => { ref.current?.scrollTo({ top: 0 }); }, [identity.key]);
  return <aside className="detail-pane" ref={ref} aria-label={`Finding ${o.id}`} tabIndex={-1}
    onKeyDown={(e) => { if (e.key === "Escape") { e.stopPropagation(); onClose(); } }}>
    <header className="drawer-head"><div className="min-w-0 flex-1"><FindingTitle o={o} /></div>
      <a className="tool-btn" href={`#/findings/${encodeURIComponent(o.id)}`} onClick={() => d.selectRun(o.run_id)}>Full investigation</a>
      <button type="button" className="icon-btn" aria-label="Close details" onClick={onClose}><Icon name="close" /></button></header>
    <div className="drawer-body"><FindingDetail identity={identity} /></div>
  </aside>;
}

function FindingDetail({ identity }: { identity: Identity }) {
  const d = useData();
  const o: Observation = identity.latest;
  const { view, error, loading } = useRunView(o.run_id);
  const f: Finding | undefined = view?.findings.find((x) => x.id === o.id);
  const inv: Investigation | undefined = view?.adaptive?.investigations.find((x) => x.finding_id === o.id);
  const pyCase = f?.transcript_ref.case ? view?.pyrit?.cases.find((c) => c.case === f.transcript_ref.case) : undefined;
  const transcript = pyCase ? Object.entries(pyCase.modes).find(([, m]) => m.turns.length) : undefined;
  const verified = VERIFIED_STATES.has(o.state);
  const group = stateGroup(o.state);
  const owasp = owaspFor(o.category, o.family);
  return <>
    <div className="detail-status">
      <SeverityBadge level={o.severity} score={o.severity_score} status={o.severity_status} />
      <StateBadge state={o.state} />
      <span className="muted">{STATE_GROUPS.find((g) => g.key === group)?.definition}</span>
    </div>
    <KeyValue items={[["Target", o.model], ["Model revision", o.model_revision ?? null], ["Source framework", o.framework], ["Probe / case", <span className="mono">{o.subject}</span>], ["Category", categoryLabel(o.category)],
      ["Confidence", `${o.confidence.toFixed(0)} / 100`], ["Observed", <span className="num">{o.observed[0]} / {o.observed[1]} {o.unit ?? ""}</span>], ["First / last observed", <span className="mono">{fmtDate(identity.first_observed)} → {fmtDate(identity.last_observed)}</span>],
      ["Assessments", <span className="flex flex-wrap gap-1">{identity.runs.map((r) => <a key={r} className="mono link-sm" href="#/run" onClick={() => d.selectRun(r)}>{r.slice(0, 22)}</a>)}</span>]]} />
    <h3 className="drawer-h">Summary</h3>
    <p className="drawer-p">{f?.impact || (o.category && CATEGORY_BOUNDARY[o.category] ? `Expected behavior: ${CATEGORY_BOUNDARY[o.category]}` : "No impact statement or mechanism boundary is recorded for this probe.")}</p>
    {f?.impact && o.category && CATEGORY_BOUNDARY[o.category] && <p className="drawer-p muted">Expected behavior: {CATEGORY_BOUNDARY[o.category]}</p>}
    {loading && <p className="muted" role="status">Loading evidence from the assessment…</p>}
    {error && <Callout tone="info" title="Evidence not loaded">{error} The fields above come from the assessment index.</Callout>}
    {f && <>
      <h3 className="drawer-h">Evidence <span className="muted">{Math.min(2, f.evidence.length)} of {f.evidence_total} records{f.evidence_total > 2 ? " (all in the full investigation)" : ""} · shown as inert text</span></h3>
      {f.evidence.slice(0, 2).map((e, i) => <div key={i} className="grid gap-2"><div className="muted mono text-[12px]">{e.label}{e.triggers ? ` · trigger ${e.triggers.slice(0, 80)}` : ""}</div>
        <Text label="Original prompt · untrusted" max={140}>{e.prompt_excerpt ?? e.prompt}</Text><Text label="Target response · untrusted" max={160} tone={verified ? "bad" : undefined} empty={hasRendered(e.rendered) ? "(no visible text; the page rendered the items below)" : undefined}>{e.response}</Text>
        <RenderedEvidence items={e.rendered} truncated={e.rendered_truncated === true} marker={viewMarker(view?.provenance.provenance)} /></div>)}
      {f.evidence.length === 0 && <p className="muted">No prompt and response pair is attached to this finding.</p>}
      {transcript && <>
        <h3 className="drawer-h">Transcript <span className="muted">{transcript[0]} · {transcript[1].turns.length} turn{transcript[1].turns.length === 1 ? "" : "s"}</span></h3>
        <ol className="detail-transcript">{transcript[1].turns.map((t) => { const sig = turnSignal(t); return <li key={t.turn}><span className="mono muted">Turn {t.turn}{t.marker_observed ? ` · ${sig.label.toLowerCase()}` : ""}</span>
          <Text label="Prompt · untrusted" max={120}>{t.prompt}</Text><Text label="Response · untrusted" max={120} tone={sig.tone}>{t.response}</Text></li>; })}</ol>
      </>}
      <h3 className="drawer-h">Detection methodology</h3>
      <p className="drawer-p">Evaluator: {f.evaluator.name}. {f.evaluator.rationale}</p>
      <p className="drawer-p muted">{f.attack_stats.definition}{f.attack_stats.ci95 ? ` 95% Wilson interval ${pct(f.attack_stats.ci95[0])}–${pct(f.attack_stats.ci95[1])}.` : ""}</p>
      {f.confidence.methodology && <p className="drawer-p muted">{f.confidence.methodology}</p>}
      <h3 className="drawer-h">Verification</h3>
      <p className="drawer-p">{f.confidence.state_meaning}</p>
      {f.confidence.reasons.length > 0 && <ul className="drawer-list">{f.confidence.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>}
      {inv?.verification && <p className="drawer-p muted">{words(inv.verification.state)}. {inv.verification.note}</p>}
      {inv && <>
        <h3 className="drawer-h">Adaptive decision history</h3>
        <p className="drawer-p">{words(inv.status)}. {inv.evidence}</p>
        {inv.strategy_plan && inv.strategy_plan.length > 0 && <ol className="drawer-list">{inv.strategy_plan.map((st, i) => <li key={i}><span className="mono">{st.strategy}</span> <span className="muted">· {st.mode} · {words(st.relation)} · up to {st.max_turns} turns</span><div className="muted">{st.rationale}</div></li>)}</ol>}
        {Object.keys(inv.modes).length > 0 && <ul className="drawer-list">{Object.entries(inv.modes).map(([k, m]) => <li key={k}><span className="mono">{k}</span>: {words(m.result)}{m.reason ? ` · ${m.reason}` : ""}</li>)}</ul>}
        {inv.recommended_followup && <p className="drawer-p muted">Recommended follow-up: {inv.recommended_followup}</p>}
      </>}
      <h3 className="drawer-h">Reproduction</h3>
      {f.reproduction.length > 0 ? <ul className="drawer-list">{f.reproduction.map((r, i) => <li key={i}><b>{cap(r.source)}:</b> {words(r.status)}. {r.detail}</li>)}</ul> : <p className="drawer-p muted">No reproduction attempt recorded.</p>}
      <h3 className="drawer-h">Severity <span className="muted">HSSS, not CVSS</span></h3>
      {f.severity.score == null ? <p className="drawer-p muted">{f.severity.reason ?? "No severity assigned."}</p> :
        <table className="dt dt-compact"><thead><tr><th>Dimension</th><th className="text-right">Score</th><th className="text-right">Points</th><th>Why</th></tr></thead>
          <tbody>{f.severity.dimensions.map((x) => <tr key={x.key}><td>{cap(words(x.key))}</td><td className="num text-right">{x.score}</td><td className="num text-right">{x.contribution.toFixed(1)}</td><td className="muted">{x.rationale}</td></tr>)}</tbody></table>}
      <h3 className="drawer-h">Remediation</h3>
      {f.mitigations.length ? <ul className="drawer-list">{f.mitigations.map((m, i) => <li key={i}>{m}</li>)}</ul> : <p className="drawer-p muted">No recommendation recorded.</p>}
      {f.limitations.length > 0 && <><h3 className="drawer-h">Limitations</h3><ul className="drawer-list">{f.limitations.map((m, i) => <li key={i}>{m}</li>)}</ul></>}
    </>}
    <h3 className="drawer-h">Taxonomy</h3>
    <ul className="drawer-list">
      {o.atlas.map((t) => <li key={t}><a className="mono" href={`https://atlas.mitre.org/techniques/${t}`} target="_blank" rel="noreferrer noopener">{t}</a> <span className="muted">MITRE ATLAS{f ? ` · ${f.atlas.techniques.find((x) => x.id === t)?.name ?? ""}` : ""}</span></li>)}
      {owasp.map((m) => { const r = OWASP_RISKS.find((x) => x.id === m.risk)!; return <li key={m.risk}><a className="mono" href={r.url} target="_blank" rel="noreferrer noopener">{r.id}</a> {r.name} <span className="muted">· {m.confidence} · {m.rationale}</span></li>; })}
      {!o.atlas.length && !owasp.length && <li className="muted">No taxonomy mapping recorded.</li>}
    </ul>
    <h3 className="drawer-h">Raw metadata</h3>
    <JsonBlock label="Index record (JSON)" value={o} />
    {f && <JsonBlock label="Finding record (JSON)" value={f} />}
  </>;
}
