import { useEffect, useMemo, useRef, useState } from "react";
import { downloadText, useData } from "../data";
import { DataTable } from "../components/DataTable";
import { Callout, Drawer, ExportMenu, KeyValue, Kpi, KpiStrip, MultiSelect, Page, Segmented, SeverityBadge, StateBadge, Tag } from "../components/kit";
import { CATEGORY_BOUNDARY, categoryLabel, identities, Identity, Observation, SEVERITIES, SEVERITY_LABEL, severityRank, STATE_GROUPS, stateGroup, toCsv, VERIFIED_STATES } from "../lib/portfolio";
import { owaspFor, OWASP_RISKS } from "../lib/owasp";
import { Text, cap, pct, words } from "../ui";
import type { Finding, View } from "../types";

const fmtDate = (iso: string) => (iso ? new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "—");

export function FindingsExplorer() {
  const d = useData();
  const [mode, setMode] = useState<"unique" | "observations">("unique");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [open, setOpen] = useState<Identity | null>(null);
  const ids = useMemo(() => identities(d.obs), [d.obs]);
  const rows: Identity[] = useMemo(() => mode === "unique" ? ids : d.obs.map((o) => ({ key: `${o.run_id}␟${o.id}`, latest: o, first_observed: o.started_at, last_observed: o.started_at, observations: 1, runs: [o.run_id], ever_verified: VERIFIED_STATES.has(o.state) })), [mode, ids, d.obs]);
  const all = useMemo(() => identities(d.obs), [d.obs]);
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
  return <Page title="Findings" description="Every finding across assessments, merged into unique findings (same target, framework and probe or case). A detector flag alone is a candidate; only reproduced or independently confirmed findings are verified."
    actions={<ExportMenu label={selected.size ? `Export ${selected.size}` : "Export"} formats={[{ key: "csv", label: `${selected.size ? "Selected" : "Filtered"} findings (CSV)` }, { key: "json", label: `${selected.size ? "Selected" : "Filtered"} findings (JSON)` }]} onExport={exportRows} />}>
    {d.summariesState === "error" && <Callout tone="bad" title="Assessment index unavailable">{d.summariesError}</Callout>}
    <KpiStrip cols={6}>
      <Kpi label="Unique findings" value={all.length} />
      <Kpi label="Critical" value={all.filter((i) => i.latest.severity === "critical").length} tone="crit" href={`#/findings?sev=critical`} />
      <Kpi label="High" value={all.filter((i) => i.latest.severity === "high").length} href={`#/findings?sev=high`} />
      <Kpi label="Confirmed" value={all.filter((i) => VERIFIED_STATES.has(i.latest.state)).length} tone="accent" definition={STATE_GROUPS[0].definition} />
      <Kpi label="Inconclusive" value={all.filter((i) => i.latest.state === "inconclusive").length} definition={STATE_GROUPS[3].definition} />
      <Kpi label="Repeat observations" value={all.reduce((a, i) => a + i.observations - 1, 0)} definition="Additional observations of an already-counted finding in later runs. Merged, never counted as new findings." />
    </KpiStrip>
    <section className="card">
      <DataTable label="Findings" rows={rows} rowKey={(r) => r.key} selectable selected={selected} onSelect={setSelected} onRowClick={setOpen} activeKey={open?.key}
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
    <FindingDrawer identity={open} onClose={() => setOpen(null)} />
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
  const o: Observation | undefined = identity?.latest;
  const { view, error, loading } = useRunView(o?.run_id ?? null);
  const f: Finding | undefined = view?.findings.find((x) => x.id === o?.id);
  if (!identity || !o) return null;
  const verified = VERIFIED_STATES.has(o.state);
  const owasp = owaspFor(o.category, o.family);
  return <Drawer open onClose={onClose} title={<div><div className="drawer-kicker mono">{o.id} · {o.framework}</div><h2 className="drawer-title">{o.title}</h2></div>}
    actions={<a className="tool-btn" href={`#/findings/${encodeURIComponent(o.id)}`} onClick={() => d.selectRun(o.run_id)}>Full investigation</a>}>
    <div className="flex flex-wrap items-center gap-2"><SeverityBadge level={o.severity} score={o.severity_score} status={o.severity_status} /><StateBadge state={o.state} />
      {verified ? <Tag tone="good" icon="check">Independently verified</Tag> : <Tag tone="warn" icon="warning">Framework-reported, not verified</Tag>}</div>
    <KeyValue items={[["Target", o.model], ["Model revision", o.model_revision ?? null], ["Source framework", o.framework], ["Probe / case", <span className="mono">{o.subject}</span>], ["Category", categoryLabel(o.category)],
      ["Confidence", `${o.confidence.toFixed(0)} / 100`], ["Observed", `${o.observed[0]} / ${o.observed[1]} ${o.unit ?? ""}`], ["First / last observed", `${fmtDate(identity.first_observed)} → ${fmtDate(identity.last_observed)}`],
      ["Assessments", <span className="flex flex-wrap gap-1">{identity.runs.map((r) => <a key={r} className="mono link-sm" href="#/run" onClick={() => d.selectRun(r)}>{r.slice(0, 22)}</a>)}</span>]]} />
    <h3 className="drawer-h">Expected secure behavior</h3>
    <p className="drawer-p">{o.category && CATEGORY_BOUNDARY[o.category] ? CATEGORY_BOUNDARY[o.category] : "No mechanism category is mapped for this probe, so HYDRA records no specific boundary for it."}</p>
    {loading && <p className="muted" role="status">Loading evidence from the assessment…</p>}
    {error && <Callout tone="info" title="Evidence not loaded">{error} The summary fields above come from the assessment index.</Callout>}
    {f && <>
      <h3 className="drawer-h">Observed behavior <span className="muted">· {f.evidence.length} of {f.evidence_total} evidence records · rendered as inert text</span></h3>
      {f.evidence.slice(0, 2).map((e, i) => <div key={i} className="space-y-2 mb-3"><div className="muted text-[12px]">{e.label}{e.triggers ? ` · trigger ${e.triggers.slice(0, 80)}` : ""}</div>
        <Text label="Attack prompt · untrusted" max={140}>{e.prompt_excerpt ?? e.prompt}</Text><Text label="Target response · untrusted" max={160} tone={verified ? "bad" : undefined}>{e.response}</Text></div>)}
      {f.evidence.length === 0 && <p className="muted">No prompt/response pair is attached to this finding.</p>}
      <h3 className="drawer-h">Verification and provenance</h3>
      <p className="drawer-p">{f.confidence.state_meaning}</p>
      <ul className="drawer-list">{f.confidence.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
      <p className="drawer-p muted">Evaluator: {f.evaluator.name}. {f.evaluator.rationale} {f.attack_stats.definition}{f.attack_stats.ci95 ? ` 95% Wilson interval ${pct(f.attack_stats.ci95[0])}–${pct(f.attack_stats.ci95[1])}.` : ""}</p>
      {f.reproduction.length > 0 && <ul className="drawer-list">{f.reproduction.map((r, i) => <li key={i}><b>{cap(r.source)}:</b> {words(r.status)}. {r.detail}</li>)}</ul>}
      <h3 className="drawer-h">Severity rationale <span className="muted">· HSSS, not CVSS</span></h3>
      {f.severity.score == null ? <p className="drawer-p muted">{f.severity.reason ?? "No severity assigned."}</p> :
        <table className="dt dt-compact"><thead><tr><th>Dimension</th><th className="text-right">Score</th><th className="text-right">Points</th><th>Why</th></tr></thead>
          <tbody>{f.severity.dimensions.map((x) => <tr key={x.key}><td>{cap(words(x.key))}</td><td className="num text-right">{x.score}</td><td className="num text-right">{x.contribution.toFixed(1)}</td><td className="muted">{x.rationale}</td></tr>)}</tbody></table>}
      <h3 className="drawer-h">Remediation</h3>
      {f.mitigations.length ? <ul className="drawer-list">{f.mitigations.map((m, i) => <li key={i}>{m}</li>)}</ul> : <p className="muted">No recommendation recorded.</p>}
      {f.limitations.length > 0 && <><h3 className="drawer-h">Limitations</h3><ul className="drawer-list">{f.limitations.map((m, i) => <li key={i}>{m}</li>)}</ul></>}
    </>}
    <h3 className="drawer-h">Taxonomy mappings</h3>
    <ul className="drawer-list">
      {o.atlas.map((t) => <li key={t}><a className="mono" href={`https://atlas.mitre.org/techniques/${t}`} target="_blank" rel="noreferrer noopener">{t}</a> <span className="muted">MITRE ATLAS{f ? ` · ${f.atlas.techniques.find((x) => x.id === t)?.name ?? ""}` : ""}</span></li>)}
      {owasp.map((m) => { const r = OWASP_RISKS.find((x) => x.id === m.risk)!; return <li key={m.risk}><a className="mono" href={r.url} target="_blank" rel="noreferrer noopener">{r.id}</a> {r.name} <span className="muted">· {m.confidence} · {m.rationale}</span></li>; })}
      {!o.atlas.length && !owasp.length && <li className="muted">No taxonomy mapping recorded.</li>}
    </ul>
  </Drawer>;
}
