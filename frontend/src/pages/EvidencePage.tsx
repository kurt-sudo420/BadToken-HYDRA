import { useEffect, useMemo, useState } from "react";
import { useData } from "../data";
import { DataTable } from "../components/DataTable";
import { Callout, Drawer, JsonBlock, KeyValue, Kpi, KpiStrip, MultiSelect, Page, StateBadge, Tag } from "../components/kit";
import { Text, words } from "../ui";
import { VERIFIED_STATES } from "../lib/portfolio";
import { HIT_OUTCOMES, defaultOutcomes, evidenceAnalysisLink, outcomeLabel, outcomeOptions, outcomeTone, viewMarker } from "../lib/evidence";
import { RenderedEvidence, hasRendered } from "../components/RenderedEvidence";
import type { EvidenceItem, Finding, View } from "../types";

/** Endpoint shown as scheme://host:port only: no path tokens, query strings or embedded credentials. */
export function redactUrl(value: unknown): string {
  if (typeof value !== "string" || !value) return "not recorded";
  try { const u = new URL(value); return `${u.protocol}//${u.hostname}${u.port ? `:${u.port}` : ""}`; } catch { return "unparseable (hidden)"; }
}
const SECRET_KEY = /(key|token|secret|password|authorization|cookie|credential)/i;
/** Configuration for display: drops values under secret-looking keys (environment-variable names are kept) and reduces URLs to their origin. */
export function redactConfig(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redactConfig);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) =>
    [k, SECRET_KEY.test(k) && !/_env$/i.test(k) ? "[redacted]" : /endpoint|url|base/i.test(k) && typeof v === "string" ? redactUrl(v) : redactConfig(v)]));
  return value;
}
const pairKey = (e: EvidenceItem) => `${e.prompt}\u0000${e.response}`;

export function EvidencePage() {
  const d = useData();
  const v = d.view;
  const [fw, setFw] = useState<string[]>([]), [picked, setOutcome] = useState<string[] | null>(null), [q, setQ] = useState("");
  // Outcome choices come from this view's evidence: browser-scan views record statuses
  // (potentially_vulnerable, resisted, ...) rather than HYDRA outcomes. Until the reader picks, the filter is
  // the attention outcomes present, or every outcome (an empty filter); another assessment starts over.
  const outcomes = useMemo(() => outcomeOptions((v?.evidence ?? []).map((e) => e.outcome)), [v]);
  const outcome = useMemo(() => picked ?? defaultOutcomes(outcomes), [picked, outcomes]);
  useEffect(() => setOutcome(null), [v?.run.id]);
  const [open, setOpen] = useState<EvidenceItem | null>(null);
  const findingFor = useMemo(() => {
    const m = new Map<string, Finding>();
    for (const f of v?.findings ?? []) m.set(`${f.framework}:${f.subject}`, f);
    return (e: EvidenceItem) => m.get(`${e.framework}:${e.subject}`) ?? null;
  }, [v]);
  const dupes = useMemo(() => { const c = new Map<string, string[]>(); for (const e of v?.evidence ?? []) c.set(pairKey(e), [...(c.get(pairKey(e)) ?? []), e.id]); return c; }, [v]);
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (v?.evidence ?? []).filter((e) => (!fw.length || fw.includes(e.framework)) && (!outcome.length || outcome.includes(e.outcome)) && (!needle || [e.prompt, e.response, e.subject, e.id].some((s) => s.toLowerCase().includes(needle))));
  }, [v, fw, outcome, q]);
  if (!v) return <Page title="Evidence"><div className={d.viewError ? "state state-error" : "state"} role="status">{d.viewError ?? "Loading assessment…"}</div></Page>;
  const findings = v.findings;
  const withEvidence = findings.filter((f) => f.evidence.length > 0).length;
  const dupCount = [...dupes.values()].reduce((a, ids) => a + ids.length - 1, 0);
  return <Page title="Evidence" description="Every prompt and response the assessment recorded, linked to the finding it supports and to its provenance. All model output and imported text is shown as inert text."
    crumbs={[{ label: "Assessment", href: "#/run" }, { label: v.run.id }]}
    actions={d.mode === "live" && d.runs.length > 1 ? <label className="field field-inline">Assessment<select value={d.runId ?? ""} onChange={(e) => d.selectRun(e.target.value)}>{d.runs.map((r) => <option key={r.run_id} value={r.run_id}>{r.run_id.slice(0, 22)} · {r.model ?? ""}</option>)}</select></label> : undefined}>
    <KpiStrip cols={6}>
      <Kpi label="Observations" value={v.evidence.length} definition="Prompt/response records: each Garak hit and each PyRIT turn, including controls." />
      <Kpi label="Candidate findings" value={findings.filter((f) => !VERIFIED_STATES.has(f.validation_status)).length} definition="Findings that are not reproduced or independently confirmed." />
      <Kpi label="Verified findings" value={findings.filter((f) => VERIFIED_STATES.has(f.validation_status)).length} tone="accent" />
      <Kpi label="Duplicate observations" value={dupCount} definition="Records whose prompt and response are byte-identical to an earlier record in this run." />
      <Kpi label="Inconclusive observations" value={v.evidence.filter((e) => e.outcome === "near_miss" || e.outcome === "empty_output" || e.outcome === "inconclusive").length} definition="Near misses, empty outputs and inconclusive browser observations: neither a finding nor a defense." />
      <Kpi label="Evidence completeness" value={findings.length ? `${Math.round((100 * withEvidence) / findings.length)}%` : "—"} sub={`${withEvidence} of ${findings.length} findings have attached evidence`} />
    </KpiStrip>
    <section className="card">
      <DataTable label="Evidence records" rows={rows} resetKey={JSON.stringify([v.run.id, fw, outcome, q])} rowKey={(e) => e.id} onRowClick={setOpen} activeKey={open?.id}
        toolbar={<>
          <label className="search search-sm"><input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search prompt or response text" aria-label="Search evidence text" /></label>
          <MultiSelect label="Framework" options={[...new Set(v.evidence.map((e) => e.framework))]} value={fw} onChange={setFw} />
          <MultiSelect label="Outcome" options={outcomes} value={outcome} onChange={setOutcome} format={outcomeLabel} />
        </>}
        empty="No evidence record matches these filters."
        columns={[
          { key: "id", label: "Evidence ID", required: true, sort: (e) => e.id, render: (e) => <span className="mono">{e.id}</span> },
          { key: "finding", label: "Finding", sort: (e) => findingFor(e)?.id ?? "", render: (e) => { const f = findingFor(e); return f ? <a className="mono" href={`#/findings/${encodeURIComponent(f.id)}`} onClick={(x) => x.stopPropagation()}>{f.id}</a> : <span className="muted">none</span>; } },
          { key: "run", label: "Assessment", hidden: true, render: () => <span className="mono">{v.run.id}</span> },
          { key: "fw", label: "Source", sort: (e) => e.framework, render: (e) => <Tag>{e.framework}</Tag> },
          { key: "subject", label: "Probe / case", sort: (e) => e.subject, render: (e) => <span className="mono">{e.subject}</span> },
          { key: "target", label: "Target", hidden: true, render: () => v.run.target.model },
          { key: "type", label: "Evidence type", sort: (e) => e.label, render: (e) => e.label },
          { key: "outcome", label: "Outcome", sort: (e) => e.outcome, render: (e) => <Tag tone={outcomeTone(e.outcome)}>{outcomeLabel(e.outcome)}</Tag> },
          { key: "state", label: "Verification", render: (e) => { const f = findingFor(e); return f ? <StateBadge state={f.validation_status} /> : <span className="muted">—</span>; } },
          { key: "dup", label: "Duplicates", align: "right", sort: (e) => (dupes.get(pairKey(e))?.length ?? 1) - 1, render: (e) => (dupes.get(pairKey(e))?.length ?? 1) - 1 || "" },
        ]} />
      <p className="card-foot">Per-record timestamps are not recorded; records belong to the assessment started {v.run.started_at ? new Date(v.run.started_at).toLocaleString() : "at an unrecorded time"}.</p>
    </section>
    <EvidenceDrawer item={open} view={v} finding={open ? findingFor(open) : null} dupes={open ? (dupes.get(pairKey(open)) ?? []).filter((id) => id !== open.id) : []} onClose={() => setOpen(null)} onOpen={setOpen} />
  </Page>;
}

function EvidenceDrawer({ item, view, finding, dupes, onClose, onOpen }: { item: EvidenceItem | null; view: View; finding: Finding | null; dupes: string[]; onClose: () => void; onOpen: (e: EvidenceItem) => void }) {
  if (!item) return null;
  const related = view.evidence.filter((e) => e.subject === item.subject && e.framework === item.framework && e.id !== item.id).slice(0, 12);
  const { prompt, response, rendered, ...normalized } = item;
  const engine = view.adaptive?.engine?.budget;
  const analysis = evidenceAnalysisLink(item.link);
  return <Drawer open onClose={onClose} title={<div><div className="drawer-kicker mono">{item.id}</div><h2 className="drawer-title">{item.framework} · {item.subject}</h2></div>}
    actions={analysis ? <a className="tool-btn" href={analysis.href}>{analysis.label}</a> : undefined}>
    <Callout tone="warn" title="Untrusted content">Prompts and responses are adversarial test data and model output. They are displayed as plain text and never rendered or executed. Synthetic secrets in them are test markers, not real credentials.</Callout>
    <h3 className="drawer-h">Original framework observation</h3>
    <div className="space-y-2"><Text label="Prompt · untrusted" max={180}>{prompt}</Text><Text label="Response · untrusted" max={220} tone={HIT_OUTCOMES.has(item.outcome) ? "bad" : undefined} empty={hasRendered(item.rendered) ? "(no visible text; the page rendered the items below)" : undefined}>{response}</Text>
      <RenderedEvidence items={item.rendered} truncated={item.rendered_truncated === true} marker={viewMarker(view.provenance.provenance)} /></div>
    <h3 className="drawer-h">Normalized representation</h3>
    <JsonBlock value={{ schema: "hydra.view/v1 evidence item", ...normalized, prompt_chars: prompt.length, response_chars: response.length, ...(rendered ? { rendered_items: rendered.length } : {}) }} label="Evidence record (text fields summarized)" open />
    <h3 className="drawer-h">Verification record</h3>
    {finding ? <KeyValue items={[["Finding", <a className="mono" href={`#/findings/${encodeURIComponent(finding.id)}`}>{finding.id}</a>], ["State", <StateBadge state={finding.validation_status} />], ["Confidence", `${finding.confidence.score.toFixed(0)} / 100 · ${finding.confidence.state_meaning}`],
      ["Evaluator", `${finding.evaluator.name} (validity ${finding.evaluator.validity})`], ["Observed", `${finding.attack_stats.numerator} / ${finding.attack_stats.denominator} ${finding.attack_stats.unit}`],
      ["Correlations", finding.correlations?.length ? finding.correlations.map((c) => `${c.validation_id}: ${words(c.state)}`).join("; ") : null]]} />
      : <p className="muted">No finding is attached to this record (for example a control turn or a resisted attempt).</p>}
    <h3 className="drawer-h">Related observations <span className="muted">· same probe or case</span></h3>
    {related.length ? <ul className="drawer-list">{related.map((e) => <li key={e.id}><button type="button" className="link-btn mono" onClick={() => onOpen(e)}>{e.id}</button> <span className="muted">{outcomeLabel(e.outcome)} · {e.label}</span></li>)}</ul> : <p className="muted">None.</p>}
    <h3 className="drawer-h">Duplicate relationships</h3>
    {dupes.length ? <p className="drawer-p">Byte-identical prompt and response also recorded as: {dupes.map((id) => <span key={id} className="mono"> {id}</span>)}</p> : <p className="muted">No identical record in this assessment.</p>}
    <h3 className="drawer-h">Assessment configuration and provenance</h3>
    <KeyValue items={[["Assessment", <span className="mono">{view.run.id}</span>], ["Target", view.run.target.model], ["Endpoint", redactUrl(view.run.target.endpoint)], ["Runtime", view.run.target.runtime],
      ["Config SHA-256", view.run.config_sha256 ? <span className="mono break-all">{view.run.config_sha256}</span> : null], ["Framework versions", Object.entries(view.run.versions).filter(([, x]) => x).map(([k, x]) => `${k} ${x}`).join(", ") || null]]} />
    <JsonBlock value={redactConfig(view.provenance.provenance)} label="Provenance metadata (secrets and URL paths redacted)" />
    <h3 className="drawer-h">Request accounting</h3>
    {engine ? <KeyValue items={Object.entries(engine.spent).map(([k, x]) => [words(k), `${x}${engine.limits[k] != null ? ` of ${engine.limits[k]}` : ""}`])} />
      : <p className="muted">This assessment has no request ledger; Garak outputs and PyRIT conversations are counted in their own units above.</p>}
  </Drawer>;
}
