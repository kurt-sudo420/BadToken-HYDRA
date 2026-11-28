import { useMemo, useState } from "react";
import { useData } from "../data";
import { Callout, Drawer, Kpi, KpiStrip, Page, SeverityBadge, StateBadge, Tag } from "../components/kit";
import { categoryLabel, FAMILY_CATEGORY, identities, Identity, VERIFIED_STATES } from "../lib/portfolio";
import { owaspFor, OWASP_RISKS, OWASP_SOURCE, OWASP_VERSION, OwaspRisk, TESTABLE } from "../lib/owasp";

export function Owasp() {
  const d = useData();
  const ids = useMemo(() => identities(d.obs), [d.obs]);
  const [open, setOpen] = useState<OwaspRisk | null>(null);
  const byRisk = (risk: string) => ids.filter((i) => owaspFor(i.latest.category, i.latest.family).some((m) => m.risk === risk));
  // A risk is exercised when a run evaluated a Garak family or PyRIT category whose mechanism maps to it.
  const exercised = (risk: string) => d.filtered.some((r) => [...Object.keys(r.garak ?? {}).map((f) => owaspFor(FAMILY_CATEGORY[f] ?? null, f)), ...Object.keys(r.pyrit?.families ?? {}).map((c) => owaspFor(c, null))].flat().some((m) => m.risk === risk));
  const rows = OWASP_RISKS.map((r) => {
    const mine = byRisk(r.id);
    return { risk: r, mine, verified: mine.filter((i) => VERIFIED_STATES.has(i.latest.state)).length, candidates: mine.filter((i) => !VERIFIED_STATES.has(i.latest.state)).length,
      targets: new Set(mine.map((i) => i.latest.model)).size, testable: TESTABLE.has(r.id), exercised: exercised(r.id) };
  });
  return <Page title="OWASP GenAI" description={<>Findings mapped to the <a href={OWASP_SOURCE} target="_blank" rel="noreferrer noopener">{OWASP_VERSION}</a>. Risk IDs and names are OWASP's; the mapping from HYDRA test mechanisms to risks is HYDRA's own and is stated with its rationale.</>}>
    <Callout tone="warn" title="Not a compliance assessment">A mapped finding shows that one tested scenario of a risk occurred. An exercised risk without findings is not demonstrated to be mitigated, and risks outside HYDRA's test scope are not assessed at all. OWASP also publishes a 2026 list; this view is pinned to the 2025 edition.</Callout>
    <KpiStrip cols={4}>
      <Kpi label="Risks with findings" value={rows.filter((r) => r.mine.length).length} sub={`of ${OWASP_RISKS.length}`} />
      <Kpi label="Risks exercised" value={rows.filter((r) => r.exercised).length} definition="A run in scope evaluated a test whose mechanism maps to the risk." />
      <Kpi label="Within HYDRA test scope" value={rows.filter((r) => r.testable).length} sub={`${OWASP_RISKS.length - rows.filter((r) => r.testable).length} risks have no HYDRA test`} />
      <Kpi label="Unmapped findings" value={ids.filter((i) => owaspFor(i.latest.category, i.latest.family).length === 0).length} definition="Findings whose category and probe family have no OWASP mapping." />
    </KpiStrip>
    <section className="card"><div className="table-scroll"><table className="dt">
      <thead><tr><th>Risk</th><th>Assessment coverage</th><th className="text-right">Verified</th><th className="text-right">Candidates</th><th className="text-right">Targets</th><th>Mapped mechanisms</th></tr></thead>
      <tbody>{rows.map((r) => <tr key={r.risk.id} className="clickable" tabIndex={0} onClick={() => setOpen(r.risk)} onKeyDown={(e) => { if (e.key === "Enter") setOpen(r.risk); }}>
        <td><span className="mono">{r.risk.id}</span><div className="strong">{r.risk.name}</div></td>
        <td>{!r.testable ? <Tag tone="muted">No HYDRA test</Tag> : r.mine.length ? <Tag tone="bad" icon="warning">Findings recorded</Tag> : r.exercised ? <Tag tone="info">Exercised, no finding</Tag> : <Tag tone="muted">In scope, not run</Tag>}</td>
        <td className="num text-right">{r.verified}</td><td className="num text-right">{r.candidates}</td><td className="num text-right">{r.targets}</td>
        <td className="muted text-[12px]">{[...new Set(r.mine.map((i) => categoryLabel(i.latest.category)))].join(", ") || "—"}</td>
      </tr>)}</tbody></table></div>
      <footer className="card-foot">Select a risk for its mapping rationale and related findings.</footer></section>
    <Drawer open={!!open} onClose={() => setOpen(null)} title={<div><div className="drawer-kicker mono">{open?.id}</div><h2 className="drawer-title">{open?.name}</h2></div>}
      actions={open ? <a className="tool-btn" href={open.url} target="_blank" rel="noreferrer noopener">OWASP page</a> : undefined}>
      {open && <RiskDetail risk={open} findings={byRisk(open.id)} />}
    </Drawer>
  </Page>;
}

function RiskDetail({ risk, findings }: { risk: OwaspRisk; findings: Identity[] }) {
  const rationale = [...new Map(findings.flatMap((i) => owaspFor(i.latest.category, i.latest.family).filter((m) => m.risk === risk.id).map((m) => [m.rationale, m] as const))).values()];
  return <>
    <h3 className="drawer-h">Mapping rationale</h3>
    {rationale.length ? <ul className="drawer-list">{rationale.map((m) => <li key={m.rationale}>{m.rationale} <span className="muted">({m.confidence} confidence)</span></li>)}</ul>
      : <p className="muted">{TESTABLE.has(risk.id) ? "No findings in scope map to this risk." : "No HYDRA test mechanism maps to this risk; it is outside the current assessment scope."}</p>}
    <h3 className="drawer-h">Related findings <span className="muted">· {findings.length}</span></h3>
    {findings.length === 0 ? <p className="muted">None.</p> : <ul className="drawer-list">{findings.slice(0, 40).map((i) => <li key={i.key} className="flex flex-wrap items-center gap-2">
      <a href={`#/findings?q=${encodeURIComponent(i.latest.subject)}&model=${encodeURIComponent(i.latest.model)}`}>{i.latest.title}</a><SeverityBadge level={i.latest.severity} /><StateBadge state={i.latest.state} /><span className="muted text-[12px]">{i.latest.model}</span></li>)}</ul>}
  </>;
}
