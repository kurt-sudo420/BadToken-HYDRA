import { useMemo, useState } from "react";
import { useData } from "../data";
import { Atlas as RunAtlas } from "../views/Atlas";
import { Callout, Kpi, KpiStrip, Page, Segmented, SeverityBadge } from "../components/kit";
import { atlasPortfolio, identities, severityRank, VERIFIED_STATES } from "../lib/portfolio";

/** Portfolio overlay on the vendored ATLAS matrix. Technique names come from the run view's vendored taxonomy; nothing is invented. */
export function AtlasPage() {
  const d = useData();
  const [scope, setScope] = useState<"all" | "run">("all");
  const ids = useMemo(() => identities(d.obs), [d.obs]);
  const v = d.view;
  const atlas = useMemo(() => atlasPortfolio(d.filtered, ids), [d.filtered, ids]);
  const cells = v ? v.atlas.matrix.flatMap((t) => t.techniques.map((c) => ({ ...c, tactic: t.name }))) : [];
  const nameOf = (id: string) => v?.atlas.techniques.find((t) => t.id === id)?.name ?? cells.find((c) => c.id === id)?.name ?? null;
  const techRows = atlas.rows.map(({ id, status, findings: mine }) => {
    const top = [...mine].sort((a, b) => severityRank(b.latest.severity) - severityRank(a.latest.severity))[0];
    return { id, name: nameOf(id), tactics: v?.atlas.matrix.filter((t) => t.techniques.some((c) => c.id === id || c.subtechniques?.includes(id))).map((t) => t.name) ?? [],
      findings: mine.length, verified: mine.filter((i) => VERIFIED_STATES.has(i.latest.state)).length, targets: new Set(mine.map((i) => i.latest.model)).size, status, top };
  }).sort((a, b) => b.findings - a.findings || a.id.localeCompare(b.id));
  const mapped = ids.filter((i) => i.latest.atlas.length > 0).length;
  const tactics = new Set(techRows.flatMap((t) => t.tactics));
  return <Page title="MITRE ATLAS" description={<>Findings mapped to MITRE ATLAS{v ? ` ${v.atlas.version}` : ""}. Technique IDs and names come from the vendored ATLAS data; the mappings and their justifications are HYDRA's. Exercised means a test mapped to the technique ran, not that the technique is defended.</>}
    actions={<Segmented label="Scope" value={scope} onChange={setScope} options={[{ value: "all", label: "All assessments" }, { value: "run", label: "Current assessment" }]} />}>
    {scope === "run" ? (v ? <div className="legacy"><RunAtlas view={v} /></div> : <div className="state">{d.viewError ?? "Loading assessment…"}</div>) : <>
      <KpiStrip cols={5}>
        <Kpi label="Mapped findings" value={mapped} sub={`of ${ids.length} unique`} />
        <Kpi label="Unmapped findings" value={ids.length - mapped} definition="Findings whose probe family has no ATLAS mapping. Add reviewer mappings with --atlas-overrides." />
        <Kpi label="Techniques exercised" value={atlas.exercisedTop} sub={v ? `of ${v.atlas.summary.top_level_total} top-level in ATLAS ${v.atlas.version}` : "top-level"} definition="Top-level techniques a test in scope maps to; a sub-technique counts toward its parent. Techniques whose tests produced nothing evaluated are not counted." />
        <Kpi label="Techniques observed" value={atlas.observedTop} tone="crit" definition="Top-level exercised techniques (or one of their sub-techniques) with a confirmed or automatically detected finding in at least one run." />
        <Kpi label="Tactics involved" value={tactics.size} />
      </KpiStrip>
      {!v && <Callout tone="info" title="Technique names load with an assessment">Open any assessment so the vendored ATLAS matrix is available; IDs are shown meanwhile.</Callout>}
      <section className="card"><header className="card-head"><div><h2>Exercised techniques across assessments</h2><span className="card-unit">unique findings mapped · select a technique to see them</span></div></header>
        {techRows.length === 0 ? <div className="state">No ATLAS technique was exercised by the assessments in scope.</div> :
          <div className="table-scroll"><table className="dt"><thead><tr><th>Technique</th><th>Tactics</th><th>Status</th><th className="text-right">Findings</th><th className="text-right">Verified</th><th className="text-right">Targets</th><th>Highest severity</th></tr></thead>
            <tbody>{techRows.map((t) => <tr key={t.id}>
              <td><a className="mono" href={`https://atlas.mitre.org/techniques/${t.id}`} target="_blank" rel="noreferrer noopener">{t.id}</a><div>{t.name ?? <span className="muted">name in vendored data</span>}</div></td>
              <td className="muted text-[12px]">{t.tactics.join(", ") || "—"}</td>
              <td>{t.status === "observed" ? <span className="cov-cell cov-flagged inline-flex">▲ Observed</span> : t.status === "flagged" ? <span className="cov-cell cov-attempted inline-flex">? Flagged</span> : <span className="cov-cell cov-clean inline-flex">✓ Tested, not observed</span>}</td>
              <td className="num text-right"><a href={`#/findings?q=${encodeURIComponent(t.id)}`}>{t.findings}</a></td><td className="num text-right">{t.verified}</td><td className="num text-right">{t.targets}</td>
              <td>{t.top ? <SeverityBadge level={t.top.latest.severity} /> : <span className="muted">—</span>}</td></tr>)}</tbody></table></div>}
        <footer className="card-foot">Search matches technique IDs in finding mappings. Mapping rationale per finding is in the finding investigation. {v && <>Source: {v.atlas.source}, retrieved {v.atlas.retrieved}.</>}</footer>
      </section>
    </>}
  </Page>;
}
