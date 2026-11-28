import { useMemo, useState } from "react";
import { useData } from "../data";
import { ChartPanel, HBars, LineChart, Matrix, SERIES } from "../components/charts";
import { Callout, Kpi, KpiStrip, Page, Segmented } from "../components/kit";
import { runLabel } from "./Overview";
import { CATEGORY_LABEL, categoryLabel, coverageMatrix, coverageStatus, CoverageStatus, FAMILY_CATEGORY, identities, VERIFIED_STATES } from "../lib/portfolio";

const STATUS: Record<CoverageStatus | "verified", { label: string; glyph: string; className: string; definition: string }> = {
  verified: { label: "Verified finding", glyph: "●", className: "cov-verified", definition: "At least one finding in this cell was reproduced or independently confirmed." },
  flagged: { label: "Flagged", glyph: "▲", className: "cov-flagged", definition: "At least one evaluated output or conversation failed. Not necessarily verified." },
  clean: { label: "Tested, no finding", glyph: "✓", className: "cov-clean", definition: "Evaluated without a failure. This is not proof of resistance." },
  attempted: { label: "Attempted, unscored", glyph: "?", className: "cov-attempted", definition: "Selected and run, but nothing could be scored (errors, empty outputs, inconclusive)." },
  not_tested: { label: "Not tested", glyph: "", className: "cov-untested", definition: "No matching run evaluated this. Never shown as passed or secure." },
};
const ORDER = ["verified", "flagged", "clean", "attempted", "not_tested"] as const;

export function CoverageAnalytics() {
  const d = useData();
  const [scope, setScope] = useState<"category" | "family">("category");
  const cov = useMemo(() => coverageMatrix(d.filtered), [d.filtered]);
  const ids = useMemo(() => identities(d.obs), [d.obs]);
  const verifiedCell = (model: string, fw: string, family: string) => ids.some((i) => i.latest.model === model && i.latest.framework === fw && (i.latest.family ?? "").split(".")[0] === family && VERIFIED_STATES.has(i.latest.state));
  // Mechanism categories: tested when a Garak family mapped to the category was evaluated, or a PyRIT family of that name was.
  const catStatus = (model: string, cat: string): keyof typeof STATUS => {
    const cols = cov.columns.filter((c) => (c.framework === "garak" ? FAMILY_CATEGORY[c.family] : c.family) === cat);
    const st = cols.map((c) => coverageStatus(cov.cell(model, c.key)));
    if (ids.some((i) => i.latest.model === model && i.latest.category === cat && VERIFIED_STATES.has(i.latest.state))) return "verified";
    for (const s of ["flagged", "clean", "attempted"] as const) if (st.includes(s)) return s;
    return "not_tested";
  };
  const categories = Object.keys(CATEGORY_LABEL);
  const famStatus = (model: string, key: string): keyof typeof STATUS => {
    const s = coverageStatus(cov.cell(model, key));
    const [fw, family] = key.split(":");
    return s === "flagged" && verifiedCell(model, fw, family) ? "verified" : s;
  };
  const cells = scope === "category" ? cov.models.flatMap((m) => categories.map((c) => catStatus(m, c))) : cov.models.flatMap((m) => cov.columns.map((c) => famStatus(m, c.key)));
  const count = (s: string) => cells.filter((x) => x === s).length;
  const unmapped = cov.columns.filter((c) => c.framework === "garak" && !FAMILY_CATEGORY[c.family]).map((c) => c.family);
  const runs = [...d.filtered].sort((a, b) => (a.started_at ?? "").localeCompare(b.started_at ?? ""));
  const overTime = runs.map((r) => ({ label: r.run_id, families: Object.keys(r.garak ?? {}).length + Object.keys(r.pyrit?.families ?? {}).length + Object.keys(r.webredteam ?? {}).length,
    cats: categories.filter((c) => Object.keys(r.garak ?? {}).some((f) => FAMILY_CATEGORY[f] === c) || Object.keys(r.pyrit?.families ?? {}).includes(c)).length }));
  const missing = categories.filter((c) => cov.models.every((m) => catStatus(m, c) === "not_tested"));
  const cg = d.view?.coverage;
  const funnel = cg ? [
    { key: "sel", label: "Configured (selected)", value: cg.garak.length + cg.pyrit_strategies.length },
    { key: "att", label: "Attempted", value: cg.garak.filter((g) => !["not_run", "excluded", "not_reached"].includes(g.status)).length + cg.pyrit_strategies.filter((s) => s.attempts > 0).length },
    { key: "done", label: "Completed (scored)", value: cg.garak.filter((g) => ["flagged", "evaluated"].includes(g.status)).length + cg.pyrit_strategies.filter((s) => s.attempts - s.not_evaluated > 0).length },
    { key: "flag", label: "Produced a finding", value: cg.garak.filter((g) => g.status === "flagged").length + cg.pyrit_strategies.filter((s) => s.vulnerable > 0).length },
    { key: "ver", label: "Verified", value: d.view!.findings.filter((f) => VERIFIED_STATES.has(f.validation_status)).length },
  ] : null;
  // Supported capacity only when the server's catalog reported it; an unreported catalog is never shown as zero.
  const supported = d.catalog?.garak && !d.catalog.garak.error && d.catalog.pyrit ? { garak: d.catalog.garak.probes.filter((p) => p.compatible).length, pyrit: d.catalog.pyrit.strategies.filter((s) => s.available).length } : null;

  return <Page title="Coverage" description="What was actually evaluated, distinguished from what is supported or merely selected. Untested areas are shown as untested, never as passed.">
    <KpiStrip cols={5}>
      <Kpi label="Mechanism categories tested" value={`${categories.length - missing.length} / ${categories.length}`} definition="HYDRA's six mechanism categories with at least one evaluated test in a matching run." />
      <Kpi label="Families evaluated" value={cov.columns.length} definition="Distinct framework families (Garak probe families, PyRIT categories, WebRedTeam surfaces) with at least one run." />
      <Kpi label="Cells flagged" value={count("flagged") + count("verified")} tone="crit" sub={`${count("verified")} with a verified finding`} />
      <Kpi label="Tested without finding" value={count("clean")} sub="not proof of resistance" />
      <Kpi label="Not tested" value={count("not_tested")} sub={`of ${cells.length} target × ${scope} cells`} />
    </KpiStrip>
    {missing.length > 0 && cov.models.length > 0 && <Callout tone="warn" title={`${missing.length} mechanism categor${missing.length === 1 ? "y was" : "ies were"} not evaluated against any target in scope`}>{missing.map((c) => categoryLabel(c)).join(", ")}.</Callout>}

    <ChartPanel title="Coverage matrix" unit={scope === "category" ? "target × HYDRA mechanism category" : "target × framework family (framework units are not pooled)"} state={cov.models.length ? "ready" : "empty"}
      aside={<Segmented label="Columns" value={scope} onChange={setScope} options={[{ value: "category", label: "Categories" }, { value: "family", label: "Families" }]} />}
      footer={<>{scope === "family" && unmapped.length > 0 && <>Garak families without a mechanism category: {unmapped.join(", ")}. </>}Select a cell to open the findings behind it.</>}>
      {scope === "category"
        ? <Matrix rows={cov.models} columns={categories.map((c) => ({ key: c, label: CATEGORY_LABEL[c] }))} cell={(m, c) => <CovCell s={catStatus(m, c.key)} href={`#/findings?model=${encodeURIComponent(m)}&cat=${c.key}`} />} />
        : <Matrix rows={cov.models} columns={cov.columns.map((c) => ({ key: c.key, label: c.family, sub: c.framework }))} cell={(m, c) => { const cell = cov.cell(m, c.key); return <CovCell s={famStatus(m, c.key)} detail={cell ? `${cell.failed}/${cell.evaluated}` : undefined} href={`#/findings?model=${encodeURIComponent(m)}&fw=${c.key.split(":")[0]}&q=${encodeURIComponent(c.key.split(":")[1])}`} />; }} />}
      <ul className="legend mt-3">{ORDER.map((k) => <li key={k} title={STATUS[k].definition}><span className={`cov-swatch ${STATUS[k].className}`}>{STATUS[k].glyph}</span>{STATUS[k].label}</li>)}</ul>
    </ChartPanel>

    <div className="grid-12">
      <ChartPanel className="span-6" title="Coverage stages · current assessment" unit={d.view ? d.view.run.id : undefined} state={funnel ? "ready" : "empty"} emptyText="Open an assessment that recorded scan coverage to see its configured → verified stages."
        table={funnel ? { columns: ["Stage", "Count"], rows: funnel.map((f) => [f.label, f.value]) } : undefined}
        footer="Garak probes and PyRIT strategies, counted as selected units. Supported capacity depends on the installed frameworks (Integrations).">
        {funnel && <HBars rows={funnel.map((f, i) => ({ ...f, color: SERIES[i === 4 ? 2 : 0] }))} labelWidth={170} unit="probes or strategies" />}
        <p className="muted text-[12.5px] mt-2">{supported ? `Supported by the installed frameworks: ${supported.garak} compatible Garak probes, ${supported.pyrit} available PyRIT strategies.` : `Supported capacity not reported${d.catalog?.launch.reason ? `: ${d.catalog.launch.reason}` : d.mode === "report" ? " in an offline report" : ""}.`}</p>
      </ChartPanel>
      <ChartPanel className="span-6" title="Coverage over time" unit="per assessment, oldest first" state={overTime.length ? "ready" : "empty"}
        table={{ columns: ["Assessment", "Families evaluated", "Categories evaluated"], rows: overTime.map((o) => [o.label, o.families, o.cats]) }}>
        {overTime.length < 2 ? <p className="muted text-[12.5px]">{overTime.length === 1 ? `One assessment: ${overTime[0].families} families, ${overTime[0].cats} of 6 categories.` : ""} A trend needs two or more assessments.</p> :
          <LineChart labels={overTime.map((o) => o.label)} formatX={(l) => runLabel(l, d.summaries)} series={[{ key: "f", label: "Families evaluated", color: SERIES[0], values: overTime.map((o) => o.families) }, { key: "c", label: "Mechanism categories", color: SERIES[2], values: overTime.map((o) => o.cats) }]} />}
      </ChartPanel>
    </div>
    <Callout tone="info" title="Capabilities no adapter can test yet">Only single-turn and multi-turn text targets are implemented. Multimodal inputs (beyond PyRIT image converters where supported), agent tool use, RAG pipelines and browser surfaces outside WebRedTeam have no target adapter; they are absent from this page rather than counted as covered. See research/validation/TARGET_COMPATIBILITY_MATRIX.md.</Callout>
  </Page>;
}

function CovCell({ s, href, detail }: { s: keyof typeof STATUS; href: string; detail?: string }) {
  const st = STATUS[s];
  return <a href={href} className={`cov-cell ${st.className}`} title={`${st.label}${detail ? ` · ${detail}` : ""}. ${st.definition}`} aria-label={`${st.label}${detail ? `, ${detail}` : ""}`}>
    <span aria-hidden>{st.glyph}</span>{detail && <span className="num">{detail}</span>}
  </a>;
}
