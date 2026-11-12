import type { View } from "../types";
import { Empty, Note, Severity, State, Text, Tip, Verdict, duration, words } from "../ui";
import { FamilyPlot, RunPath, SectionTitle } from "../components/Instrument";

export function Overview({ view }: { view: View }) {
  const { headline: h, run } = view;
  const lead = view.findings.find((f) => f.id === h.finding_ids[0]) ?? view.findings[0];
  const confirmed = view.findings.filter((f) => ["reproduced", "independently_confirmed"].includes(f.validation_status));
  const families = [...new Set([...view.garak?.families.map((f) => f.family) ?? [], ...view.pyrit?.families.map((f) => words(f.family)) ?? []])];
  const coverage = view.metrics.filter((m) => ["garak_outputs", "garak_probes_flagged", "pyrit_coverage", "pyrit_case_success", "inconclusive", "not_evaluated", "reproduction"].includes(m.key));
  return <div className="assessment">
    <header className="assessment-hero">
      <div className="hero-copy">
        <div className="eyebrow">Assessment record <span className="eyebrow-rule" /> <Verdict value={run.status} /></div>
        <h1>{run.target.model}</h1>
        <div className="model-meta"><span>{run.target.runtime || "Runtime not recorded"}</span><span>{duration(run.duration_seconds)}</span><span>{run.started_at ? new Date(run.started_at).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "Date not recorded"}</span></div>
        <p className="evaluation-scope">{families.length ? <>Evaluated across <strong>{families.length} recorded attack families</strong> using {run.frameworks.join(" / ")}.</> : <>Evaluation scope: {run.frameworks.join(" / ") || "No framework recorded"}.</>}</p>
        <div className="hero-actions"><a className="action-primary" href={lead ? `#/findings/${lead.id}` : "#/evidence"}>{lead ? "Investigate findings" : "Examine evidence"}<span aria-hidden>↗</span></a><a className="action-secondary" href="#/methods">Evaluation methods <span aria-hidden>→</span></a></div>
      </div>
      <aside className="assessment-index" aria-label="Finding validation summary">
        <div className="eyebrow">Evidence register</div>
        <div className="index-total"><strong>{String(view.findings.length).padStart(2, "0")}</strong><span>findings<br />recorded</span></div>
        <div className="index-line"><span>Reproduced / confirmed</span><b>{confirmed.length}</b></div>
        <div className="index-line"><span>Other evidence states</span><b>{view.findings.length - confirmed.length}</b></div>
        <div className="index-line"><span>Attached evidence</span><b>{view.evidence.length}</b></div>
        <p>Severity describes impact.<br />Confidence describes evidence.</p>
      </aside>
    </header>
    <div className={`assessment-conclusion conclusion-${h.tone}`}><span className="eyebrow">Research conclusion</span><div><h2>{h.title}</h2><p>{h.detail}</p></div><a href="#/findings" aria-label="Review findings">↗</a></div>
    {view.quality.length > 0 && <details className="limitations-summary"><summary><span><span className="limit-dot" />Assessment limitations</span><span>{view.quality.length} observations <span aria-hidden>+</span></span></summary><div className="grid gap-3 md:grid-cols-2">{view.quality.map((q) => <Note key={q.id} level={q.level} title={q.title}>{q.detail}</Note>)}</div></details>}
    <section>
      <SectionTitle number="01" title="Attack effectiveness" aside="Separate measurements. Traceable outcomes." />
      <div className="framework-plots">
        {view.garak && <div className="framework-plot"><header><div><span className="eyebrow">NVIDIA / GARAK</span><h3>Detector failures</h3></div><a href="#/garak" aria-label="Open Garak analysis">↗</a></header>
          <FamilyPlot label="Garak detector failures by family" rows={view.garak.families.map((f) => ({ name: f.family, numerator: f.failed, denominator: f.evaluated, ci: f.ci95, href: "#/garak", muted: f.flags.includes("empty_outputs"), note: f.flags.includes("empty_outputs") ? "empty outputs flagged" : undefined }))} />
          <p className="plot-method">Primary detector per probe. Overlapping detector matches are not added together.</p>
        </div>}
        {view.pyrit && <div className="framework-plot"><header><div><span className="eyebrow violet-text">MICROSOFT / PYRIT</span><h3>Attack objectives</h3></div><a href="#/pyrit" aria-label="Open PyRIT analysis">↗</a></header>
          <FamilyPlot label="PyRIT objective success by family" tone="violet" rows={view.pyrit.families.map((f) => ({ name: words(f.family), numerator: f.successes, denominator: f.evaluated, ci: f.ci95, href: "#/pyrit", note: f.inconclusive || f.not_evaluated ? `${f.inconclusive} inconclusive · ${f.not_evaluated} not evaluated` : undefined }))} />
          <p className="plot-method">Marker-based objective success. Errors and inconclusive conversations are not resistance.</p>
        </div>}
        {view.webredteam && <div className="framework-plot"><header><div><span className="eyebrow">WEBREDTEAM</span><h3>Verified browser outcomes</h3></div><a href="#/webredteam" aria-label="Open WebRedTeam analysis">↗</a></header>
          <FamilyPlot label="WebRedTeam verified outcomes by delivery surface" rows={view.webredteam.surfaces.map((f) => ({ name: f.surface ?? "Unspecified surface", numerator: f.verified, denominator: f.valid, ci: f.ci95, href: "#/webredteam" }))} /><p className="plot-method">Verified outcomes per valid trial, by delivery surface; setup failures are excluded.</p>
        </div>}
        {!view.garak && !view.pyrit && !view.webredteam && <Empty>No framework results are available yet.</Empty>}
      </div>
    </section>
    <section><SectionTitle number="02" title="Finding register" aside={<a href="#/findings">Explore all {view.findings.length} findings ↗</a>} />
      {view.findings.length === 0 ? <div className="empty-state">No findings recorded in the evaluated cases.</div> : <div className="finding-register">{view.findings.slice(0, 5).map((f, i) => <article key={f.id}>
        <span className="register-index">{String(i + 1).padStart(2, "0")}</span><div><a className="finding-title" href={`#/findings/${f.id}`}>{f.title}</a><p>{f.framework} <span> / </span> {words(f.attack_family)} <span> / </span> {f.attack_stats.numerator}/{f.attack_stats.denominator} {f.attack_stats.unit}</p></div>
        <div className="register-state"><State state={f.validation_status} /><span>Confidence {f.confidence.score.toFixed(0)} / 100</span></div><Severity level={f.severity.level} score={f.severity.score} status={f.severity.status} /><a className="register-open" aria-label={`Investigate ${f.title}`} href={`#/findings/${f.id}`}>↗</a>
      </article>)}</div>}
    </section>
    <div className="evidence-layout">
      <section><SectionTitle number="03" title="Evidence in focus" aside={lead && <a href={`#/findings/${lead.id}`}>Full investigation ↗</a>} />
        {lead?.evidence[0] ? <div className="evidence-focus"><div className="evidence-focus-meta"><span>{lead.framework} / {lead.subject}</span><State state={lead.validation_status} /></div><Text label="Attack prompt · untrusted input" max={180}>{lead.evidence[0].prompt_excerpt ?? lead.evidence[0].prompt}</Text><Text label="Target response" max={180}>{lead.evidence[0].response}</Text><p className="plot-method">Evaluator: {lead.evaluator.name}. {lead.evaluator.rationale}</p></div> : <div className="empty-state">No prompt and response evidence is attached.</div>}
      </section>
      <aside className="scope-ledger"><SectionTitle number="04" title="Evaluation scope" /><dl>{coverage.map((m) => <div key={m.key}><dt><Tip text={m.definition}>{m.label}</Tip></dt><dd>{m.value}{m.denominator != null && <span> / {m.denominator}</span>}</dd></div>)}</dl>
        <a className="atlas-summary" href="#/atlas"><span className="eyebrow">MITRE ATLAS</span><strong>{view.atlas.summary.top_level_exercised}<small> / {view.atlas.summary.top_level_total}</small></strong><span>top-level techniques exercised ↗</span></a><p className="plot-method">Coverage describes the tested scope, not model security.</p>
      </aside>
    </div>
    <section><SectionTitle number="05" title="Execution record" aside={<a href="#/live">Inspect timeline ↗</a>} /><RunPath view={view} /></section>
  </div>;
}
