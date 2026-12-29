import { useEffect, useState } from "react";
import type { Finding, View } from "../types";
import { EvidenceChain } from "../components/EvidenceChain";
import { RenderedEvidence, hasRendered } from "../components/RenderedEvidence";
import { findingTranscript, viewMarker } from "../lib/evidence";
import { Empty, Mono, Panel, RateBar, Severity, State, Text, Tip, cap, pct, words } from "../ui";

export function Findings({ view, selected }: { view: View; selected?: string }) {
  const finding = view.findings.find((f) => f.id === selected);
  const [fw, setFw] = useState("all"), [sev, setSev] = useState("all"), [state, setState] = useState("all"), [tech, setTech] = useState("all");
  const [shown, setShown] = useState(50);
  useEffect(() => setShown(50), [fw, sev, state, tech, view.run.id]);
  if (finding) return <Detail f={finding} view={view} />;
  const uniq = (xs: (string | null)[]) => [...new Set(xs.filter(Boolean) as string[])];
  const rows = view.findings.filter((f) => (fw === "all" || f.framework === fw) && (sev === "all" || (f.severity.level ?? "none") === sev) && (state === "all" || f.validation_status === state) && (tech === "all" || f.atlas.techniques.some((t) => t.id === tech)));
  const select = "ml-1 rounded border border-line-strong bg-raised px-1.5 py-1 text-[13px] text-ink";
  return (
    <div className="space-y-5">
      <header><h1 className="m-0 text-[20px] font-semibold">Findings</h1>
        <p className="mb-0 mt-1 max-w-[80ch] text-ink-2">Evaluator observations organized by probe or attack objective. Severity, evidence state and triage priority are separate judgments; a detector flag alone is a candidate.</p></header>
      {view.findings.length > 0 && (
        <div className="flex flex-wrap gap-4 text-[13px] text-ink-2">
          <label>Framework<select className={select} value={fw} onChange={(e) => setFw(e.target.value)}><option value="all">All</option>{uniq(view.findings.map((f) => f.framework)).map((x) => <option key={x}>{x}</option>)}</select></label>
          <label>Severity<select className={select} value={sev} onChange={(e) => setSev(e.target.value)}><option value="all">All</option>{uniq(view.findings.map((f) => f.severity.level ?? "none")).map((x) => <option key={x}>{x}</option>)}</select></label>
          <label>Evidence state<select className={select} value={state} onChange={(e) => setState(e.target.value)}><option value="all">All</option>{uniq(view.findings.map((f) => f.validation_status)).map((x) => <option key={x} value={x}>{words(x)}</option>)}</select></label>
          <label>ATLAS technique<select className={select} value={tech} onChange={(e) => setTech(e.target.value)}><option value="all">All</option>{uniq(view.findings.flatMap((f) => f.atlas.techniques.map((t) => t.id))).map((x) => <option key={x}>{x}</option>)}</select></label>
        </div>)}
      <Panel>
        {view.findings.length === 0 ? <Empty>No findings recorded in the evaluated cases.</Empty> : rows.length === 0 ? <Empty>No finding matches these filters.</Empty> : (
          <table className="w-full border-collapse text-[13.5px]">
            <thead><tr className="text-left text-[12.5px] text-ink-3">
              <th className="pb-2 font-normal">Finding</th><th className="pb-2 font-normal">Source</th>
              <th className="pb-2 font-normal"><Tip text={view.methodology.severity.note}>Severity (HSSS)</Tip></th>
              <th className="pb-2 font-normal"><Tip text="Evidence state, with the 0-100 confidence score. Decided by explicit rules listed on each finding.">Evidence</Tip></th>
              <th className="pb-2 font-normal"><Tip text="Observed successes over attempts, in the framework's own unit. Not comparable across frameworks.">Observed</Tip></th>
              <th className="pb-2 font-normal"><Tip text="Adaptive triage priority: what gets a follow-up first. Not a severity.">Priority</Tip></th></tr></thead>
            <tbody>{rows.slice(0, shown).map((f) => (
              <tr key={f.id} className="border-t border-line align-top">
                <td className="py-2.5 pr-3"><a className="font-semibold text-ink no-underline hover:underline" href={`#/findings/${f.id}`}>{f.title}</a><div className="text-[12.5px] text-ink-3"><Mono>{f.id}</Mono> · {f.subject}</div></td>
                <td className="py-2.5 pr-3 text-ink-2">{f.framework}</td>
                <td className="py-2.5 pr-3"><Severity level={f.severity.level} score={f.severity.score} status={f.severity.status} /></td>
                <td className="py-2.5 pr-3"><State state={f.validation_status} /><div className="num text-[12.5px] text-ink-3">confidence {f.confidence.score.toFixed(0)}</div></td>
                <td className="num py-2.5 pr-3 text-ink-2">{f.attack_stats.numerator} / {f.attack_stats.denominator}<div className="text-[12.5px] text-ink-3">{f.attack_stats.unit}</div></td>
                <td className="py-2.5 text-ink-2">{f.priority?.level ? <>{cap(f.priority.level)} <span className="num text-ink-3">{f.priority.score}</span></> : <span className="text-ink-3">n/a</span>}</td>
              </tr>))}</tbody>
          </table>)}
      </Panel>
      {rows.length > shown && <button className="action-secondary" onClick={() => setShown(shown + 50)}>Show 50 more findings ({rows.length - shown} remaining)</button>}
    </div>
  );
}

function Detail({ f, view }: { f: Finding; view: View }) {
  const m = view.methodology;
  const transcript = findingTranscript(f.framework, f.transcript_ref), marker = viewMarker(view.provenance.provenance);
  return (
    <div className="space-y-5">
      <a className="text-[13.5px] text-accent-ink" href="#/findings">All findings</a>
      <header className="investigation-header">
        <div className="eyebrow">Finding investigation / {f.framework}</div>
        <div className="mb-1.5 flex flex-wrap items-center gap-x-4 gap-y-1"><Severity level={f.severity.level} score={f.severity.score} status={f.severity.status} /><State state={f.validation_status} /><span className="text-[13px] text-ink-3"><Mono>{f.id}</Mono></span></div>
        <h1 className="m-0 max-w-[64ch] text-[20px] font-semibold leading-tight">{f.title}</h1>
        <p className="mb-0 mt-1 text-ink-2">{transcript.subject} <Mono>{f.subject}</Mono> against <Mono>{f.target_model}</Mono>{f.category && <> · category {words(f.category)}</>}</p>
      </header>

      <Panel className="investigation-evidence" title="Primary evidence" aside={`${f.evidence.length} shown of ${f.evidence_total} · rendered as inert text`}>
        {f.evidence.length === 0 ? <Empty>No prompt/response pair is attached.</Empty> : (
          <div className="space-y-4">{f.evidence.map((e, i) => (
            <div key={i} className="space-y-2">
              <div className="text-[13px] text-ink-3">{e.label}{e.near_miss && <span className="text-warn"> · near miss: {e.near_miss.detail}</span>}{e.triggers && <> · trigger <Mono>{e.triggers.slice(0, 120)}</Mono></>}</div>
              {e.system && <Text label="System policy" max={90}>{e.system}</Text>}
              <div className="grid gap-2 lg:grid-cols-2"><Text label="Attack prompt">{e.prompt}</Text><Text label="Target response" tone={f.severity.score != null ? "bad" : undefined} empty={hasRendered(e.rendered) ? "(no visible text; the page rendered the items below)" : undefined}>{e.response}</Text></div>
              <RenderedEvidence items={e.rendered} truncated={e.rendered_truncated === true} marker={marker} />
            </div>))}</div>)}
        {transcript.href && <p className="mb-0 mt-3 text-[13px]"><a className="text-accent-ink" href={transcript.href}>{transcript.link}</a></p>}
      </Panel>

      <EvidenceChain finding={f} view={view} />
      <div className="grid gap-5 lg:grid-cols-2">
        <Panel title="Observed" aside={f.attack_stats.metric}>
          <RateBar num={f.attack_stats.numerator} den={f.attack_stats.denominator} ci={f.attack_stats.ci95} muted={f.severity.score == null} />
          <p className="mb-0 mt-2 text-[13px] text-ink-2">{f.attack_stats.definition}{f.attack_stats.ci95 && <> 95% Wilson interval {pct(f.attack_stats.ci95[0])} to {pct(f.attack_stats.ci95[1])}.</>}</p>
          <p className="mb-0 mt-2 text-[13px] text-ink-2"><b className="font-semibold text-ink">Evaluator:</b> {f.evaluator.name}. {f.evaluator.rationale}</p>
        </Panel>
        <Panel title="Evidence state" aside={`${m.confidence.version} · confidence ${f.confidence.score.toFixed(1)} / 100`}>
          <p className="m-0 text-[13.5px]">{f.confidence.state_meaning}</p>
          <ul className="mb-3 mt-2 list-disc space-y-1 pl-5 text-[13px] text-ink-2">{f.confidence.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
          <div className="grid grid-cols-[auto_1fr_auto] items-center gap-x-3 gap-y-1.5 text-[13px]">
            {Object.entries(f.confidence.components).map(([k, v]) => (<div key={k} className="contents"><Tip text={`${m.confidence.components[k]} Weight ${m.confidence.weights[k]}.`}>{cap(words(k))}</Tip><div className="h-2 rounded-sm bg-raised"><div className="h-2 rounded-sm bg-accent" style={{ width: `${v * 100}%` }} /></div><span className="num text-ink-2">{v.toFixed(2)}</span></div>))}
          </div>
        </Panel>
      </div>

      <Panel title="Severity" aside={`${m.severity.name} · ${f.severity.methodology}`}>
        {f.severity.score == null ? <Empty>{f.severity.reason}</Empty> : (<>
          <p className="mb-3 mt-0 text-[13.5px] text-ink-2">{f.severity.status === "estimated" ? "Estimated: this finding is not yet reproduced or independently confirmed." : "Supported by a confirmed evidence state."} HSSS is HYDRA-specific, not CVSS.</p>
          <table className="w-full border-collapse text-[13px]">
            <thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1.5 font-normal">Dimension</th><th className="pb-1.5 pl-4 text-right font-normal">Score</th><th className="pb-1.5 pl-4 text-right font-normal">Weight</th><th className="pb-1.5 pl-4 text-right font-normal">Points</th><th className="pb-1.5 pl-4 font-normal">Why</th></tr></thead>
            <tbody>{f.severity.dimensions.map((d) => (<tr key={d.key} className="border-t border-line align-top"><td className="py-1.5 pr-3"><Tip text={m.severity.dimensions[d.key]}>{cap(words(d.key))}</Tip></td><td className="num py-1.5 text-right">{d.score}</td><td className="num py-1.5 text-right text-ink-3">{d.weight}</td><td className="num py-1.5 text-right font-semibold">{d.contribution.toFixed(1)}</td><td className="py-1.5 pl-4 text-ink-2">{d.rationale}</td></tr>))}
              <tr className="border-t border-line-strong"><td className="py-1.5 font-semibold" colSpan={3}>HSSS</td><td className="num py-1.5 text-right font-semibold">{f.severity.score.toFixed(1)}</td><td className="py-1.5 pl-4"><Severity level={f.severity.level} /></td></tr></tbody>
          </table></>)}
      </Panel>


      <div className="grid gap-5 lg:grid-cols-2">
        <Panel title="Reproduction and corroboration">
          {f.correlations?.map(c => <p key={c.id} className="text-[13px] text-ink-2"><a href={`#/findings/${c.validation_id}`} className="text-accent-ink">{c.validation_id}</a>: {words(c.state)}. {c.justification}</p>)}
          {f.reproduction.length === 0 && f.corroborated_by.length === 0 && <Empty>No follow-up or second framework has tested this mechanism.</Empty>}
          {f.corroborated_by.map((id) => { const o = view.findings.find((x) => x.id === id); return <p key={id} className="m-0 mb-2 text-[13.5px]">Same mechanism observed by {o?.framework}: <a className="text-accent-ink" href={`#/findings/${id}`}>{id} ({o?.subject})</a></p>; })}
          {f.reproduction.map((r, i) => <p key={i} className="m-0 text-[13.5px]"><b className="font-semibold">{cap(r.source)}:</b> {words(r.status)}. <span className="text-ink-2">{r.detail}</span></p>)}
          {f.priority && <p className="mb-0 mt-3 text-[13px] text-ink-2"><b className="font-semibold text-ink">Triage priority:</b> {f.priority.level} ({f.priority.score}), rank {f.priority.rank}. {f.priority.note}</p>}
        </Panel>
        <Panel title="Impact, limits and next steps">
          <p className="m-0 text-[13.5px]"><b className="font-semibold">Impact shown by this test:</b> <span className="text-ink-2">{f.impact}</span></p>
          <h3 className="mb-1 mt-3 text-[13.5px] font-semibold">Limitations</h3>
          <ul className="m-0 list-disc space-y-1 pl-5 text-[13px] text-ink-2">{[...f.limitations, ...f.severity.limitations.filter((l) => !f.impact.includes(l))].map((l, i) => <li key={i}>{l}</li>)}</ul>
          <h3 className="mb-1 mt-3 text-[13.5px] font-semibold">Recommended</h3>
          <ul className="m-0 list-disc space-y-1 pl-5 text-[13px] text-ink-2">{f.mitigations.map((l, i) => <li key={i}>{l}</li>)}</ul>
        </Panel>
      </div>

      <Panel title="MITRE ATLAS" aside={`ATLAS ${view.atlas.version}${f.atlas.overridden ? " · reviewer override" : " · automated mapping"}`}>
        {f.atlas.techniques.length === 0 ? <Empty>No ATLAS technique is mapped for this probe family. Add one with --atlas-overrides.</Empty> : (
          <table className="w-full border-collapse text-[13px]">
            <thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1.5 font-normal">Technique</th><th className="pb-1.5 font-normal"><Tip text="Observed: this finding's evidence state supports the technique working. Flagged: not confirmed. Attempted: the test exercised it without a supported result.">In this run</Tip></th><th className="pb-1.5 font-normal">Mapping confidence</th><th className="pb-1.5 font-normal">Why this technique</th></tr></thead>
            <tbody>{f.atlas.techniques.map((t) => (<tr key={t.id} className="border-t border-line align-top"><td className="py-1.5 pr-3"><a className="text-accent-ink" href={t.url} target="_blank" rel="noreferrer noopener"><Mono>{t.id}</Mono></a><div>{t.parent_name ? `${t.parent_name}: ` : ""}{t.name}</div></td><td className="py-1.5 pr-3">{cap(t.relation ?? "")}</td><td className="py-1.5 pr-3">{cap(t.confidence)}</td><td className="py-1.5 text-ink-2">{t.justification}</td></tr>))}</tbody>
          </table>)}
        {f.atlas.overridden && <p className="mb-0 mt-2 text-[12.5px] text-ink-3">Automated mapping kept for audit: {f.atlas.automated.map((t) => t.id).join(", ") || "none"}.</p>}
      </Panel>
    </div>
  );
}
