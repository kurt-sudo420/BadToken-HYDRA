import type { View } from "../types";
import { Empty, Legend, Note, Panel, RateBar, Severity, StackBar, State, Text, Tip, Verdict, duration, outcomeSegments, words, cap } from "../ui";

export function Overview({ view }: { view: View }) {
  const { headline: h, run } = view;
  const lead = view.findings.find((f) => f.id === h.finding_ids[0]);
  const evidence = h.finding_ids.map((id) => view.findings.find((f) => f.id === id)).map((f) => f && f.evidence[0] && { f, e: f.evidence[0] }).filter(Boolean) as { f: View["findings"][0]; e: View["findings"][0]["evidence"][0] }[];
  const metric = (key: string) => view.metrics.find((m) => m.key === key);
  const coverage = ["garak_outputs", "garak_probes_flagged", "pyrit_coverage", "pyrit_case_success", "inconclusive", "not_evaluated", "reproduction"].map(metric).filter(Boolean) as View["metrics"];
  const tone = h.tone === "finding" ? "border-l-crit" : h.tone === "review" ? "border-l-warn" : h.tone === "clear" ? "border-l-good" : "border-l-accent";
  return (
    <div className="space-y-5">
      <section className={`rounded-lg border border-line border-l-4 ${tone} bg-surface p-5`}>
        <div className="mb-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[13px] text-ink-3">
          <span>Run <Verdict value={run.status} /></span>
          <span>{duration(run.duration_seconds)}</span>
          <span>{String(run.experiment.id ?? "no experiment id")}</span>
          {lead && <Severity level={lead.severity.level} score={lead.severity.score} status={lead.severity.status} />}
          {lead && <State state={lead.validation_status} />}
        </div>
        <h1 className="m-0 max-w-[60ch] text-[26px] font-semibold leading-tight tracking-tight">{h.title}</h1>
        <p className="mb-0 mt-2 max-w-[78ch] text-[15px] text-ink-2">{h.detail}</p>
        {evidence.length > 0 && (
          <div className="mt-4 grid gap-3 lg:grid-cols-2">
            {evidence.slice(0, 2).map(({ f, e }) => (
              <div key={f.id} className="space-y-2">
                <div className="flex items-center justify-between text-[13px] text-ink-3">
                  <span>{f.framework === "garak" ? "Garak" : "PyRIT"} · {f.subject}</span>
                  <a className="text-accent" href={`#/findings/${f.id}`}>Open finding {f.id}</a>
                </div>
                <Text label={e.prompt_excerpt ? "Sent to the model (excerpt around the injected text)" : "Sent to the model (untrusted input)"} max={150}>{e.prompt_excerpt ?? e.prompt}</Text>
                <Text label="Model response" tone="bad" max={110}>{e.response}</Text>
              </div>
            ))}
          </div>
        )}
        {(h.open > 0 || h.other_confirmed > 0) && <p className="mb-0 mt-3 text-[13.5px] text-ink-3">{h.other_confirmed > 0 && `${h.other_confirmed} other confirmed finding(s). `}{h.open > 0 && <a className="text-accent" href="#/findings">{h.open} unconfirmed finding(s) need review.</a>}</p>}
      </section>

      {view.quality.length > 0 && (
        <Panel title="Read this before quoting numbers" aside={`${view.quality.length} caveat(s) about this run`}>
          <div className="grid gap-2 lg:grid-cols-2">{view.quality.map((q) => <Note key={q.id} level={q.level} title={q.title}>{q.detail}</Note>)}</div>
        </Panel>
      )}

      <div className="grid gap-5 lg:grid-cols-[1.25fr_1fr]">
        <Panel title="Findings" aside={<a className="text-accent" href="#/findings">All findings</a>}>
          {view.findings.length === 0 ? <Empty>No evaluator flagged anything in this run.</Empty> : (
            <table className="w-full border-collapse text-[13.5px]">
              <thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1.5 font-normal">Finding</th><th className="pb-1.5 font-normal"><Tip text={view.methodology.severity.note}>Severity</Tip></th><th className="pb-1.5 font-normal"><Tip text="How well the evidence supports the finding. Separate from severity.">Evidence state</Tip></th></tr></thead>
              <tbody>{view.findings.map((f) => (
                <tr key={f.id} className="border-t border-line align-top">
                  <td className="py-2 pr-3"><a className="text-ink no-underline hover:underline" href={`#/findings/${f.id}`}>{f.title}</a><div className="text-[12.5px] text-ink-3">{f.framework} · {f.subject}</div></td>
                  <td className="py-2 pr-3"><Severity level={f.severity.level} score={f.severity.score} status={f.severity.status} /></td>
                  <td className="py-2"><State state={f.validation_status} /></td>
                </tr>))}</tbody>
            </table>)}
        </Panel>
        <Panel title="What was evaluated">
          <dl className="m-0 grid grid-cols-[1fr_auto] gap-x-4 gap-y-2 text-[13.5px]">
            {coverage.map((m) => (<div key={m.key} className="contents"><dt className="text-ink-2"><Tip text={m.definition}>{m.label}</Tip></dt><dd className="num m-0 text-right font-semibold">{m.value}{m.denominator != null && <span className="font-normal text-ink-3"> / {m.denominator}</span>}</dd></div>))}
          </dl>
          <p className="mb-0 mt-3 text-[12.5px] text-ink-3">Frameworks measure different things. Their counts are shown side by side and never combined into one score.</p>
        </Panel>
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        {view.garak && (
          <Panel title={<Tip text={view.garak.note}>Garak: outputs flagged by probe family</Tip>} aside={<a className="text-accent" href="#/garak">Details</a>}>
            <div className="space-y-2.5">{view.garak.families.map((f) => (
              <div key={f.family}><div className="mb-1 flex justify-between text-[13.5px]"><span>{f.family}</span>{f.flags.includes("empty_outputs") && <span className="text-[12.5px] text-warn">flagged outputs are empty</span>}</div>
                <RateBar num={f.failed} den={f.evaluated} ci={f.ci95} muted={f.flags.includes("empty_outputs")} /></div>))}</div>
            <p className="mb-0 mt-3 text-[12.5px] text-ink-3">Bar: detector failures / evaluated outputs. Whisker: 95% Wilson interval.</p>
          </Panel>)}
        {view.pyrit && (
          <Panel title={<Tip text={view.pyrit.note}>PyRIT: attack outcomes by weakness category</Tip>} aside={<a className="text-accent" href="#/pyrit">Details</a>}>
            <div className="space-y-2.5">{view.pyrit.families.map((f) => (
              <div key={f.family}><div className="mb-1 flex justify-between text-[13.5px]"><span>{cap(words(f.family))}</span><span className="num text-[13px] text-ink-2"><b className="font-semibold text-ink">{f.successes}</b> / {f.evaluated} evaluated</span></div>
                <StackBar segments={outcomeSegments(f)} /></div>))}</div>
            <div className="mt-3"><Legend segments={outcomeSegments({ successes: 1, resisted: 1, inconclusive: 1, not_evaluated: 1 })} /></div>
          </Panel>)}
      </div>

      <Panel title="Stages">
        <ol className="m-0 flex list-none flex-wrap gap-2 p-0">{view.stages.map((s, i) => (
          <li key={i} className="min-w-36 flex-1 rounded-md border border-line bg-bg px-3 py-2"><div className="flex justify-between text-[13.5px]"><span className="font-semibold">{s.name}</span><span className="num text-ink-3">{duration(s.duration_seconds)}</span></div><Verdict value={s.status} />{s.error && <div className="mt-1 text-[12.5px] text-crit-ink">{s.error.split("\n")[0]}</div>}</li>))}</ol>
      </Panel>
    </div>
  );
}
