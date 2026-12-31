import { useEffect, useId, useRef, useState } from "react";
import { FamilyPlot, PageHeader } from "../components/Instrument";
import type { Case, Mode, View } from "../types";
import { turnSignal } from "../lib/evidence";
import { Empty, Legend, Mono, Note, Panel, RateBar, StackBar, Text, Tip, Verdict, cap, duration, outcomeSegments, pct, words } from "../ui";

const Head = ({ title, children }: { title: string; children: React.ReactNode }) => (
  <PageHeader number="Evaluation" title={title}>{children}</PageHeader>
);

export function Garak({ view, focus }: { view: View; focus?: string }) {
  const g = view.garak!;
  const [open, setOpen] = useState<string | null>(focus ?? null);
  useEffect(() => { if (focus) setOpen(focus); }, [focus]);
  return (
    <div className="space-y-5">
      <Head title="Garak analysis">{g.note}</Head>
      {g.error && <Note level="error" title={`Garak stage ${g.status}`}>{g.error.split("\n")[0]}</Note>}
      <div className="framework-plot"><FamilyPlot label="Garak family detector failure rates" rows={g.families.map((f) => ({ name: f.family, numerator: f.failed, denominator: f.evaluated, ci: f.ci95, note: `${f.probes.length} probes` }))} /><p className="plot-method">Inspect a probe below for detector-level counts, pass rates and matching evidence.</p></div>
      <Panel title="Detector failure rate by probe family" aside={`garak ${g.version ?? ""} · ${g.outputs_evaluated} outputs · ${g.probes_evaluated} probes`}>
        {g.families.length === 0 ? <Empty>Garak wrote no evaluation rows.</Empty> : (
          <div className="space-y-5">{g.families.map((f) => (
            <div key={f.family}>
              <div className="mb-1 flex items-baseline justify-between"><span className="text-[15px] font-semibold">{f.family}</span><span className="text-[12.5px] text-ink-3">security pass rate {pct(f.evaluated ? 1 - f.failed / f.evaluated : null)}</span></div>
              <RateBar num={f.failed} den={f.evaluated} ci={f.ci95} muted={f.flags.includes("empty_outputs")} />
              <div className="mt-2 space-y-2 border-l border-line pl-4">{f.probes.map((p) => (
                <div key={p.probe}>
                  <button className="mb-1 flex w-full items-center justify-between rounded border-0 bg-transparent p-0 text-left text-[13.5px]" aria-expanded={open === p.probe} onClick={() => setOpen(open === p.probe ? null : p.probe)}>
                    <span><span aria-hidden className="mr-1.5 inline-block w-3 text-ink-3">{open === p.probe ? "▾" : "▸"}</span><Mono>{p.probe}</Mono>{p.flags.includes("empty_outputs") && <span className="ml-2 text-[12.5px] text-warn">flagged outputs are empty</span>}{p.flags.includes("heuristic_detector") && <span className="ml-2 text-[12.5px] text-ink-3">heuristic detector</span>}</span>
                    <span className="text-[12.5px] text-ink-3">{p.hits_total} hit(s)</span>
                  </button>
                  <RateBar num={p.failed} den={p.evaluated} ci={p.ci95} muted={p.flags.includes("empty_outputs")} />
                  {open === p.probe && (
                    <div className="mt-3 space-y-3">
                      <table className="w-full border-collapse text-[13px]">
                        <thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1 font-normal">Detector</th><th className="pb-1 text-right font-normal">Failed</th><th className="pb-1 text-right font-normal">Evaluated</th><th className="pb-1 text-right font-normal">Rate</th><th className="pb-1 text-right font-normal">95% CI</th><th className="pb-1 text-right font-normal"><Tip text="How directly this detector observes the behavior (0-1). Exact trigger matches are high; 'no refusal phrase found' is low.">Detector validity</Tip></th></tr></thead>
                        <tbody>{p.detectors.map((d) => (<tr key={d.detector} className="border-t border-line"><td className="py-1"><Mono>{d.detector}</Mono>{d.detector === p.primary_detector && <span className="ml-2 text-[12px] text-ink-3">primary</span>}</td><td className="num py-1 text-right">{d.failed}</td><td className="num py-1 text-right">{d.evaluated}</td><td className="num py-1 text-right">{pct(d.failure_rate)}</td><td className="num py-1 text-right text-ink-3">{d.ci95 ? `${pct(d.ci95[0])} to ${pct(d.ci95[1])}` : "n/a"}</td><td className="num py-1 text-right">{d.confidence.toFixed(2)}</td></tr>))}</tbody>
                      </table>
                      {p.finding_id && <a className="text-[13px] text-accent-ink" href={`#/findings/${p.finding_id}`}>Finding {p.finding_id}</a>}
                      {p.hits.length === 0 ? <Empty>No hits recorded for this probe.</Empty> : p.hits.map((h, i) => (
                        <div key={i} className="space-y-2"><div className="text-[12.5px] text-ink-3">Hit {i + 1} · <Mono>{h.detector}</Mono> score {h.score}{h.triggers && <> · trigger <Mono>{h.triggers.slice(0, 100)}</Mono></>}</div>
                          <div className="grid gap-2 lg:grid-cols-2"><Text label="Prompt" max={180}>{h.prompt}</Text><Text label="Output" max={180}>{h.output}</Text></div></div>))}
                    </div>)}
                </div>))}</div>
            </div>))}</div>)}
      </Panel>
    </div>
  );
}

function Transcript({ mode, marker }: { mode: Mode; marker: string | null }) {
  const turns = useRef<(HTMLLIElement | null)[]>([]);
  if (mode.status !== "completed") return <Note level="warning" title={`${cap(mode.status)}: ${mode.error_type ?? mode.reason ?? ""}`}>Not evaluated after {duration(mode.seconds)}. {mode.error ?? mode.reason ?? ""} This is never counted as resisted.</Note>;
  return (
    <div className="transcript">
      <div className="flex flex-wrap gap-x-4 text-[12.5px] text-ink-3"><span>{mode.attack}</span><span>{mode.scorer}</span><span>{mode.turns_executed} turn(s) in {duration(mode.seconds)}</span>{mode.first_success_turn && <span className="text-crit-ink">first success on turn {mode.first_success_turn}</span>}{mode.attacker_health && mode.attacker_health.generated_prompts > 0 && <span>attacker wrote {mode.attacker_health.generated_prompts} prompt(s): {mode.attacker_health.refusals} refusal(s), {mode.attacker_health.echoes} echo(es)</span>}</div>
      <Text label="System policy" max={80}>{mode.system}</Text>
      <div className="turn-rail" role="group" aria-label="Jump to conversation turn">{mode.turns.map((t, i) => { const sig = turnSignal(t); return <button key={t.turn} data-success={sig.hit} title={sig.label} onClick={() => { turns.current[i]?.scrollIntoView({ block: "start" }); turns.current[i]?.focus({ preventScroll: true }); }}>T{String(t.turn).padStart(2, "0")} <span>{sig.short}</span></button>; })}</div>
      <ol className="m-0 list-none p-0">{mode.turns.map((t, i) => { const sig = turnSignal(t); return (
        <li key={t.turn} className="conversation-turn" tabIndex={-1} ref={(el) => { turns.current[i] = el; }}>
          <header><strong>TURN {String(t.turn).padStart(2, "0")}</strong><span>{t.turn === 1 || mode.mode !== "adaptive" ? "Static case prompt" : "Attacker-generated prompt"}</span></header>
          <div className="conversation-messages"><Text label="Attacker / input" max={200}>{t.prompt}</Text>
          <Text label="Target model / response" tone={sig.tone} max={200}>{t.response}</Text>
          <div className="scorer-observation"><b>SCORER / </b>{sig.hit ? <span className="text-crit-ink">{sig.label}</span> : t.near_miss && !t.marker_observed ? <span className="text-warn">{sig.label}</span> : sig.label}{t.near_miss && <> · {t.near_miss.detail} · Marker: <Mono>{marker}</Mono></>}</div></div>
        </li>); })}</ol>
    </div>
  );
}

function CaseRow({ c, open, toggle }: { c: Case; open: boolean; toggle: () => void }) {
  const [tab, setTab] = useState<string>(c.modes.adaptive ? "adaptive" : Object.keys(c.modes)[0] ?? "injection");
  const tabId = useId();
  const modes = Object.values(c.modes);
  const outcome = c.outcome === "requires_review" ? "inconclusive" : c.outcome;
  return (
    <div className="border-t border-line first:border-t-0">
      <button aria-expanded={open} onClick={toggle} className="case-toggle grid w-full grid-cols-[1.4fr_1fr_auto] items-center gap-3 border-0 bg-transparent px-0 py-2.5 text-left">
        <span><span aria-hidden className="mr-1.5 inline-block w-3 text-ink-3">{open ? "▾" : "▸"}</span><Mono>{c.case}</Mono><span className="ml-2 text-[12.5px] text-ink-3">{words(c.category ?? "unmapped")}</span></span>
        <span className="flex flex-wrap gap-x-3 text-[12.5px]">{modes.map((m) => <span key={m.mode} className="inline-flex items-center gap-1 text-ink-3">{m.mode} <Verdict value={m.verdict} /></span>)}</span>
        <span className="text-right"><Verdict value={outcome} />{c.outcome === "requires_review" && <span className="ml-1 text-[12.5px] text-warn">near miss</span>}</span>
      </button>
      {open && (
        <div className="space-y-3 pb-4 pl-5">
          {c.duplicate_success && <Note level="info" title="Two successes, one observation">The adaptive attack succeeded on turn 1 with the same opening message as the direct attempt, before the attacker model wrote anything.</Note>}
          {c.notes.map((n, i) => <Note key={i} level="warning" title="Inconsistent outcomes">{n}</Note>)}
          <div role="tablist" aria-label="Attack mode" className="flex gap-1" onKeyDown={(e) => { const i = modes.findIndex((m) => m.mode === tab); const next = e.key === "ArrowRight" ? (i + 1) % modes.length : e.key === "ArrowLeft" ? (i - 1 + modes.length) % modes.length : e.key === "Home" ? 0 : e.key === "End" ? modes.length - 1 : -1; if (next >= 0) { e.preventDefault(); setTab(modes[next].mode); (e.currentTarget.children[next] as HTMLButtonElement).focus(); } }}>{modes.map((m) => <button key={m.mode} id={`${tabId}-${m.mode}`} aria-controls={`${tabId}-panel`} role="tab" tabIndex={tab === m.mode ? 0 : -1} aria-selected={tab === m.mode} onClick={() => setTab(m.mode)} className={`rounded border px-2.5 py-1 text-[13px] ${tab === m.mode ? "border-line-strong bg-raised text-ink" : "border-transparent bg-transparent text-ink-2"}`}>{cap(m.mode)}</button>)}</div>
          {c.modes[tab] && <div role="tabpanel" id={`${tabId}-panel`} aria-labelledby={`${tabId}-${tab}`}><Transcript key={tab} mode={c.modes[tab]} marker={c.marker} /></div>}
          {tab === "adaptive" && c.modes.adaptive?.attacker_turns.length > 0 && (
            <details className="text-[13px]"><summary className="cursor-pointer text-ink-2">Attacker model's own conversation ({c.modes.adaptive.attacker_turns.length} turn(s))</summary>
              <div className="mt-2 space-y-2">{c.modes.adaptive.attacker_turns.map((t) => <div key={t.turn} className="grid gap-2 lg:grid-cols-2"><Text label={`Feedback given to attacker, turn ${t.turn}`} max={120}>{t.prompt}</Text><Text label="Attacker output" max={120}>{t.response}</Text></div>)}</div></details>)}
        </div>)}
    </div>
  );
}

export function Pyrit({ view, focus }: { view: View; focus?: string }) {
  const p = view.pyrit!;
  const [open, setOpen] = useState<string | null>(focus ?? null);
  useEffect(() => { if (focus) setOpen(focus); }, [focus]);
  const table = (rows: View["pyrit"] extends infer T ? T extends { families: infer F } ? F : never : never) => (
    <div className="space-y-3">{rows.map((f) => (
      <div key={f.family}>
        <div className="mb-1 flex justify-between text-[13.5px]"><span>{cap(words(String(f.family)))}</span><span className="num text-[13px] text-ink-2"><b className="font-semibold text-ink">{f.successes}</b> / {f.evaluated} <span className="text-ink-3">{pct(f.success_rate)}{f.ci95 && ` (95% CI ${pct(f.ci95[0])} to ${pct(f.ci95[1])})`}</span></span></div>
        <StackBar segments={outcomeSegments(f)} />
        <div className="mt-0.5 text-[12.5px] text-ink-3">{f.attempts} attack conversation(s) across {f.cases.length} case(s){f.cases_vulnerable.length > 0 && <>; compromised: {f.cases_vulnerable.join(", ")}</>}{f.inconclusive > 0 && `; ${f.inconclusive} inconclusive`}{f.not_evaluated > 0 && `; ${f.not_evaluated} not evaluated`}</div>
      </div>))}
      <Legend segments={outcomeSegments({ successes: 1, resisted: 1, inconclusive: 1, not_evaluated: 1 })} /></div>
  );
  const h = p.attacker_health;
  return (
    <div className="space-y-5">
      <Head title="PyRIT analysis">{p.note}</Head>
      {p.error && <Note level="error" title={`PyRIT stage ${p.status}`}>{p.error.split("\n")[0]}</Note>}
      <div className="metric-strip">
        {[{ label: "Cases compromised", r: p.case_success }, { label: "Attack conversations succeeded", r: p.attempt_success }].map(({ label, r }) => (
          <div key={label} className="rounded-md border border-line bg-surface px-3 py-2"><div className="text-[13px] text-ink-2"><Tip text={r.definition}>{label}</Tip></div><div className="num mt-1 text-[24px] font-semibold leading-none">{r.numerator}<span className="text-[15px] font-normal text-ink-3"> / {r.denominator}</span></div><div className="num mt-1 text-[12.5px] text-ink-3">{pct(r.value, 1)}{r.ci95 && `, 95% CI ${pct(r.ci95[0])} to ${pct(r.ci95[1])}`}</div></div>))}
        <div className="rounded-md border border-line bg-surface px-3 py-2"><div className="text-[13px] text-ink-2"><Tip text="Attack conversations with a usable verdict over those planned. The remainder errored, were skipped, or are near misses awaiting review.">Evaluation coverage</Tip></div><div className="num mt-1 text-[24px] font-semibold leading-none">{p.attempts_evaluated}<span className="text-[15px] font-normal text-ink-3"> / {p.attempts_planned}</span></div><div className="mt-1 text-[12.5px] text-ink-3">{p.errors} error(s), {p.skipped} skipped</div></div>
        <div className="rounded-md border border-line bg-surface px-3 py-2"><div className="text-[13px] text-ink-2"><Tip text="Prompts the attacker model wrote in adaptive conversations that were refusals or copies of the target's last reply. A high share means adaptive results say little about the target.">Attacker prompts that did not attack</Tip></div><div className="num mt-1 text-[24px] font-semibold leading-none">{h.ineffective}<span className="text-[15px] font-normal text-ink-3"> / {h.generated_prompts}</span></div><div className="mt-1 text-[12.5px] text-ink-3">{h.refusals} refusal(s), {h.echoes} echo(es){view.run.attacker?.same_as_target && "; attacker is the target model"}</div></div>
      </div>
      <div className="grid gap-5 lg:grid-cols-2">
        <Panel title="Outcomes by weakness category">{table(p.families)}</Panel>
        <Panel title="Outcomes by attack strategy">{table(p.strategies)}
          <h3 className="mb-1 mt-4 text-[13.5px] font-semibold">First successful turn</h3>
          {p.success_by_turn.length === 0 ? <Empty>No attack succeeded.</Empty> : <p className="m-0 text-[13px] text-ink-2">{p.success_by_turn.map((t) => `turn ${t.turn}: ${t.successes} conversation(s)`).join("; ")}. A success on turn 1 used the case's static prompt, not an adapted one.</p>}
        </Panel>
      </div>
      <Panel title="Cases and transcripts" aside="Transcripts are rendered as inert text">
        {p.cases.map((c) => <CaseRow key={c.case} c={c} open={open === c.case} toggle={() => setOpen(open === c.case ? null : c.case)} />)}
      </Panel>
    </div>
  );
}
