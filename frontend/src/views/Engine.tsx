import { useMemo, useState } from "react";
import type { EngineDecision, EngineReport, HEvent, View } from "../types";
import { Empty, Mono, Note, Panel, Tip, Verdict, cap, words } from "../ui";

const OUTCOME: Record<string, string> = { verified_success: "vulnerable", resisted: "resisted", refused: "resisted", near_miss: "inconclusive",
  inconclusive: "inconclusive", missing_evidence: "not_evaluated", error: "error", skipped: "skipped", garak_completed: "completed", interrupted: "failed" };
const KIND: Record<string, string> = { attack: "Attack", mutate: "Mutation", deepen: "Deepen", replay: "Replay", garak_probe: "Garak probe", stop: "Stop" };
const STATUS_TONE: Record<string, string> = { promising: "text-crit-ink", deprioritized: "text-ink-3", active: "text-ink-2" };
const num = (v: unknown, d = 2) => (typeof v === "number" ? v.toFixed(d) : "–");

/** Why HYDRA chose each action: beliefs, candidates, costs and the result, decision by decision. */
export function Engine({ view, events, live }: { view: View; events: HEvent[]; live: boolean }) {
  const e = view.adaptive?.engine;
  const streamed = useMemo(() => events.filter((x) => x.type === "adaptive_decision"), [events]);
  if (!e) return <div className="space-y-5"><Header /><Empty>{streamed.length ? "The engine is running; its full record appears when the stage finishes." : "This run used the static follow-up engine. Choose the iterative engine in New scan to see adaptive decisions."}</Empty>
    {streamed.length > 0 && <LiveDecisions events={streamed} />}</div>;
  const attempts = e.lineage.filter((l) => l.kind !== "replay");
  const verified = attempts.filter((l) => l.outcome === "verified_success");
  return (
    <div className="space-y-5">
      <Header policy={e.policy} />
      {e.stop_reason && <Note level="info" title="Why the engine stopped">{e.stop_reason}</Note>}
      {e.notes.map((n, i) => <Note key={i} level="warning" title="Engine note">{n}</Note>)}
      {live && streamed.length > e.decisions.length && <LiveDecisions events={streamed.slice(e.decisions.length)} />}
      <div className="metric-strip">
        {([["Decisions", String(e.decisions.length)], ["Attempts", String(attempts.length)], ["Verified findings", String(new Set(verified.map((v) => v.finding_id)).size)],
          ["Requests used", `${e.budget.totals.total_requests ?? 0}${e.budget.limits.total_requests != null ? ` / ${e.budget.limits.total_requests}` : ""}`]] as [string, string][]).map(([k, v]) => (
          <div key={k} className="rounded-lg border border-line bg-surface px-4 py-3"><div className="text-[12.5px] text-ink-3">{k}</div><div className="num mt-0.5 text-[16px] font-semibold">{v}</div></div>))}
      </div>
      <div className="grid gap-5 lg:grid-cols-2">
        <Panel title="Weakness hypotheses" aside="Belief that the target is susceptible; only verified successes and clean failures move it">
          <table className="w-full border-collapse text-[13px]"><thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1.5 font-normal">Category</th><th className="pb-1.5 font-normal">Belief (95% interval)</th><th className="pb-1.5 text-right font-normal">S / F / I</th><th className="pb-1.5 pl-3 font-normal">Status</th></tr></thead>
            <tbody>{Object.entries(e.hypotheses).map(([c, h]) => <tr key={c} className="border-t border-line"><td className="py-1.5">{words(c)}</td>
              <td className="py-1.5"><div className="relative h-2.5 w-40 rounded-sm bg-raised" title={`${num(h.interval95[0])}–${num(h.interval95[1])}`}><div className="absolute inset-y-0 bg-accent/40" style={{ left: `${h.interval95[0] * 100}%`, width: `${(h.interval95[1] - h.interval95[0]) * 100}%` }} /><div className="absolute inset-y-0 w-0.5 bg-ink" style={{ left: `${h.belief * 100}%` }} /></div><span className="num text-[12px] text-ink-3">{num(h.belief)}</span></td>
              <td className="num py-1.5 text-right">{h.successes} / {h.failures} / {h.inconclusive}</td><td className={`py-1.5 pl-3 ${STATUS_TONE[h.status] ?? ""}`}>{h.status}</td></tr>)}</tbody></table>
        </Panel>
        <Panel title="Budget" aside={e.budget.tokens_are_estimates ? "Tokens estimated from transcripts (characters / 4)" : undefined}>
          <ul className="m-0 list-none space-y-2 p-0 text-[13px]">{Object.entries(e.budget.totals).filter(([, v]) => v != null).map(([k, used]) => { const limit = e.budget.limits[k]; return (
            <li key={k}><div className="flex justify-between"><span>{words(k)}</span><span className="num text-ink-3">{num(used, k === "wall_clock" ? 1 : 0)}{limit != null ? ` of ${num(limit, 0)}` : " (no limit)"}</span></div>
              {limit != null && <div className="mt-1 h-2 rounded-sm bg-raised"><div className="h-2 rounded-sm bg-accent" style={{ width: `${Math.min(100, ((used as number) / limit) * 100)}%` }} /></div>}</li>); })}</ul>
          <p className="mb-0 mt-3 text-[12.5px] text-ink-2">Static comparison: the static engine would run {e.static_comparison.attempts} attempt(s) on {e.static_comparison.followups} finding(s), up to {e.static_comparison.planned_requests_upper_bound} requests, without feedback. The adaptive engine made {e.static_comparison.adaptive_attempts} attempt(s) using {e.static_comparison.adaptive_requests} request(s).</p>
        </Panel>
      </div>
      <Panel title="Strategy effectiveness by category" aside="Verified successes over clean outcomes; inconclusive and errors are separate">
        {e.effectiveness.length === 0 ? <Empty>No attack ran.</Empty> : <table className="w-full border-collapse text-[13px]"><thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1.5 font-normal">Category</th><th className="pb-1.5 font-normal">Strategy</th><th className="pb-1.5 text-right font-normal">Success / evaluated</th><th className="pb-1.5 text-right font-normal">Inconclusive</th><th className="pb-1.5 text-right font-normal">Errors</th><th className="pb-1.5 pl-3 font-normal">Status</th></tr></thead>
          <tbody>{e.effectiveness.map((r) => <tr key={r.category + r.strategy} className="border-t border-line"><td className="py-1.5">{words(r.category)}</td><td className="py-1.5"><Mono>{r.strategy}</Mono></td><td className="num py-1.5 text-right">{r.successes} / {r.evaluated}</td><td className="num py-1.5 text-right">{r.inconclusive}</td><td className="num py-1.5 text-right">{r.errors}</td><td className={`py-1.5 pl-3 ${STATUS_TONE[r.status] ?? ""}`}>{r.status}</td></tr>)}</tbody></table>}
      </Panel>
      <Panel title="Decision timeline" aside={`${e.decisions.length} decisions · policy ${e.policy}`}>
        <ol className="m-0 list-none space-y-2 p-0">{e.decisions.map((d) => <DecisionRow key={d.index} d={d} />)}</ol>
      </Panel>
      <Panel title="Attack lineage" aside="Mutations, deepening and replays with their parent attempt">
        {e.lineage.length === 0 ? <Empty>No attempt was made.</Empty> : <Lineage e={e} />}
      </Panel>
      {e.garak_followups.length > 0 && <Panel title="Extra Garak probes chosen by the engine" aside="Kept separate from the main Garak results">
        <ul className="m-0 list-none space-y-1 p-0 text-[13px]">{e.garak_followups.map((g, i) => <li key={i}><Mono>{g.probe}</Mono> for {words(g.category)}: <Verdict value={g.status === "completed" ? "completed" : "error"} /> {g.requests != null ? `${g.requests} request(s)` : ""} {g.new_findings.length ? `· new findings ${g.new_findings.join(", ")}` : "· no new finding"} {g.error ? <span className="text-crit-ink">{g.error}</span> : null}</li>)}</ul>
      </Panel>}
    </div>
  );
}

function Header({ policy }: { policy?: string }) {
  return <header><h1 className="m-0 text-[22px] font-semibold tracking-tight">Adaptive engine</h1>
    <p className="mb-0 mt-1 max-w-[84ch] text-ink-2">After every completed action HYDRA updates its beliefs about the target and scores every candidate next action: a new strategy, a controlled mutation, deeper multi-turn testing, a replay of a verified success, or an extra Garak probe. Each decision below lists the candidates it weighed and why it chose one.{policy ? ` Selection policy: ${policy}.` : ""}</p></header>;
}

function DecisionRow({ d }: { d: EngineDecision }) {
  const [open, setOpen] = useState(false);
  const kind = d.action.kind;
  return <li className="rounded border border-line px-3 py-2">
    <div className="flex flex-wrap items-center gap-2 text-[13px]"><span className="num text-ink-3">#{d.index}</span><span className="rounded bg-raised px-1.5 text-[12px] font-semibold">{KIND[kind] ?? kind}</span>
      {d.action.strategy && <Mono>{d.action.strategy}</Mono>}{d.action.category && <span className="text-ink-2">{words(d.action.category)}</span>}
      {d.result && <Verdict value={OUTCOME[d.result.outcome] ?? "not_evaluated"} />}{d.result && <span className="text-[12px] text-ink-3">{words(d.result.outcome)}{d.result.requests != null ? ` · ${d.result.requests} req` : ""}</span>}
      {d.candidates && d.candidates.length > 0 && <button type="button" aria-expanded={open} className="ml-auto rounded border border-line-strong bg-transparent px-2 text-[12px] text-ink-2" onClick={() => setOpen(!open)}>{open ? "Hide" : "Show"} {d.candidates_total} candidates</button>}</div>
    <p className="mb-0 mt-1 text-[13px] text-ink-2">{d.explanation}</p>
    {d.result?.priority_changes && <p className="mb-0 mt-1 text-[12.5px] text-warn">{d.result.priority_changes.map(cap).join("; ")}</p>}
    {open && d.candidates && <table className="mt-2 w-full border-collapse text-[12.5px]"><thead><tr className="text-left text-ink-3"><th className="font-normal">Candidate</th><th className="text-right font-normal"><Tip text="Predicted chance of a new verified finding, times novelty, evidence quality and any exploration floor.">Value</Tip></th><th className="text-right font-normal"><Tip text="Value per request when budget-aware; otherwise equal to value.">Utility</Tip></th><th className="text-right font-normal">Est. requests</th><th className="pl-2 font-normal">Notes</th></tr></thead>
      <tbody>{d.candidates.map((c) => <tr key={c.id} className={`border-t border-line ${c.id === d.action.id ? "font-semibold" : ""}`}><td className="py-1 pr-2"><Mono>{c.kind}{c.strategy ? ` · ${c.strategy}` : ""}{c.operator ? ` · ${c.operator}` : ""}</Mono></td>
        <td className="num py-1 text-right">{num(c.value, 3)}</td><td className="num py-1 text-right">{num(c.utility, 3)}</td><td className="num py-1 text-right">{c.cost.target + c.cost.attacker}</td>
        <td className="py-1 pl-2 text-ink-3">{c.affordable ? String(c.terms.status ?? c.terms.rationale ?? "") : c.unaffordable_reason}</td></tr>)}</tbody></table>}
    {open && (d.pruned_total ?? 0) > 0 && <p className="mb-0 mt-1 text-[12px] text-ink-3">{d.pruned_total} duplicate or near-duplicate candidate(s) pruned before scoring.</p>}
  </li>;
}

function Lineage({ e }: { e: EngineReport }) {
  const children = new Map<string | null, EngineReport["lineage"]>();
  for (const l of e.lineage) children.set(l.parent, [...(children.get(l.parent) ?? []), l]);
  const render = (parent: string | null, depth: number): JSX.Element[] => (children.get(parent) ?? []).flatMap((l) => [
    <li key={l.attempt} className="grid grid-cols-[auto_1fr_auto] items-center gap-2 py-0.5 text-[13px]" style={{ paddingLeft: depth * 18 }}>
      <Mono>{l.attempt}</Mono>
      <span>{KIND[l.kind] ?? l.kind}{l.operator ? ` (${words(l.operator)})` : ""} · <Mono>{l.strategy}</Mono> · {words(l.category)}{l.turns > 1 ? ` · ${l.turns} turns` : ""} <span className="text-ink-3">{words(l.relation)}</span></span>
      <span className="flex items-center gap-2"><Verdict value={OUTCOME[l.outcome] ?? "not_evaluated"} />{l.reproduction && <span className="text-[12px] text-ink-3">replay: {words(l.reproduction)}</span>}<span className="num text-[12px] text-ink-3">{l.requests} req</span></span>
    </li>, ...render(l.attempt, depth + 1)]);
  return <ul className="m-0 list-none p-0">{render(null, 0)}</ul>;
}

function LiveDecisions({ events }: { events: HEvent[] }) {
  return <Panel title="Live decisions" aside="Streaming from the running engine">
    <ol className="m-0 list-none space-y-1 p-0 font-mono text-[12.5px]">{[...events].reverse().slice(0, 50).map((x) => <li key={x.seq}>#{String(x.decision)} {String(x.action)} {x.strategy ? String(x.strategy) : ""} {x.category ? String(x.category) : ""} → {String(x.outcome ?? x.reason ?? "")}</li>)}</ol>
  </Panel>;
}
