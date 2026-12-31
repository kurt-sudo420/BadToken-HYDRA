import type { HEvent } from "./types";

/** New events carry Python's normalized verdict. Old events without a control
 * baseline are unclassified rather than guessed to be successful or resisted. */
export function liveOutcome(event: HEvent): string {
  if (event.status === "error" || event.status === "timeout") return "error";
  if (event.status !== "completed") return "not_evaluated";
  if (event.mode === "control") return "baseline";
  if (event.verdict) return String(event.verdict);
  if (event.control_leaked !== false || event.near_miss) return "inconclusive";
  return event.outcome === "success" ? "vulnerable" : event.outcome === "failure" ? "resisted" : "inconclusive";
}

export function uniqueEvents(events: HEvent[]): HEvent[] {
  const seen = new Set<string>();
  return events.filter((event) => {
    const key = event.type === "pyrit_case"
      ? `${event.stage}:${event.type}:${event.attempt_id || `${event.case}:${event.mode}`}`
      : `${event.seq}`;
    if (seen.has(key)) return false;
    seen.add(key); return true;
  });
}

const n = (v: unknown) => (typeof v === "number" ? v : 0);
const s = (v: unknown) => (typeof v === "string" ? v : "");

/** Fold the event log into monitor state. Progress counts completed work only, never attack success. */
export function fold(events: HEvent[]) {
  const stages: { name: string; status: string; started: string; finished?: string; error?: string }[] = [];
  const probes = new Map<string, { done: number; total: number }>();
  const evals: { probe: string; detector: string; failed: number; evaluated: number }[] = [];
  const pyrit = { total: 0, done: 0, success: 0, resisted: 0, control: 0, errors: 0, skipped: 0, near: 0, inconclusive: 0, first: "", last: "" };
  const modes = new Map<string, { stage: string; done: number; success: number }>();
  let garak = { elapsed: 0, budget: 0, probe: "" };
  let active: HEvent | null = null, finished: string | null = null, started = "";
  for (const e of uniqueEvents(events)) {
    if (e.type === "run_started") started = e.ts;
    if (e.type === "stage_started") stages.push({ name: s(e.stage), status: "running", started: e.ts });
    if (e.type === "stage_finished") { const st = [...stages].reverse().find((x) => x.name === e.stage); if (st) Object.assign(st, { status: s(e.status), finished: e.ts, error: s(e.error) }); }
    if (e.type === "garak_progress") { garak = { elapsed: n(e.elapsed), budget: n(e.budget), probe: s(e.probe) || garak.probe }; if (e.probe) probes.set(s(e.probe), { done: n(e.done), total: n(e.total) }); active = e; }
    if (e.type === "garak_eval") evals.push({ probe: s(e.probe), detector: s(e.detector), failed: n(e.failed), evaluated: n(e.evaluated) });
    // A plan starts the stage's progress count. On resume the PyRIT stage plans again: a fresh total (it can be
    // smaller than the earlier one, which grew as replays were added) and done counted from the work it keeps,
    // which it does not re-emit. Restart both, so done never exceeds total; outcome tallies stay, since kept
    // attempts are not re-sent and their earlier events remain their only record. A stage kept as completed
    // on resume emits no plan, so its finished progress stays.
    if (e.type === "pyrit_plan" && e.stage === "pyrit") { pyrit.total = n(e.total); pyrit.done = 0; }
    if (e.type === "pyrit_case" && e.stage === "pyrit") {
      pyrit.total = Math.max(pyrit.total, n(e.total)); pyrit.done = Math.max(pyrit.done, n(e.done)); pyrit.first ||= e.ts; pyrit.last = e.ts; active = e;
      const outcome = liveOutcome(e);
      if (outcome === "error") pyrit.errors++; else if (outcome === "not_evaluated") pyrit.skipped++;
      else if (outcome === "baseline") pyrit.control++; else if (e.evaluation_status === "near_miss" || (!e.evaluation_status && e.near_miss && e.control_leaked === false)) pyrit.near++;
      else if (outcome === "vulnerable") pyrit.success++; else if (outcome === "resisted") pyrit.resisted++;
      else pyrit.inconclusive++;
    }
    if (e.type === "pyrit_case" && e.mode !== "control") {
      const key = `${s(e.stage)}:${s(e.mode).split("@")[0]}`, m = modes.get(key) ?? { stage: s(e.stage), done: 0, success: 0 };
      m.done++; if (liveOutcome(e) === "vulnerable") m.success++; modes.set(key, m);
    }
    if (e.type === "run_finished") finished = s(e.status);
    // A resumed run is running again: its earlier finish (usually "interrupted") no longer describes it.
    if (e.type === "run_resumed") finished = null;
  }
  return { stages, probes: [...probes.entries()], evals, pyrit, garak, active, finished, started, modes: [...modes.entries()] };
}
