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
