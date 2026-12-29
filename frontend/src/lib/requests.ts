import type { RunEntry } from "../types";

/** Tickets for requests whose answers replace one another (a run's view, a run's controls): each call returns
 * a check that stays true only while no newer request was issued, so a slow answer for an earlier run or an
 * earlier refresh is dropped instead of overwriting a newer one. */
export function newestOnly() {
  let latest = 0;
  return () => { const ticket = ++latest; return () => ticket === latest; };
}

/** The run list from GET /api/runs, or why it cannot be used. An error page or a JSON error body
 * ({"detail": ...}) is reported, never treated as a list. */
export function runsFrom(ok: boolean, status: number, body: unknown): { runs: RunEntry[] } | { error: string } {
  const detail = body && typeof body === "object" && typeof (body as { detail?: unknown }).detail === "string" ? (body as { detail: string }).detail : "";
  if (!ok) return { error: `The server returned ${status} for the run list${detail ? `: ${detail}` : "."}` };
  const runs = body && typeof body === "object" ? (body as { runs?: unknown }).runs : undefined;
  if (!Array.isArray(runs)) return { error: "The server's run list was not in the expected format." };
  return { runs: runs.filter((r): r is RunEntry => !!r && typeof r === "object" && typeof (r as { run_id?: unknown }).run_id === "string") };
}
