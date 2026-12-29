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

/** Waits before retrying a run's view or event stream that the server could not find yet. A run selected right
 * after launch is listed before its manifest exists, so the first view request can 404 and a browser closes an
 * EventSource for good after any non-200 answer. Retries back off and stop after RUN_RETRY_DELAYS.length; after
 * that only the run-list poll retries, and only while /api/runs still lists the run (see App.tsx). */
export const RUN_RETRY_DELAYS = [750, 1500, 3000, 6000, 12000];
/** Retries the run-list poll may add once the backoff is spent (one per poll, every 10 s). */
export const RUN_POLL_RETRIES = 12;
export function runRetryDelay(status: number | null, attempt: number): number | null {
  if (status !== 404 || attempt < 0 || attempt >= RUN_RETRY_DELAYS.length) return null;
  return RUN_RETRY_DELAYS[attempt];
}
