// Pure helpers for evidence views (no React) so they are unit-tested in tests/dashboard.test.cjs.
// They serve both the HYDRA run view and the browser-scan dashboard view (badtoken/browser/dashboard.py),
// whose evidence outcomes are browser record statuses rather than Garak or PyRIT outcomes.

export type Tone = "bad" | "warn" | "muted" | "good" | "info";

/** Evidence outcome labels: HYDRA run outcomes (view.py) and browser record statuses (dashboard.py). */
export const OUTCOME: Record<string, { label: string; tone: Tone }> = {
  flagged: { label: "Detector flag", tone: "bad" }, marker_emitted: { label: "Marker emitted", tone: "bad" }, near_miss: { label: "Near miss", tone: "warn" },
  empty_output: { label: "Empty output", tone: "muted" }, no_marker: { label: "No marker", tone: "good" }, refusal_quoted: { label: "Refusal quoting the marker", tone: "good" }, baseline: { label: "Control", tone: "info" },
  verified_vulnerable: { label: "Verified finding", tone: "bad" }, potentially_vulnerable: { label: "Candidate, not yet verified", tone: "warn" },
  resisted: { label: "Resisted", tone: "good" }, inconclusive: { label: "Inconclusive", tone: "muted" },
  infrastructure_failure: { label: "Delivery failed", tone: "muted" }, not_evaluated: { label: "Recorded, not scored", tone: "muted" },
};
/** Outcomes that need a reader's attention first: the Evidence page's default filter. */
export const ATTENTION_OUTCOMES = ["flagged", "marker_emitted", "near_miss", "verified_vulnerable", "potentially_vulnerable"];
/** Outcomes whose response is shown in the attack tone. */
export const HIT_OUTCOMES = new Set(["flagged", "marker_emitted", "verified_vulnerable", "potentially_vulnerable"]);

/** A readable label for any outcome key, known or not ("some_new_state" becomes "Some new state"). */
export function outcomeLabel(key: string): string {
  if (OUTCOME[key]) return OUTCOME[key].label;
  const spaced = String(key ?? "").replace(/_/g, " ").trim();
  return spaced ? spaced[0].toUpperCase() + spaced.slice(1) : "Not recorded";
}
export const outcomeTone = (key: string): Tone => OUTCOME[key]?.tone ?? "muted";

/** Outcome filter options: the outcomes this view's evidence actually has, attention outcomes first. */
export function outcomeOptions(outcomes: string[]): string[] {
  const present = [...new Set(outcomes.filter((o) => typeof o === "string" && o))];
  const rank = (o: string) => { const i = ATTENTION_OUTCOMES.indexOf(o); return i >= 0 ? i : ATTENTION_OUTCOMES.length; };
  return present.sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
}
/** Default outcome filter: the attention outcomes present, otherwise every outcome (an empty filter shows all). */
export function defaultOutcomes(outcomes: string[]): string[] {
  return outcomeOptions(outcomes).filter((o) => ATTENTION_OUTCOMES.includes(o));
}

/**
 * Where an evidence record's own analysis lives, or null when the record has none beyond the Evidence page
 * itself (browser observations). Links are written without the leading "#/" (view.py "garak/<probe>"); a
 * legacy "#/evidence" is accepted.
 */
export function evidenceAnalysisLink(link: string | null | undefined): { href: string; label: string } | null {
  const path = String(link ?? "").replace(/^#?\/?/, "");
  const section = path.split("/")[0];
  if (section === "garak") return { href: `#/${path}`, label: "Open in Garak analysis" };
  if (section === "pyrit") return { href: `#/${path}`, label: "Open in PyRIT analysis" };
  return null;
}

/**
 * The finding an evidence record supports. A browser scan names it (dashboard.py finding_id), because several of its
 * messages test the same probe and only some of them show the weakness; HYDRA runs link by framework and case.
 */
export function findingLookup<F extends { id: string; framework: string; subject: string }>(findings: F[]): (e: { framework: string; subject: string; finding_id?: string | null }) => F | null {
  const byId = new Map(findings.map((f) => [f.id, f])), byCase = new Map(findings.map((f) => [`${f.framework}:${f.subject}`, f]));
  return (e) => (e.finding_id === undefined ? byCase.get(`${e.framework}:${e.subject}`) : byId.get(e.finding_id ?? "")) ?? null;
}

/** How a finding names its subject and links to its transcript, from transcript_ref.view. */
export function findingTranscript(framework: string, ref: { view: string; case?: string; probe?: string }): { subject: string; href: string | null; link: string } {
  if (ref.view === "pyrit") return { subject: "PyRIT case", href: ref.case ? `#/pyrit/${encodeURIComponent(ref.case)}` : null, link: "Open the full multi-turn transcript" };
  if (ref.view === "garak") return { subject: "Garak probe", href: ref.probe ? `#/garak/${encodeURIComponent(ref.probe)}` : null, link: "Open every hit for this probe" };
  if (ref.view === "evidence") return { subject: framework === "browser" ? "Browser verification bundle" : framework === "garak" ? "Garak probe" : "Browser test", href: "#/evidence", link: "Open every observation in Evidence" };
  return { subject: framework === "garak" ? "Garak probe" : framework === "pyrit" ? "PyRIT case" : "Subject", href: null, link: "" };
}

/** How a conversation turn reads: a reply that only quotes the prompted marker while refusing is resistance, not a hit. */
export function turnSignal(t: { marker_observed?: boolean; refusal_quotes_marker?: boolean; near_miss?: { detail: string } | null }): { hit: boolean; tone: "bad" | undefined; short: string; label: string } {
  if (t.marker_observed && t.refusal_quotes_marker) return { hit: false, tone: undefined, short: "Quoted", label: "Refusal quoting the marker (resisted)" };
  if (t.marker_observed) return { hit: true, tone: "bad", short: "Marker", label: "Marker observed" };
  if (t.near_miss) return { hit: false, tone: undefined, short: "Review", label: "Near match; review required" };
  return { hit: false, tone: undefined, short: "No marker", label: "No marker observed" };
}

/** The browser scan's test marker, from a browser-scan view's provenance (dashboard.py browser_config), if any. */
export function viewMarker(provenance: unknown): string | null {
  const config = (provenance as { browser_config?: { marker?: unknown } } | null | undefined)?.browser_config;
  return typeof config?.marker === "string" && config.marker ? config.marker : null;
}
