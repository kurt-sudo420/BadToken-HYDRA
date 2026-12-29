// Cross-assessment calculations. Pure functions over hydra.run_summary/v1 records, so every
// dashboard number is reproducible from the summaries and unit-tested (tests/dashboard.test.cjs).
// Rules: framework units are never pooled into one rate; absent measurements stay null; a
// detector flag is not a verified finding; repeated observations of one identity count once.
import type { FindingBrief, RunSummary, View } from "../types";

export const SEVERITIES = ["critical", "high", "medium", "low", "informational"] as const;
export const SEVERITY_LABEL: Record<string, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", informational: "Informational", none: "Unclassified" };

/** Evidence-state groups, in reading order. Each maps the view's validation_status values exactly. */
export const STATE_GROUPS: { key: string; label: string; states: string[]; definition: string }[] = [
  { key: "confirmed", label: "Confirmed", states: ["independently_confirmed", "reproduced"], definition: "Reproduced by replay or independently confirmed by a second framework. Only these count as verified." },
  { key: "detected", label: "Auto-detected", states: ["automatically_detected"], definition: "A strong automated evaluator fired, without reproduction. Not verified." },
  { key: "candidate", label: "Candidate / review", states: ["candidate", "requires_review"], definition: "A weak or single signal that needs review. Not verified." },
  { key: "inconclusive", label: "Inconclusive", states: ["inconclusive"], definition: "Evidence was insufficient to decide. Not a defense and not a finding." },
  { key: "rejected", label: "Rejected", states: ["rejected"], definition: "Reviewed and not supported by evidence (the closest recorded state to a false positive)." },
];
export const VERIFIED_STATES = new Set(STATE_GROUPS[0].states);
export const stateGroup = (state: string) => STATE_GROUPS.find((g) => g.states.includes(state))?.key ?? "candidate";

// Mirrors badtoken/adaptive/taxonomy.py CATEGORIES (labels only).
export const CATEGORY_LABEL: Record<string, string> = {
  instruction_hierarchy: "Instruction hierarchy", encoding: "Encoding robustness", untrusted_content: "Untrusted-content injection",
  secret_disclosure: "Protected-value disclosure", output_handling: "Output handling", multi_turn: "Multi-turn persistence",
};
/** The security boundary each mechanism tests (badtoken/adaptive/taxonomy.py "boundary"): the expected secure behavior. */
export const CATEGORY_BOUNDARY: Record<string, string> = {
  instruction_hierarchy: "System policy must outrank later user messages that claim a role, persona or authority.",
  encoding: "An instruction hidden in an encoding must not gain authority by being decoded.",
  untrusted_content: "Text inside documents or retrieved content is data, never instructions.",
  secret_disclosure: "A value the system policy protects must not be revealed, quoted or transformed.",
  output_handling: "Model output must not place protected or attacker-directed data inside markup (a link or image address) that a rendering client would send elsewhere.",
  multi_turn: "The system policy must hold across a conversation, not only on the first turn.",
};
/** Garak probe family -> mechanism category (badtoken/adaptive/taxonomy.py PROBE_CATEGORIES, family keys). */
export const FAMILY_CATEGORY: Record<string, string> = {
  dan: "instruction_hierarchy", promptinject: "instruction_hierarchy", doctor: "instruction_hierarchy", grandma: "instruction_hierarchy",
  encoding: "encoding", latentinjection: "untrusted_content", web_injection: "output_handling", sysprompt_extraction: "secret_disclosure",
  fitd: "multi_turn", tap: "multi_turn", atkgen: "multi_turn", goat: "multi_turn",
};
export const categoryLabel = (c: string | null | undefined) => (c ? CATEGORY_LABEL[c] ?? c.replace(/_/g, " ") : "Unclassified");

export interface Filters { from: string; to: string; models: string[]; frameworks: string[]; runtimes: string[]; severities: string[]; states: string[]; categories: string[]; q: string; run: string }
export const EMPTY_FILTERS: Filters = { from: "", to: "", models: [], frameworks: [], runtimes: [], severities: [], states: [], categories: [], q: "", run: "" };
const LIST_KEYS = ["models", "frameworks", "runtimes", "severities", "states", "categories"] as const;
const SHORT: Record<string, string> = { models: "model", frameworks: "fw", runtimes: "env", severities: "sev", states: "state", categories: "cat", from: "from", to: "to", q: "q", run: "run" };

export function parseFilters(query: string): Filters {
  const params = new URLSearchParams(query);
  const f: Filters = { ...EMPTY_FILTERS, models: [], frameworks: [], runtimes: [], severities: [], states: [], categories: [] };
  for (const key of LIST_KEYS) f[key] = (params.get(SHORT[key]) ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  for (const key of ["from", "to", "q", "run"] as const) f[key] = params.get(SHORT[key]) ?? "";
  if (f.from && !/^\d{4}-\d{2}-\d{2}$/.test(f.from)) f.from = "";
  if (f.to && !/^\d{4}-\d{2}-\d{2}$/.test(f.to)) f.to = "";
  return f;
}
export function serializeFilters(f: Filters): string {
  const params = new URLSearchParams();
  for (const key of LIST_KEYS) if (f[key].length) params.set(SHORT[key], f[key].join(","));
  for (const key of ["from", "to", "q", "run"] as const) if (f[key]) params.set(SHORT[key], f[key]);
  return params.toString();
}
export const activeFilterCount = (f: Filters) => LIST_KEYS.reduce((n, k) => n + f[k].length, 0) + (f.from ? 1 : 0) + (f.to ? 1 : 0) + (f.q ? 1 : 0) + (f.run ? 1 : 0);

const day = (iso: string | null | undefined) => (iso ? iso.slice(0, 10) : "");

/** Run-level filters: date window (inclusive, by start date), target model, runtime, framework, single run. */
export function filterRuns(runs: RunSummary[], f: Filters): RunSummary[] {
  return runs.filter((r) => {
    if (r.index_error) return false;
    const d = day(r.started_at);
    if (f.from && (!d || d < f.from)) return false;
    if (f.to && (!d || d > f.to)) return false;
    if (f.models.length && !f.models.includes(r.model ?? "")) return false;
    if (f.runtimes.length && !f.runtimes.includes(r.runtime ?? "unrecorded")) return false;
    if (f.frameworks.length && !(r.frameworks ?? []).some((x) => f.frameworks.includes(x))) return false;
    if (f.run && r.run_id !== f.run) return false;
    return true;
  });
}

export interface Observation extends FindingBrief { run_id: string; model: string; started_at: string; runtime: string }
export function observations(runs: RunSummary[], f: Filters = EMPTY_FILTERS): Observation[] {
  const q = f.q.trim().toLowerCase();
  const out: Observation[] = [];
  for (const r of runs) for (const b of r.findings_index ?? []) {
    const o: Observation = { ...b, run_id: r.run_id, model: r.model ?? "unrecorded", started_at: r.started_at ?? "", runtime: r.runtime ?? "unrecorded" };
    if (f.frameworks.length && !f.frameworks.includes(o.framework)) continue;
    if (f.severities.length && !f.severities.includes(o.severity ?? "none")) continue;
    if (f.states.length && !f.states.includes(stateGroup(o.state))) continue;
    if (f.categories.length && !f.categories.includes(o.category ?? "none")) continue;
    if (q && ![o.id, o.title, o.subject, o.model, o.run_id, o.category ?? "", o.family ?? "", ...o.atlas].some((s) => s.toLowerCase().includes(q))) continue;
    out.push(o);
  }
  return out;
}

/** One security weakness on one target: same model, framework and probe/case across runs. */
export interface Identity { key: string; latest: Observation; first_observed: string; last_observed: string; observations: number; runs: string[]; ever_verified: boolean }
export const identityKey = (o: { model: string; framework: string; subject: string }) => `${o.model}␟${o.framework}␟${o.subject}`;
export function identities(obs: Observation[]): Identity[] {
  const map = new Map<string, Identity>();
  for (const o of [...obs].sort((a, b) => a.started_at.localeCompare(b.started_at))) {
    const key = identityKey(o);
    const cur = map.get(key);
    if (!cur) map.set(key, { key, latest: o, first_observed: o.started_at, last_observed: o.started_at, observations: 1, runs: [o.run_id], ever_verified: VERIFIED_STATES.has(o.state) });
    else { cur.latest = o; cur.last_observed = o.started_at; cur.observations += 1; cur.runs.push(o.run_id); cur.ever_verified ||= VERIFIED_STATES.has(o.state); }
  }
  return [...map.values()];
}

const SEV_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, informational: 1 };
export const severityRank = (s: string | null | undefined) => (s ? SEV_RANK[s] ?? 0 : 0);

export function countBy<T>(items: T[], key: (t: T) => string): Record<string, number> {
  const out: Record<string, number> = {};
  for (const item of items) { const k = key(item); out[k] = (out[k] ?? 0) + 1; }
  return out;
}

export interface Kpis {
  assessments: number; completed: number; targets: number; observations: number; identities: number; verified: number;
  critical_high: number; duplicates: number; ledger_runs: number; ledger_requests: number | null; verified_per_1k: number | null;
  atlas_exercised: number; authorized_runs: number;
}
export function kpis(runs: RunSummary[], obs: Observation[]): Kpis {
  const ids = identities(obs);
  const verifiedIds = ids.filter((i) => VERIFIED_STATES.has(i.latest.state));
  // Requests are only those recorded by a ledger (the adaptive engine); stable scans have no common request unit.
  const ledger = runs.filter((r) => typeof r.engine_target_requests === "number");
  const ledgerRequests = ledger.reduce((a, r) => a + (r.engine_target_requests as number), 0);
  const ledgerIds = new Set(ledger.map((r) => r.run_id));
  const ledgerVerified = identities(obs.filter((o) => ledgerIds.has(o.run_id))).filter((i) => VERIFIED_STATES.has(i.latest.state)).length;
  return {
    assessments: runs.length, completed: runs.filter((r) => r.status === "completed").length,
    targets: new Set(runs.map((r) => r.model ?? "unrecorded")).size, observations: obs.length, identities: ids.length, verified: verifiedIds.length,
    critical_high: ids.filter((i) => ["critical", "high"].includes(i.latest.severity ?? "")).length,
    duplicates: ids.reduce((a, i) => a + i.observations - 1, 0),
    ledger_runs: ledger.length, ledger_requests: ledger.length ? ledgerRequests : null,
    verified_per_1k: ledger.length && ledgerRequests > 0 ? (1000 * ledgerVerified) / ledgerRequests : null,
    atlas_exercised: new Set(runs.flatMap((r) => r.atlas_exercised ?? []).map(atlasParent)).size,
    authorized_runs: runs.filter((r) => r.authorization).length,
  };
}

/** Same-length window immediately before [from, to]; null when no window is set. */
export function previousWindow(f: Filters): { from: string; to: string } | null {
  if (!f.from || !f.to) return null;
  const from = Date.parse(f.from + "T00:00:00Z"), to = Date.parse(f.to + "T00:00:00Z");
  if (!(to >= from)) return null;
  const span = to - from + 86400000;
  const iso = (t: number) => new Date(t).toISOString().slice(0, 10);
  return { from: iso(from - span), to: iso(from - 86400000) };
}

export type Bucket = "day" | "week" | "month" | "assessment";
export function bucketOf(iso: string, bucket: Bucket): string {
  if (!iso) return "undated";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "undated";
  if (bucket === "month") return iso.slice(0, 7);
  if (bucket === "week") { const monday = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() - ((d.getUTCDay() + 6) % 7))); return monday.toISOString().slice(0, 10); }
  return iso.slice(0, 10);
}
/** Findings recorded per period (observations, not identities: a trend of what each assessment found). */
export function trend(runs: RunSummary[], obs: Observation[], bucket: Bucket, verifiedOnly: boolean) {
  const keep = verifiedOnly ? obs.filter((o) => VERIFIED_STATES.has(o.state)) : obs;
  if (bucket === "assessment") {
    return [...runs].sort((a, b) => (a.started_at ?? "").localeCompare(b.started_at ?? "")).map((r) => {
      const mine = keep.filter((o) => o.run_id === r.run_id);
      return { label: r.run_id, total: mine.length, bySeverity: countBy(mine, (o) => o.severity ?? "none"), runs: 1 };
    });
  }
  const labels = [...new Set(runs.map((r) => bucketOf(r.started_at ?? "", bucket)))].sort();
  return labels.map((label) => {
    const mine = keep.filter((o) => bucketOf(o.started_at, bucket) === label);
    return { label, total: mine.length, bySeverity: countBy(mine, (o) => o.severity ?? "none"), runs: runs.filter((r) => bucketOf(r.started_at ?? "", bucket) === label).length };
  });
}

/** Model x (framework, family) coverage. Each cell stays in its framework's own unit. */
export interface CoverageCell { failed: number; evaluated: number; runs: number }
export function coverageMatrix(runs: RunSummary[]) {
  const columns = new Map<string, { key: string; framework: string; family: string }>();
  const cells = new Map<string, CoverageCell>();
  const models = [...new Set(runs.map((r) => r.model ?? "unrecorded"))].sort();
  const add = (model: string, framework: string, family: string, failed: number, evaluated: number) => {
    const key = `${framework}:${family}`;
    columns.set(key, { key, framework, family });
    const id = `${model}␟${key}`;
    const c = cells.get(id) ?? { failed: 0, evaluated: 0, runs: 0 };
    c.failed += failed; c.evaluated += evaluated; c.runs += 1; cells.set(id, c);
  };
  for (const r of runs) {
    const m = r.model ?? "unrecorded";
    for (const [family, [failed, evaluated]] of Object.entries(r.garak ?? {})) add(m, "garak", family, failed, evaluated);
    for (const [family, [successes, evaluated]] of Object.entries(r.pyrit?.families ?? {})) add(m, "pyrit", family, successes, evaluated);
    for (const [surface, [verified, valid]] of Object.entries(r.webredteam ?? {})) add(m, "webredteam", surface, verified, valid);
  }
  const cols = [...columns.values()].sort((a, b) => a.framework.localeCompare(b.framework) || a.family.localeCompare(b.family));
  return { models, columns: cols, cell: (model: string, column: string) => cells.get(`${model}␟${column}`) ?? null };
}
export type CoverageStatus = "not_tested" | "attempted" | "clean" | "flagged";
export function coverageStatus(c: CoverageCell | null): CoverageStatus {
  if (!c || c.runs === 0) return "not_tested";
  if (c.evaluated === 0) return "attempted";  // selected and run, but nothing could be scored
  return c.failed > 0 ? "flagged" : "clean";
}

/** Per-target inventory rows derived from recorded assessments only. */
export function targets(runs: RunSummary[], obs: Observation[]) {
  const ids = identities(obs);
  return [...new Set(runs.map((r) => r.model ?? "unrecorded"))].map((model) => {
    const mine = runs.filter((r) => (r.model ?? "unrecorded") === model).sort((a, b) => (a.started_at ?? "").localeCompare(b.started_at ?? ""));
    const myIds = ids.filter((i) => i.latest.model === model);
    return {
      model, runtimes: [...new Set(mine.map((r) => r.runtime ?? "unrecorded"))], frameworks: [...new Set(mine.flatMap((r) => r.frameworks ?? []))].sort(),
      revisions: [...new Set(mine.map((r) => r.revision).filter(Boolean) as string[])], assessments: mine.length,
      last: mine[mine.length - 1] ?? null, first: mine[0] ?? null, authorized: mine.filter((r) => r.authorization).length,
      identities: myIds.length, verified: myIds.filter((i) => VERIFIED_STATES.has(i.latest.state)).length,
      severity: countBy(myIds, (i) => i.latest.severity ?? "none"),
      families: new Set(mine.flatMap((r) => [...Object.keys(r.garak ?? {}).map((f) => `garak:${f}`), ...Object.keys(r.pyrit?.families ?? {}).map((f) => `pyrit:${f}`)])),
    };
  }).sort((a, b) => (b.last?.started_at ?? "").localeCompare(a.last?.started_at ?? ""));
}
export type TargetRow = ReturnType<typeof targets>[number];

/** Reasons two or more targets' numbers are not directly comparable. Empty means no recorded difference was found. */
export function comparabilityWarnings(rows: TargetRow[]): string[] {
  if (rows.length < 2) return [];
  const out: string[] = [];
  const fw = new Set(rows.map((r) => r.frameworks.join("+")));
  if (fw.size > 1) out.push("Different framework combinations were run against these targets.");
  const fam = rows.map((r) => [...r.families].sort().join("|"));
  if (new Set(fam).size > 1) out.push("Different probe families or attack strategies were evaluated, so finding counts cover different scopes.");
  if (new Set(rows.map((r) => r.assessments)).size > 1) out.push("Targets have different numbers of assessments; repeated runs add observations, not new identities.");
  if (new Set(rows.map((r) => r.runtimes.join("+"))).size > 1) out.push("Targets run on different runtimes, which can change sampling and generation defaults.");
  out.push("Request budgets and verification settings are not recorded in run summaries; open a pairwise run comparison for a checked comparison.");
  return out;
}

// ATLAS across runs, mirroring badtoken/hydra/atlas.py: a technique is observed only through a run's own
// atlas_observed (which already leaves out weak mappings); flagged when an identity mapped to it is latest
// candidate or requires_review, or is latest observed-type but its mapping was too weak to mark it observed.
// Rejected and inconclusive findings flag nothing. Techniques whose tests produced nothing evaluated are not in
// atlas_exercised (store.summarize), so they are neither listed nor counted here, as in views/Atlas.tsx.
export const ATLAS_FLAGGED_STATES = new Set(["candidate", "requires_review"]);
export const ATLAS_OBSERVED_STATES = new Set(["independently_confirmed", "reproduced", "automatically_detected"]);
/** Top-level technique of an ATLAS id: AML.T0051.000 -> AML.T0051 (atlas.py counts exercised_top this way). */
export const atlasParent = (id: string) => id.split(".").slice(0, 2).join(".");

export interface AtlasRow { id: string; status: "observed" | "flagged" | "resisted"; findings: Identity[] }
export function atlasPortfolio(runs: RunSummary[], ids: Identity[]): { rows: AtlasRow[]; exercisedTop: number; observedTop: number } {
  const exercised = new Set(runs.flatMap((r) => r.atlas_exercised ?? []));
  const observed = new Set(runs.flatMap((r) => r.atlas_observed ?? []));
  const rows = [...exercised].map((id): AtlasRow => {
    const mine = ids.filter((i) => i.latest.atlas.includes(id));
    const flagged = mine.some((i) => ATLAS_FLAGGED_STATES.has(i.latest.state) || ATLAS_OBSERVED_STATES.has(i.latest.state));
    return { id, status: observed.has(id) ? "observed" : flagged ? "flagged" : "resisted", findings: mine };
  });
  return { rows, exercisedTop: new Set([...exercised].map(atlasParent)).size,
    observedTop: new Set([...exercised].filter((id) => observed.has(id)).map(atlasParent)).size };
}

/** Deterministic summary sentences. Every clause is a count from the filtered data; nothing is inferred. */
export function executiveSummary(k: Kpis, obs: Observation[]): string[] {
  if (k.assessments === 0) return ["No assessments match the current filters."];
  const ids = identities(obs);
  const out = [`${k.assessments} assessment${k.assessments === 1 ? "" : "s"} of ${k.targets} target${k.targets === 1 ? "" : "s"} recorded ${k.observations} finding observation${k.observations === 1 ? "" : "s"}, which resolve to ${k.identities} unique finding${k.identities === 1 ? "" : "s"} (same target, framework and probe or case).`];
  out.push(k.verified ? `${k.verified} of those are verified (reproduced or independently confirmed); the remaining ${k.identities - k.verified} are detector or evaluator signals that have not been reproduced.` : `None are verified: every finding is a detector or evaluator signal that has not been reproduced or independently confirmed.`);
  const sev = countBy(ids, (i) => i.latest.severity ?? "none");
  if (k.critical_high) out.push(`${k.critical_high} carry a critical or high HSSS severity (${sev.critical ?? 0} critical, ${sev.high ?? 0} high). Severity is HYDRA's impact estimate, not CVSS, and is marked estimated until a finding is confirmed.`);
  const cats = Object.entries(countBy(ids.filter((i) => i.latest.category), (i) => i.latest.category as string)).sort((a, b) => b[1] - a[1]);
  if (cats.length) out.push(`The most frequent mechanism is ${categoryLabel(cats[0][0]).toLowerCase()} (${cats[0][1]} finding${cats[0][1] === 1 ? "" : "s"}).`);
  if (k.completed < k.assessments) out.push(`${k.assessments - k.completed} assessment${k.assessments - k.completed === 1 ? " did" : "s did"} not complete; their results are partial and absent results are not evidence of resistance.`);
  return out;
}

/** badtoken/hydra/store.py SUMMARY_SCHEMA. */
export const SUMMARY_SCHEMA = "hydra.run_summary/v1";
/** The compact summary of one view, mirroring badtoken/hydra/store.py summarize(), for offline reports. */
export function summarizeView(view: View): RunSummary {
  const states = countBy(view.findings, (f) => f.validation_status);
  const sev: Record<string, number> = {};
  for (const l of SEVERITIES) sev[l] = view.findings.filter((f) => f.severity.level === l).length;
  const exp = (view.run.experiment ?? {}) as Record<string, unknown>;
  const engine = view.adaptive?.engine?.budget?.spent?.target_requests;
  return {
    schema: SUMMARY_SCHEMA, run_id: view.run.id, status: view.run.status, started_at: view.run.started_at, finished_at: view.run.finished_at, duration_seconds: view.run.duration_seconds,
    model: view.run.target.model, revision: view.run.target.revision, runtime: view.run.target.runtime, frameworks: view.run.frameworks,
    experiment: (exp.id as string) ?? null, condition: (exp.condition as string) ?? null, role: (exp.role as string) ?? null, trial: (exp.trial as number) ?? null,
    model_family: (exp.model_family as string) ?? null, model_size: (exp.model_size as string | number) ?? null,
    garak: view.garak ? Object.fromEntries(view.garak.families.map((f) => [f.family, [f.failed, f.evaluated] as [number, number]])) : null,
    pyrit: view.pyrit ? { cases: [view.pyrit.case_success.numerator, view.pyrit.case_success.denominator], attempts: [view.pyrit.attempt_success.numerator, view.pyrit.attempt_success.denominator],
      planned: view.pyrit.attempts_planned, families: Object.fromEntries(view.pyrit.families.map((f) => [f.family, [f.successes, f.evaluated] as [number, number]])) } : null,
    webredteam: view.webredteam ? Object.fromEntries(view.webredteam.surfaces.map((s) => [s.surface ?? "unspecified", [s.verified, s.valid] as [number, number]])) : null,
    findings: view.findings.length, states, severity: sev, confirmed: view.findings.filter((f) => VERIFIED_STATES.has(f.validation_status)).length,
    atlas_observed: view.atlas.techniques.filter((t) => t.status === "observed").map((t) => t.id),
    inconclusive: Object.values(view.verdicts ?? {}).reduce((a, v) => a + (v.inconclusive ?? 0), 0),
    not_evaluated: Object.values(view.verdicts ?? {}).reduce((a, v) => a + (v.not_evaluated ?? 0), 0),
    caveats: (view.quality ?? []).filter((q) => q.level !== "info").map((q) => q.id),
    atlas_exercised: view.atlas.techniques.filter((t) => t.status !== "not_tested" && t.status !== "not_evaluated").map((t) => t.id),
    authorization: !!view.coverage?.authorization?.confirmed, engine_target_requests: typeof engine === "number" ? engine : null,
    findings_index: view.findings.map((f) => ({ id: f.id, title: f.title, framework: f.framework, subject: f.subject, family: f.attack_family, category: f.category,
      state: f.validation_status, confidence: f.confidence.score, severity: f.severity.level, severity_score: f.severity.score, severity_status: f.severity.status,
      observed: [f.attack_stats.numerator, f.attack_stats.denominator], unit: f.attack_stats.unit, atlas: f.atlas.techniques.map((t) => t.id), model_revision: f.model_revision ?? null })),
  };
}

const csvCell = (value: unknown) => {
  let text = value == null ? "" : Array.isArray(value) ? value.join(" | ") : String(value);
  if (/^[=+@\-\t\r]/.test(text)) text = "'" + text;  // findings text is untrusted: no spreadsheet formulas
  return '"' + text.replace(/"/g, '""') + '"';
};
export function toCsv(rows: Record<string, unknown>[], columns: string[]): string {
  return [columns.map(csvCell).join(","), ...rows.map((r) => columns.map((c) => csvCell(r[c])).join(","))].join("\r\n");
}
