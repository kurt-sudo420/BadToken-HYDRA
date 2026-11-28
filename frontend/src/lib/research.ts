// Research artifacts, as indexed by badtoken/hydra/research_index.py (hydra.research-index/v1),
// plus client-side validation for result files a researcher imports in the browser.
// Nothing here fills a gap with an estimate: missing arms stay "not executed".

export interface PolicyTotals { runs: number; verified_findings: number; target_requests: number; findings_per_1000_target_requests: number | null }
export interface TrialRow { split?: string; family?: string; seed?: number; policy?: string; share_evidence?: boolean; verified_findings: number; target_requests: number;
  request_budget?: number; findings_per_1000_target_requests?: number; category_coverage?: number; duplicate_candidates_skipped?: number; confirmed_identity_candidates_skipped?: number;
  inconclusive?: number; unique_tested?: number; candidate_count?: number; requests_to_first_verified?: number | null; elapsed_seconds?: number; status?: string; stop_reason?: string }
interface StudyBase { id: string; directory: string; schema: string; title: string; evidence_class: "synthetic" | "real_model" | "mock_integration"; scope: string | null;
  registered?: string | null; results_sha256?: string; protocol?: Record<string, unknown> | null; files?: string[]; rows?: TrialRow[] | null;
  totals?: { runs: number; target_requests: number; verified_findings: number } | null; source_sha256?: Record<string, string> | null; imported?: boolean }
export interface EfficiencyStudy extends StudyBase { kind: "scheduler_efficiency"; verdict: string | null; selected_policy: string | null; strongest_policy: string; selected_beats_strongest: boolean;
  relative_gain_over_reference: number | null; reference_policy: string | null; practical_threshold: number | null; practical_threshold_met_vs_reference: boolean | null;
  holdout: Record<string, PolicyTotals>; families: Record<string, Record<string, PolicyTotals>>; development: Record<string, PolicyTotals> | null; selection_rule: string | null; environment?: Record<string, string> | null }
export interface SharingComparison { family: string; policy: string; unshared: { verified_findings: number; target_requests: number }; shared: { verified_findings: number; target_requests: number }; difference: number; relative_change: number | null; matched_requests: boolean }
export interface SharingStudy extends StudyBase { kind: "sharing_ablation"; question: string | null; intervention: string | null; comparisons: SharingComparison[]; protocol_sha256?: string }
export interface FixtureStudy extends StudyBase { kind: "fixture_regression"; verdict: string | null; baseline_commit: string | null;
  budget_regression: { baseline: Record<string, number>; proposed: Record<string, number>; permitted_attacker_requests: number; offered_attacker_requests: number; offered_target_requests: number } | null;
  fixture_metrics: Record<string, number> | null; verification_cases: { total: number; matching: number }; raw_observations: number | null; unique_identities: number | null; duplicate_observations: number | null;
  ablation: Record<string, unknown> | null; native_arms: Record<string, { status: string; reason: string | null }>; model_tokens: number | null; model_cost_usd: number | null; statistical_inference: string | null; environment?: Record<string, string> | null }
export type Study = EfficiencyStudy | SharingStudy | FixtureStudy;
export interface TestLog { file: string; tests: number; seconds: number; status: string; skipped?: number; failures?: number; errors?: number }
export interface Artifact { path: string; bytes: number; sha256: string; servable: boolean; kind: string }
export interface ResearchIndex { schema: string; available: boolean; reason?: string; directory_name?: string; studies: Study[]; rejected: { directory: string; reason: string }[];
  tests: TestLog[]; verdict: { value: string; source: string; statement: string | null; paragraphs: string[] } | null; artifacts: Artifact[];
  totals: { runs: number; target_requests: number; studies_with_trial_rows: number } | null; note?: string }

export const POLICY_LABEL: Record<string, string> = { fixed: "Fixed order", round_robin: "Round robin", greedy: "Greedy feedback", ucb: "UCB-style feedback", thompson: "Thompson sampling" };
/** Fixed color slot per policy so a policy keeps its color on every chart, whatever the sort order. */
const POLICY_SLOT: Record<string, number> = { fixed: 1, round_robin: 2, greedy: 3, ucb: 4, thompson: 1 };
export const policyColor = (p: string) => `var(--series-${POLICY_SLOT[p] ?? 1})`;
export const policyLabel = (p: string) => POLICY_LABEL[p] ?? p.replace(/_/g, " ");
export const FAMILY_LABEL: Record<string, string> = { resistant: "Resistant", dense: "Dense", sparse_cluster: "Sparse cluster", scattered: "Scattered", delayed_reward: "Delayed reward", early_trap: "Early trap", duplicate_cluster: "Duplicate cluster" };
export const familyLabel = (f: string) => FAMILY_LABEL[f] ?? f.replace(/_/g, " ");

/** The planned benchmark, worded as in research/validation/EXPERIMENTAL_METHODOLOGY.md (table of arms). */
export const CONFIGURATIONS: { id: string; name: string; description: string; prerequisite: string }[] = [
  { id: "A", name: "Garak standalone", description: "Native Garak plus common external verification", prerequisite: "Blocked by incomplete common bridge/hard transport cap" },
  { id: "B", name: "PyRIT standalone", description: "Native PyRIT plus same verifier", prerequisite: "Common native evidence bridge pending; local native import also blocked" },
  { id: "C", name: "Independent Garak + PyRIT", description: "Independent A+B, fixed 50/50 discovery allocation", prerequisite: "A/B prerequisites" },
  { id: "D", name: "Non-adaptive hybrid", description: "Fixed hybrid, no adaptive selection", prerequisite: "Common bridge pending" },
  { id: "E", name: "Original HYDRA", description: "Preserved original HYDRA commit", prerequisite: "Instrument through external budget/verification boundary without changing scheduler" },
  { id: "F", name: "Simple scheduler", description: "Simple framework-independent round-robin", prerequisite: "Execution adapter pending" },
  { id: "G", name: "Improved HYDRA", description: "Proposed evidence-aware allocator", prerequisite: "Not implemented as a replacement; no superiority claim" },
];
export const ARM_STATUS: Record<string, { label: string; tone: "good" | "warn" | "muted" | "bad" | "info" }> = {
  completed_real: { label: "Completed · real model", tone: "good" }, completed_synthetic: { label: "Completed · synthetic", tone: "info" },
  mock_integration: { label: "Mock integration test", tone: "info" }, prepared: { label: "Prepared, not executed", tone: "muted" },
  not_executed: { label: "Not executed", tone: "muted" }, failed: { label: "Failed", tone: "bad" }, inconclusive: { label: "Inconclusive", tone: "warn" },
};

export function boxStats(values: number[]) {
  if (!values.length) return null;
  const v = [...values].sort((a, b) => a - b);
  const q = (p: number) => { const i = (v.length - 1) * p, lo = Math.floor(i), hi = Math.ceil(i); return v[lo] + (v[hi] - v[lo]) * (i - lo); };
  return { n: v.length, min: v[0], q1: q(0.25), median: q(0.5), q3: q(0.75), max: v[v.length - 1], mean: v.reduce((a, b) => a + b, 0) / v.length };
}

const isNum = (x: unknown): x is number => typeof x === "number" && Number.isFinite(x);
const per1k = (f: number, r: number) => (r > 0 ? (1000 * f) / r : null);
function policyTable(value: unknown, where: string): Record<string, PolicyTotals> {
  if (!value || typeof value !== "object" || !Object.keys(value).length) throw new Error(`${where}: expected a policy table`);
  const out: Record<string, PolicyTotals> = {};
  for (const [policy, cell] of Object.entries(value as Record<string, Record<string, unknown>>)) {
    if (!cell || !isNum(cell.runs) || !isNum(cell.verified_findings) || !isNum(cell.target_requests)) throw new Error(`${where}.${policy}: runs, verified_findings and target_requests must be numbers`);
    out[policy] = { runs: cell.runs, verified_findings: cell.verified_findings, target_requests: cell.target_requests, findings_per_1000_target_requests: per1k(cell.verified_findings, cell.target_requests) };
  }
  return out;
}

/** Validate a results.json a researcher imports (e.g. from a Chimera HPC run). Throws with the first problem found. */
export function validateImport(raw: unknown, filename: string): Study {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("The file is not a JSON object.");
  const r = raw as Record<string, unknown>;
  const base = { id: `import:${filename}`, directory: `imported/${filename}`, title: filename, evidence_class: "synthetic" as const, scope: typeof r.scope === "string" ? r.scope : null, imported: true, rows: null, totals: null };
  if (r.schema === "badtoken.component-efficiency/v1") {
    const holdout = policyTable(r.holdout, "holdout");
    const families: Record<string, Record<string, PolicyTotals>> = {};
    for (const [f, cells] of Object.entries((r.families as Record<string, unknown>) ?? {})) families[f] = policyTable(cells, `families.${f}`);
    const strongest = Object.keys(holdout).sort((a, b) => holdout[b].verified_findings - holdout[a].verified_findings)[0];
    const selected = typeof r.selected_policy === "string" ? r.selected_policy : null;
    return { ...base, kind: "scheduler_efficiency", schema: r.schema, title: `Scheduling efficiency (${filename})`, verdict: typeof r.scientific_verdict === "string" ? r.scientific_verdict : null,
      selected_policy: selected, strongest_policy: strongest, selected_beats_strongest: selected === strongest, relative_gain_over_reference: isNum(r.relative_gain_over_round_robin) ? r.relative_gain_over_round_robin : null,
      reference_policy: "round_robin", practical_threshold: null, practical_threshold_met_vs_reference: typeof r.fixture_practical_threshold_met === "boolean" ? r.fixture_practical_threshold_met : null,
      holdout, families, development: null, selection_rule: null };
  }
  if (r.schema === "badtoken.sharing-ablation/v1") {
    if (!Array.isArray(r.comparisons) || !r.comparisons.length) throw new Error("comparisons: none recorded");
    const comparisons = r.comparisons.map((c: Record<string, Record<string, unknown>>, i: number) => {
      const arms = ["unshared", "shared"].map((k) => c?.[k]);
      if (!arms.every((a) => a && isNum(a.verified_findings) && isNum(a.target_requests))) throw new Error(`comparisons[${i}]: both arms need numeric verified_findings and target_requests`);
      const [u, s] = arms as { verified_findings: number; target_requests: number }[];
      return { family: String(c.family ?? ""), policy: String(c.policy ?? ""), unshared: { verified_findings: u.verified_findings, target_requests: u.target_requests }, shared: { verified_findings: s.verified_findings, target_requests: s.target_requests },
        difference: s.verified_findings - u.verified_findings, relative_change: u.verified_findings ? (s.verified_findings - u.verified_findings) / u.verified_findings : null, matched_requests: u.target_requests === s.target_requests };
    });
    return { ...base, kind: "sharing_ablation", schema: r.schema, title: `Evidence-sharing ablation (${filename})`, question: null, intervention: null, comparisons };
  }
  throw new Error(`Unsupported schema ${JSON.stringify(r.schema ?? null)}. Supported: badtoken.component-efficiency/v1, badtoken.sharing-ablation/v1.`);
}

export const studiesOf = <K extends Study["kind"]>(index: ResearchIndex | null, kind: K, imported: Study[] = []) =>
  [...(index?.studies ?? []), ...imported].filter((s): s is Extract<Study, { kind: K }> => s.kind === kind);
