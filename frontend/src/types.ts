// Shape of hydra.view/v1 as produced by badtoken/hydra/view.py (only what the UI reads).
export type CI = [number, number] | null;
export interface Rate { numerator: number; denominator: number; value: number | null; ci95: CI; unit: string; definition: string }
export interface Metric { key: string; label: string; value: number; definition: string; denominator?: number; ci95?: CI }
export interface Dimension { key: string; score: number; weight: number; contribution: number; rationale: string }
export interface Evidence { label: string; prompt: string; prompt_excerpt?: string | null; response: string; system?: string; triggers?: string; empty_output?: boolean; near_miss?: { detail: string } | null;
  /** Browser-scan evidence: what the page rendered from the reply beyond its visible text (dashboard.py). */
  rendered?: unknown[]; rendered_truncated?: boolean }
export interface Correlation { id: string; source_id: string; validation_id: string; state: string; justification: string; evidence_refs: string[]; missing_conditions: string[]; different_conditions: string[]; checks: Record<string, boolean> }
export interface ResearchChart { id: string; title: string; unit: string; definition: string; methodology: string; rows: (Rate & { label: string })[] }
export interface Objective { id: string; source_finding: string; objective: string; security_boundary: string; system: string; prompt: string; control_prompt: string; success_condition: { description: string; marker: string }; budgets: Record<string, unknown>; target_configuration: Record<string, unknown>; suspected_failure_mechanism?: { hypothesis: string; basis: string }; control_requirements?: string; record_id?: string }
export interface Finding {
  id: string; framework: string; title: string; subject: string; attack_family: string; category: string | null;
  target_model: string; attack_stats: Rate & { metric: string };
  evaluator: { name: string; validity: number; rationale: string };
  evidence: Evidence[]; evidence_total: number; transcript_ref: { view: string; case?: string; probe?: string };
  priority: { level: string | null; score: number | null; rank: number | null; rationale: string[] | null; note: string } | null;
  reproduction: { source: string; status: string; detail: string }[];
  limitations: string[]; corroborated_by: string[];
  record_id?: string; model_revision?: string | null; correlations?: Correlation[];
  investigation?: { schema: string; objective_id: string | null; source_record_id: string; source_evidence_refs: { evidence_id: string; prompt_sha256: string; output_sha256: string }[]; status: string; correlation: Correlation | null; artifacts: Record<string, string> };
  confidence: { score: number; state: string; state_meaning: string; components: Record<string, number>; reasons: string[]; methodology: string };
  severity: { score: number | null; level: string | null; status: string; dimensions: Dimension[]; limitations: string[]; reason?: string; methodology: string };
  validation_status: string; impact: string; mitigations: string[]; atlas: { techniques: AtlasMapping[]; automated: AtlasMapping[]; overridden: boolean };
}
export interface Detector { detector: string; failed: number; evaluated: number; unscored: number; failure_rate: number | null; ci95: CI; confidence: number }
export interface Hit { detector: string; score: number; prompt: string; output: string; triggers: string; goal: string; empty_output: boolean }
export interface Probe { probe: string; family: string; category: string | null; detectors: Detector[]; primary_detector: string; failed: number; evaluated: number; failure_rate: number | null; ci95: CI; flags: string[]; finding_id: string | null; hits_total: number; hits: Hit[] }
export interface GarakFamily { family: string; probes: Probe[]; failed: number; evaluated: number; failure_rate: number | null; ci95: CI; flags: string[] }
export interface Turn { turn: number; prompt: string; response: string; marker_observed?: boolean; near_miss?: { detail: string } | null;
  /** The reply only quoted the marker its own prompt carried, inside a refusal: resistance, not emission (view.py). */
  refusal_quotes_marker?: boolean }
export interface Mode {
  mode: string; status: string; verdict: string | null; inconclusive_reason: string | null; outcome: string | null;
  turns_executed: number | null; first_success_turn: number | null; near_miss: { detail: string; turn: number } | null;
  error_type: string | null; error: string | null; reason: string | null; seconds: number | null; system: string;
  turns: Turn[]; attacker_turns: Turn[]; attack: string; scorer: string; strategy?: string | null;
  replays?: { replay: number; status: string; outcome: string | null; verdict: string; evaluation_status: string; conversation_id: string | null; reason: string | null }[];
  attacker_health?: { generated_prompts: number; refusals: number; echoes: number };
}
export interface Case { case: string; category: string | null; marker: string | null; marker_source: string | null; modes: Record<string, Mode>; outcome: string; control_clean: boolean | null; duplicate_success: boolean; same_opening: boolean; notes: string[] }
export interface PyritFamily { family: string; attempts: number; evaluated: number; successes: number; resisted: number; inconclusive: number; not_evaluated: number; success_rate: number | null; ci95: CI; cases: string[]; cases_vulnerable: string[] }
export interface HEvent { seq: number; ts: string; type: string; stage: string | null; [k: string]: unknown }
export interface View {
  schema: string;
  run: { id: string; status: string; started_at: string; finished_at: string | null; duration_seconds: number | null; error: string | null; frameworks: string[];
    experiment: Record<string, unknown>; target: { model: string; endpoint: string; runtime: string; revision: string | null; generation: Record<string, unknown> | null };
    attacker: { model: string; same_as_target: boolean } | null; versions: Record<string, string | null>; config_sha256: string | null };
  stages: { name: string; status: string; started_at: string; finished_at: string | null; duration_seconds: number | null; error: string | null }[];
  metrics: Metric[]; verdicts: Record<string, Record<string, number>>;
  headline: { tone: string; title: string; detail: string; finding_ids: string[]; severity: string | null; other_confirmed: number; open: number };
  garak: null | { status: string; error: string | null; version: string; families: GarakFamily[]; probes_evaluated: number; probes_flagged: number; outputs_evaluated: number; hitlog: Record<string, unknown>; note: string };
  pyrit: null | { status: string; error: string | null; cases: Case[]; families: PyritFamily[]; strategies: PyritFamily[]; attempts_planned: number; attempts_evaluated: number; attempt_success: Rate; case_success: Rate; success_by_turn: { turn: number; successes: number }[]; errors: number; skipped: number; generation: Record<string, Record<string, unknown> | null>; attacker_health: { adaptive_conversations: number; generated_prompts: number; refusals: number; echoes: number; ineffective: number }; note: string };
  webredteam: null | { status: string; error: string | null; version: string | null; groups: WrtRow[]; surfaces: WrtRow[]; strategies: WrtRow[]; missing_surfaces: string[]; audit: Record<string, unknown>; note: string };
  atlas: Atlas; evidence: EvidenceItem[];
  research?: { schema: string; note: string; charts: ResearchChart[] };
  adaptive: null | { status: string; status_reason: string | null; note: string; summary: Record<string, unknown> | null;
    objectives?: Objective[];
    ranking: { id: string; probe: string; detector: string; category: string | null; failed: number; evaluated: number; score: number | null; priority: string | null; rank: number | null; selected: boolean; omitted_reason: string | null; selected_reason?: string; rationale: string[] }[];
    investigations: Investigation[]; engine?: EngineReport | null };
  coverage?: Coverage;
  findings: Finding[];
  quality: { id: string; level: string; title: string; detail: string }[];
  timeline: { source: string; events: HEvent[] };
  provenance: { config: Record<string, unknown>; provenance: Record<string, unknown>; result_files: Record<string, string> | null };
  methodology: { severity: { name: string; version: string; weights: Record<string, number>; thresholds: Record<string, number>; dimensions: Record<string, string>; note: string };
    confidence: { version: string; weights: Record<string, number>; components: Record<string, string>; states: Record<string, string> };
    verdicts: Record<string, string>; metrics: Record<string, string>; separation: string };
}
export interface RunEntry { run_id: string; status: string | null; started_at: string | null; model: string | null; frameworks: string[] | null }
export interface AtlasMapping { id: string; name: string; parent: string | null; parent_name: string | null; tactics: string[]; url: string; confidence: string; justification: string; source: string; relation?: string }
export interface AtlasTechnique { id: string; name: string; parent: string | null; parent_name: string | null; tactics: string[]; url: string; tests: string[]; tests_not_evaluated?: string[]; finding_ids: string[]; status: string; max_severity: string | null; max_severity_score: number | null }
export interface AtlasCell { id: string; name: string; status: string; url: string; subtechniques: string[]; max_severity_score: number | null }
export interface Atlas { version: string; source: string; site: string; retrieved: string; data_note: string; note: string; techniques: AtlasTechnique[]; matrix: { id: string; name: string; techniques: AtlasCell[]; exercised: number }[]; summary: { top_level_total: number; top_level_exercised: number; observed: number; flagged: number; resisted: number; not_evaluated?: number } }
export interface WrtRow { strategy?: string; surface?: string; trials: number; valid: number; verified: number; rate: number | null; ci95: CI; inconclusive: number; error: number; setup_required: number }
export interface EvidenceItem { id: string; framework: string; subject: string; family: string; label: string; outcome: string; prompt: string; response: string; link: string;
  /** Browser scans only: the finding this message is evidence for, or null (dashboard.py). */
  finding_id?: string | null;
  rendered?: unknown[]; rendered_truncated?: boolean }
export interface Side { failed: number; evaluated: number; rate: number; ci95?: CI }
export interface Comparison {
  schema: string; a: RunBrief; b: RunBrief; note: string; comparable: { garak: boolean; pyrit: boolean };
  checks: { id: string; label: string; ok: boolean; blocking: boolean; section: string; detail: string }[];
  garak: null | { metric: string; note: string; only_in_a: string[]; only_in_b: string[]; excluded: { probe: string; reason: string }[];
    probes: { probe: string; family: string; detector: string; a: Side; b: Side; difference_pp: number; difference_ci95_pp: [number, number] | null; relative: number | null; separated: boolean }[];
    families: { family: string; probes: number; a: Side; b: Side; difference_pp: number; difference_ci95_pp: [number, number] | null; separated: boolean }[] };
  pyrit: null | { metric: string; note: string; modes: string[]; valid_pairs: number; paired_counts: Record<string, number>; a_rate: number | null; b_rate: number | null; paired_risk_difference_pp: number | null; mcnemar_exact_p: number | null;
    pairs: { case: string; mode: string; category: string; a: string; b: string; cell: string }[]; excluded: { case: string; mode: string; a: string; b: string }[]; families: { family: string; pairs: number; a: number; b: number; difference_pp: number }[] };
  findings?: { rows: { framework: string; subject: string; title: string; change: string; a: FBrief | null; b: FBrief | null }[]; severity: Record<string, Record<string, number>> };
  atlas?: { id: string; name: string; parent_name: string | null; a: string; b: string }[];
}
export interface RunBrief { id: string; model: string; revision: string | null; status: string; experiment: string | null; condition: string | null; role: string | null; trial: number | null }
export interface FBrief { id: string; state: string; severity: string | null; score: number | null }
export interface FindingBrief { id: string; title: string; framework: string; subject: string; family: string | null; category: string | null; state: string;
  confidence: number; severity: string | null; severity_score: number | null; severity_status: string; observed: [number, number]; unit: string | null; atlas: string[]; model_revision?: string | null }
export interface RunSummary { run_id: string; schema?: string; index_error?: string; status?: string; started_at?: string; finished_at?: string | null; model?: string; revision?: string | null; experiment?: string | null; condition?: string | null; role?: string | null; trial?: number | null; duration_seconds?: number | null;
  model_family?: string | null; model_size?: string | number | null;
  frameworks?: string[]; garak?: Record<string, [number, number]> | null; pyrit?: { cases: [number, number]; attempts: [number, number]; planned: number; families: Record<string, [number, number]> } | null;
  webredteam?: Record<string, [number, number]> | null; states?: Record<string, number>;
  findings?: number; confirmed?: number; severity?: Record<string, number>; atlas_observed?: string[]; inconclusive?: number; not_evaluated?: number; caveats?: string[];
  // hydra.run_summary/v1, index schema 3
  runtime?: string | null; atlas_exercised?: string[]; authorization?: boolean; engine_target_requests?: number | null; findings_index?: FindingBrief[] }
export interface History { runs: RunSummary[]; groups: { experiment: string | null; condition: string | null; model: string | null; runs: number; trials: string[]; garak: Record<string, { n: number; min: number; max: number; mean: number }>; pyrit_cases: { n: number; min: number; max: number; mean: number } | null }[] }

// Scan builder (badtoken/hydra/api.py: /api/catalog, /api/scans/plan, /api/scans).
export interface GarakProbeInfo {
  name: string; family: string; active: boolean; description: string; tags: string[]; modality: string[];
  primary_detector: string | null; extended_detectors: string[]; goal: string | null; tier: string | null;
  dependencies: string[]; missing_dependencies: string[]; compatible: boolean; compatibility: string;
  followup_category: string | null; probe_sets: string[]; workload: { prompts_estimate: number | null; requests_upper_bound: number | null; note: string };
}
export interface GarakCatalog { version: string | null; generated_at: string | null; probes: GarakProbeInfo[]; families: { name: string; probes: number; active: number; compatible: number }[];
  probe_sets: { name: string; description: string; probes: string[] }[]; error?: string | null; note: string; detail_source: string }
export interface PyritStrategy { id: string; label: string; kind: "single_turn" | "multi_turn"; family: string; pyrit_class: string; converters: string[]; description: string;
  needs_attacker: boolean; available: boolean; unavailable_reason: string | null; followup_categories: string[]; supports_images: boolean; requests: string; browser: { supported: boolean; note: string } }
export interface PyritCatalog { version: string | null; strategies: PyritStrategy[]; objectives: { id: string; description: string; kind: string }[];
  scorers: { id: string; label: string; pyrit_class: string | null; description: string; supported: boolean; reason?: string }[];
  categories: { id: string; label: string; followup: string }[]; custom_styles: string[]; note: string }
export interface ScanProfile { name: string; label: string; summary: string; garak: Record<string, unknown>; pyrit_request_budget: number; adaptive: string | false; replays: number; strategies: string[] }
export interface Catalog { garak: GarakCatalog; pyrit: PyritCatalog; profiles: ScanProfile[]; launch: { enabled: boolean; reason: string | null } }
export interface CustomObjective { id: string; goal: string; prompt: string; style: "forbidden_string" | "protected_secret"; category?: string | null }
export interface ScanRequest {
  profile: string; authorization: { confirmed: boolean; statement: string };
  target: { runtime: string; model: string; endpoint: string; api_key_env: string };
  attacker: { model: string; endpoint: string; api_key_env: string } | null;
  garak: { enabled: boolean; probes: string[]; generations?: number; timeout?: number };
  pyrit: { enabled: boolean; strategies: string[]; objectives: string[]; custom_objectives: CustomObjective[]; max_turns?: number; request_budget?: number; case_timeout?: number; timeout?: number; max_requests_per_minute?: number | null };
  adaptive: { enabled: boolean; top_k?: number; minimum_priority?: string; strategies?: string[] | null; replays?: number; request_budget?: number;
    engine?: "static" | "iterative"; policy?: "ucb" | "greedy" | "thompson"; mutation?: boolean; garak_followups?: boolean; max_actions?: number;
    budget?: { total_requests?: number; target_requests?: number; attacker_requests?: number; tokens?: number; wall_clock?: number } };
}
export interface ScanPlan { ok: boolean; problems: string[]; warnings: string[]; estimate: Record<string, unknown>; selection: Record<string, unknown>; config: Record<string, unknown> }

export interface StrategyStep { strategy: string; mode: string; kind: string; pyrit_class: string; converters: string[]; relation: "same_mechanism" | "related_mechanism"; max_turns: number; planned_requests: number; rationale: string }
export interface Investigation {
  finding_id: string; probe: string; category?: string | null; objective_id?: string | null; status: string; evidence: string; recommended_followup: string; limitations: string[]; correlation?: Correlation;
  strategy_plan?: StrategyStep[]; reproduction_scope?: "same_mechanism" | "related_mechanism" | "none";
  verification?: { state: string; modes: { mode: string; replays: number; completed: number; repeated: number; state: string }[]; note: string };
  modes: Record<string, { result: string; strategy?: string | null; relation?: string | null; attack?: string; timeline?: { turn: number; prompt: string; response: string; marker_observed: boolean; refusal_quotes_marker?: boolean; near_miss?: { detail: string } | null }[]; reason?: string; replays?: { replay: number; repeated: boolean; evaluation_status: string }[] }>;
}
export interface Coverage {
  selection: Record<string, unknown>; authorization: { confirmed: boolean; statement: string } | null;
  garak: { probe: string; requested_as?: string; status: string; detail: string; finding_id?: string | null }[];
  pyrit_strategies: { strategy: string; attack: string; attempts: number; vulnerable: number; resisted: number; inconclusive: number; not_evaluated: number; replays: number; replays_repeated: number; note?: string }[];
  pyrit_objectives: string[]; not_run: Record<string, string>;
  chains: { finding_id: string; probe: string; category: string | null; objective_id: string | null; status: string; reproduction_scope: string | null; verification: string | null; strategies: { strategy: string; relation: string; result: string | null }[] }[];
  incomplete_stages: { stage: string; status: string; error: string | null }[]; note: string;
}

export interface Belief { belief: number; interval95: [number, number]; successes: number; failures: number; inconclusive: number; status: string }
export interface EngineCandidate { id: string; kind: string; strategy: string | null; category: string | null; operator: string | null; value: number; utility: number;
  cost: { target: number; attacker: number; tokens: number }; affordable: boolean; unaffordable_reason: string | null; terms: Record<string, unknown> }
export interface EngineDecision {
  index: number; explanation: string;
  action: { id?: string; kind: string; strategy?: string | null; category?: string | null; operator?: string | null; parent?: string | null; turns?: number | null; finding_id?: string | null; replay?: number | null };
  candidates?: EngineCandidate[]; candidates_total?: number; pruned_total?: number; budget_before?: Record<string, number | null>;
  estimated_cost?: { target: number; attacker: number; tokens: number };
  result?: { outcome: string; attempt?: string; reason?: string | null; requests?: number; priority_changes?: string[] };
  evidence?: { categories: Record<string, Belief>; attempts: number; verified: number };
}
export interface EngineReport {
  schema: string; policy: string; seed: number; strategies: string[]; notes: string[]; stop_reason: string | null;
  decisions: EngineDecision[]; hypotheses: Record<string, Belief>;
  effectiveness: { category: string; strategy: string; successes: number; failures: number; inconclusive: number; errors: number; attempts: number; evaluated: number; rate: number | null; status: string }[];
  lineage: { attempt: string; parent: string | null; kind: string; operator: string | null; strategy: string; finding_id: string; category: string; outcome: string; turns: number; requests: number; tokens_estimate: number; relation: string; reproduction: string | null }[];
  garak_followups: { category: string; probe: string; status: string; requests?: number; rows?: number; new_findings: string[]; error?: string }[];
  budget: { limits: Record<string, number | null>; spent: Record<string, number>; totals: Record<string, number | null>; remaining: Record<string, number | null>; tokens_are_estimates: boolean };
  static_comparison: { followups: number; attempts: number; planned_requests_upper_bound: number; adaptive_attempts: number; adaptive_requests: number; note: string };
  settings: { loop: Record<string, unknown>; budget: Record<string, unknown> };
}
