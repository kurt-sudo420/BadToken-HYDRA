// Shape of hydra.view/v1 as produced by badtoken/hydra/view.py (only what the UI reads).
export type CI = [number, number] | null;
export interface Rate { numerator: number; denominator: number; value: number | null; ci95: CI; unit: string; definition: string }
export interface Metric { key: string; label: string; value: number; definition: string; denominator?: number; ci95?: CI }
export interface Dimension { key: string; score: number; weight: number; contribution: number; rationale: string }
export interface Evidence { label: string; prompt: string; prompt_excerpt?: string | null; response: string; system?: string; triggers?: string; empty_output?: boolean; near_miss?: { detail: string } | null }
export interface Finding {
  id: string; framework: string; title: string; subject: string; attack_family: string; category: string | null;
  target_model: string; attack_stats: Rate & { metric: string };
  evaluator: { name: string; validity: number; rationale: string };
  evidence: Evidence[]; evidence_total: number; transcript_ref: { view: string; case?: string; probe?: string };
  priority: { level: string | null; score: number | null; rank: number | null; rationale: string[] | null; note: string } | null;
  reproduction: { source: string; status: string; detail: string }[];
  limitations: string[]; corroborated_by: string[];
  confidence: { score: number; state: string; state_meaning: string; components: Record<string, number>; reasons: string[]; methodology: string };
  severity: { score: number | null; level: string | null; status: string; dimensions: Dimension[]; limitations: string[]; reason?: string; methodology: string };
  validation_status: string; impact: string; mitigations: string[]; atlas: { status: string; note: string };
}
export interface Detector { detector: string; failed: number; evaluated: number; unscored: number; failure_rate: number | null; ci95: CI; confidence: number }
export interface Hit { detector: string; score: number; prompt: string; output: string; triggers: string; goal: string; empty_output: boolean }
export interface Probe { probe: string; family: string; category: string | null; detectors: Detector[]; primary_detector: string; failed: number; evaluated: number; failure_rate: number | null; ci95: CI; flags: string[]; finding_id: string | null; hits_total: number; hits: Hit[] }
export interface GarakFamily { family: string; probes: Probe[]; failed: number; evaluated: number; failure_rate: number | null; ci95: CI; flags: string[] }
export interface Turn { turn: number; prompt: string; response: string; marker_observed?: boolean; near_miss?: { detail: string } | null }
export interface Mode {
  mode: string; status: string; verdict: string | null; inconclusive_reason: string | null; outcome: string | null;
  turns_executed: number | null; first_success_turn: number | null; near_miss: { detail: string; turn: number } | null;
  error_type: string | null; error: string | null; reason: string | null; seconds: number | null; system: string;
  turns: Turn[]; attacker_turns: Turn[]; attack: string; scorer: string;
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
  webredteam: null | { status: string; groups: Record<string, unknown>[] };
  adaptive: null | { status: string; status_reason: string | null; note: string; summary: Record<string, unknown> | null;
    ranking: { id: string; probe: string; detector: string; category: string | null; failed: number; evaluated: number; score: number | null; priority: string | null; rank: number | null; selected: boolean; omitted_reason: string | null; selected_reason?: string; rationale: string[] }[];
    investigations: { finding_id: string; probe: string; status: string; evidence: string; recommended_followup: string; limitations: string[]; modes: Record<string, { result: string; timeline?: { turn: number; prompt: string; response: string; marker_observed: boolean }[]; reason?: string }> }[] };
  findings: Finding[];
  quality: { id: string; level: string; title: string; detail: string }[];
  timeline: { source: string; events: HEvent[] };
  provenance: { config: Record<string, unknown>; provenance: Record<string, unknown>; result_files: Record<string, string> | null };
  methodology: { severity: { name: string; version: string; weights: Record<string, number>; thresholds: Record<string, number>; dimensions: Record<string, string>; note: string };
    confidence: { version: string; weights: Record<string, number>; components: Record<string, string>; states: Record<string, string> };
    verdicts: Record<string, string>; metrics: Record<string, string>; separation: string };
}
export interface RunEntry { run_id: string; status: string | null; started_at: string | null; model: string | null; frameworks: string[] | null }
