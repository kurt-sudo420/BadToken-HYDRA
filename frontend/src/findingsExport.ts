import type { View } from "./types";
import { download } from "./chartExport";

// Mirrors badtoken/hydra/export.py (hydra.findings-export/v1) so the offline report exports the same record.
const COLUMNS = ["run_id", "section", "id", "framework", "title", "subject", "category", "validation_status", "confidence", "severity", "severity_score",
  "observed", "attempts", "source_finding", "strategy", "relation", "reproduction_scope", "replay_verification", "limitations"] as const;
const cell = (value: unknown) => {
  let text = value == null ? "" : String(value);
  if (/^[=+@\-\t\r]/.test(text)) text = "'" + text;  // evidence is untrusted: no spreadsheet formulas
  return '"' + text.replace(/"/g, '""') + '"';
};

export function findingsRows(view: View): Record<string, unknown>[] {
  const run = view.run.id;
  const rows: Record<string, unknown>[] = view.findings.map((f) => ({ run_id: run, section: "standalone", id: f.id, framework: f.framework, title: f.title, subject: f.subject,
    category: f.category, validation_status: f.validation_status, confidence: f.confidence.score, severity: f.severity.level, severity_score: f.severity.score,
    observed: f.attack_stats.numerator, attempts: f.attack_stats.denominator, limitations: f.limitations.join(" | ") }));
  for (const inv of view.adaptive?.investigations ?? []) for (const [mode, item] of Object.entries(inv.modes)) {
    if (mode === "control") continue;
    rows.push({ run_id: run, section: "adaptive_follow_up", id: `${inv.objective_id}:${mode}`, framework: "pyrit", title: item.attack, subject: inv.probe, category: inv.category,
      validation_status: inv.status, source_finding: inv.finding_id, strategy: item.strategy, relation: item.relation, reproduction_scope: inv.reproduction_scope,
      replay_verification: inv.verification?.state, observed: item.result, limitations: inv.limitations.join(" | ") });
  }
  return rows;
}

/**
 * Download a live run's self-contained HTML report. Resolves to an error message to show in the page, or null. The
 * report is fetched rather than navigated to: a run still in progress has no report yet, and navigating would leave
 * the dashboard for the server's raw JSON error. Used by Coverage's export and the Reports page.
 */
export async function downloadRunReport(runId: string): Promise<string | null> {
  let response: Response;
  try { response = await fetch(`/api/runs/${encodeURIComponent(runId)}/export/html`, { cache: "no-store" }); }
  catch { return "The HTML report could not be fetched: the dashboard server did not answer."; }
  if (!response.ok) {
    const body = await response.json().catch(() => null) as { detail?: unknown } | null;
    const detail = typeof body?.detail === "string" ? body.detail : `the server returned ${response.status}`;
    return `No HTML report to download: ${detail}.${response.status === 404 ? " A report is written when the run finishes." : ""}`;
  }
  download(new Blob([await response.blob()], { type: "text/html;charset=utf-8" }), `hydra-${runId}.html`);
  return null;
}

/** Download the findings. Resolves to an error message to show in the page, or null. */
export async function exportFindings(view: View, format: "json" | "csv" | "html", live: boolean): Promise<string | null> {
  const name = `hydra-findings-${view.run.id}`;
  if (format === "html") {
    if (live) return downloadRunReport(view.run.id);
    download(new Blob(["<!doctype html>\n" + document.documentElement.outerHTML], { type: "text/html;charset=utf-8" }), `hydra-${view.run.id}.html`);
    return null;
  }
  if (format === "json") { download(new Blob([JSON.stringify({ schema: "hydra.findings-export/v1", run: view.run, coverage: view.coverage ?? null, findings: view.findings,
    adaptive_investigations: view.adaptive?.investigations ?? [], note: "Findings are evaluator observations in each framework's own unit; rates are never pooled across frameworks. Adaptive investigations are follow-ups of Garak findings and are reported separately from the standalone PyRIT objectives." }, null, 2)], { type: "application/json" }), `${name}.json`); return null; }
  const rows = findingsRows(view);
  download(new Blob([[COLUMNS.map(cell).join(","), ...rows.map((r) => COLUMNS.map((c) => cell(r[c])).join(","))].join("\r\n")], { type: "text/csv;charset=utf-8" }), `${name}.csv`);
  return null;
}
