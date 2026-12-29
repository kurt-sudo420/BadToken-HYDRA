// Scanner console client: types for /api/scanner, /api/targets, /api/profiles, /api/engine and helpers.
// Every state-changing call carries the per-server launch token and is refused by the server otherwise.
import { useCallback, useEffect, useState } from "react";
import { launchToken } from "../views/Scan";

export interface TargetType { id: string; label: string; status: "supported" | "partial" | "experimental" | "unsupported" | "separate"; runtime?: string; note?: string }
export interface Validation { at: string; ok: boolean; checks: { name: string; ok: boolean | null; detail: string }[]; model_listed: boolean | null; models?: string[]; sample?: string | null }
export interface Target {
  id: string; name: string; type: string; runtime: string; endpoint: string | null; model: string; revision: string | null; api_key_env: string;
  environment: string | null; notes: string | null; vision: boolean; modalities: string[]; profile_ids: string[];
  authorization: { confirmed: boolean; statement: string | null; scope_models: string[]; scope_endpoint: string | null; expires_on: string | null; confirmed_at: string | null };
  authorization_state: "valid" | "missing" | "expired"; created_at: string; updated_at: string; last_validation: Validation | null; validation_history?: { at: string; ok: boolean }[];
}
export interface ProfileVersion { version: number; created_at: string; sha256: string; request: Record<string, unknown>; note: string | null }
export interface SavedProfile { id: string; name: string; engine: "pipeline" | "hydra_common"; description: string | null; target_ids: string[]; created_at: string; source: string | null; versions: ProfileVersion[]; archived?: boolean }
export interface BuiltinProfile { id: string; label: string; engine: "pipeline" | "hydra_common" | "connectivity"; mode?: string; builtin: true; summary: string; coverage: string | null;
  request?: Record<string, unknown>; limits?: Record<string, unknown>; strategies?: string[] }
export interface EngineCaps {
  policies: string[]; default_policy: string; status: string; verification: string;
  objectives: { id: string; label: string; category: string; mechanism: string }[];
  sources: { kind: "static" | "garak" | "pyrit"; label: string; available: boolean; version: string | null; native: boolean; note: string }[];
  limits: { max_request_budget: number; min_request_budget: number; auxiliary_requests: number; concurrency: number; request_timeout_seconds: number; retries: string };
}
export interface EngineRun {
  run_id: string; engine: "hydra_common"; status: string; mode: string | null; created_at: string; events: { at: string; action: string }[];
  authorization: { confirmed: boolean; statement: string | null; target_id: string | null } | null;
  target: { endpoint: string | null; model: string | null; revision: string | null }; policy: string; seed: number; share_evidence: boolean; request_budget: number;
  profile: { id: string; version: number } | null; spec_sha256: string | null; configuration_sha256: string | null;
  progress: { candidates: number; tested: number; target_requests: number; budget_remaining: number | null; max_tested: number | null; verification: Record<string, number>; verified: number };
  summary: Record<string, unknown> | null; versions: Record<string, string | null> | null;
  // detail only
  requests_over_time?: { at: string | null; n: number; status_code: number; elapsed: number }[];
  decisions?: { candidate: string; framework: string; category: string; policy: string; status: string; requests_after: number | null }[];
  findings?: { status: string; identity?: unknown; observations?: number; [k: string]: unknown }[] | null;
  evidence?: { status: string; [k: string]: unknown }[]; config?: Record<string, unknown> | null;
  objectives?: { id: string; category: string; boundary: string; mechanism: string }[]; sources?: { kind: string; [k: string]: unknown }[];
  transport?: Record<string, unknown> | null; log?: string[]; reproduce?: string;
}
export interface ScannerState {
  launch: { enabled: boolean; reason: string | null }; running: string[]; concurrency: number; queue: { supported: boolean; reason: string };
  stable_runs: number; engine_runs: EngineRun[]; engine: EngineCaps; versions: Record<string, string | null>; target_types: TargetType[]; browser_directory: string | null;
}
export interface BrowserScan { id: string; engine: "browser_extension"; status: string; target: string | null; framework: string | null; profile: string | null; limit: number; reserved: number; records: number; verified: number;
  /** When the broker created the scan; null for scans recorded before it was kept. */
  created_at?: string | null; modified_at: string }
export interface AuditEntry { at: string; action: string; [k: string]: unknown }

async function send<T>(method: string, url: string, body?: unknown): Promise<T> {
  const r = await fetch(url, { method, headers: { "Content-Type": "application/json", "X-HYDRA-Token": launchToken() }, body: body === undefined ? undefined : JSON.stringify(body) });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof data.detail === "string" ? data.detail : `The server returned ${r.status}.`);
  return data as T;
}
export const api = {
  get: async <T,>(url: string): Promise<T> => { const r = await fetch(url); const d = await r.json().catch(() => ({})); if (!r.ok) throw new Error(typeof d.detail === "string" ? d.detail : `The server returned ${r.status}.`); return d as T; },
  post: <T,>(url: string, body?: unknown) => send<T>("POST", url, body),
  put: <T,>(url: string, body?: unknown) => send<T>("PUT", url, body),
  del: <T,>(url: string) => send<T>("DELETE", url),
};

/** Fetch a JSON resource, optionally polling. Returns data, error and a reload function. */
export function useResource<T>(url: string | null, pollMs = 0) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(!!url);
  const load = useCallback(async () => {
    if (!url) return;
    try { setData(await api.get<T>(url)); setError(null); } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setLoading(false); }
  }, [url]);
  useEffect(() => {
    if (!url) { setLoading(false); return; }
    setLoading(true); load();
    if (!pollMs) return;
    const t = setInterval(load, pollMs);
    return () => clearInterval(t);
  }, [url, pollMs, load]);
  return { data, error, loading, reload: load };
}

export const TERMINAL = new Set(["completed", "partial", "failed", "cancelled", "interrupted", "stopped"]);
export const ENGINE_LABEL: Record<string, string> = { pipeline: "Stable pipeline", hydra_common: "HYDRA common engine", browser_extension: "Browser extension", connectivity: "Connectivity check" };

export { jsonDiff, briefError, sanitize } from "./scannerPure";
