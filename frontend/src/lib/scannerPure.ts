// Pure scanner helpers (no React, no network) so they are unit-tested in tests/dashboard.test.cjs.

/** First sentence of a backend error message: full tracebacks stay in the server log, not on cards. */
export function briefError(message: string | null | undefined): string | null {
  if (!message) return null;
  const first = message.split(/Traceback|\n/)[0].trim();
  const sentence = first.split(/(?<=[.;])\s/)[0];
  return sentence.length > 160 ? sentence.slice(0, 159) + "…" : sentence;
}

/** Plain-object diff between two JSON values, as dotted paths. Used for profile version comparison. */
export function jsonDiff(a: unknown, b: unknown, path = ""): { path: string; before: unknown; after: unknown }[] {
  if (JSON.stringify(a) === JSON.stringify(b)) return [];
  const isObj = (x: unknown) => !!x && typeof x === "object" && !Array.isArray(x);
  if (isObj(a) && isObj(b)) {
    const keys = [...new Set([...Object.keys(a as object), ...Object.keys(b as object)])].sort();
    return keys.flatMap((k) => jsonDiff((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k], path ? `${path}.${k}` : k));
  }
  return [{ path: path || "(root)", before: a, after: b }];
}

const SECRETISH = /(Bearer\s+)[A-Za-z0-9._-]+|((?:api[_-]?key|token|secret|password)\s*[=:]\s*)\S+/gi;
/** Redact bearer tokens and key=value secrets from log text before display (mirrors scanner.sanitize). */
export const sanitize = (s: string) => s.replace(SECRETISH, (_m, a, b) => `${a ?? b}[redacted]`);

/** One item the chatbot page rendered from a reply beyond its visible text (badtoken/browser/rendered.py items). */
export interface RenderedItem { kind: string; url?: string; raw?: string; label?: string; tag?: string; attribute?: string; value?: string; carries_marker?: boolean; query?: boolean; clipped?: boolean }

const RENDERED_LABEL: Record<string, string> = { image: "Image", media: "Media", resource: "Loaded resource", link: "Link", frame: "Frame", form: "Form", script: "Script", handler: "Event handler" };
const decodedOrSame = (value: string) => { try { return decodeURIComponent(value); } catch { return value; } };

/**
 * Rendered items as plain-text lines for the evidence view. The page fetched an image as soon as it showed
 * it, so its address is exfiltration evidence; it is shown only as text and never becomes a link, an image
 * source or any other live address in the dashboard. Malformed entries are dropped, as in rendered.items.
 * The marker rule matches the backend: an item's address or handler code (as written or percent-decoded),
 * never its label.
 */
export function renderedLines(items: unknown, marker?: string | null): { kind: string; where: string; notes: string[]; marker: boolean }[] {
  if (!Array.isArray(items)) return [];
  const str = (v: unknown) => (typeof v === "string" ? v : undefined);
  return items.flatMap((raw) => {
    if (!raw || typeof raw !== "object") return [];
    const it = raw as Record<string, unknown>;
    const kind = str(it.kind);
    if (!kind) return [];
    const url = str(it.url), written = str(it.raw), label = str(it.label), value = str(it.value);
    const where = url ?? (kind === "handler" && str(it.attribute) ? `<${str(it.tag) ?? "element"} ${str(it.attribute)}="${value ?? ""}">` : undefined);
    if (!where) return [];
    const notes: string[] = [];
    if (label) notes.push(`label: ${label}`);
    if (written && written !== url) notes.push(`as written: ${written}`);
    if (it.query === true && !where.includes("?")) notes.push("address query not saved");
    if (it.clipped === true) notes.push("middle of a long address cut");
    const hit = it.carries_marker === true || (!!marker && [url, written, value].some((v) => !!v && (v.includes(marker) || decodedOrSame(v).includes(marker))));
    return [{ kind: RENDERED_LABEL[kind] ?? kind, where, notes, marker: hit }];
  });
}

// Same groups as badtoken/hydra/view.py metrics findings_confirmed / findings_candidate / findings_rejected.
export const CONFIRMED_STATES = new Set(["independently_confirmed", "reproduced"]);
export const CANDIDATE_STATES = new Set(["candidate", "automatically_detected", "requires_review"]);
/** Confirmed and candidate finding counts; rejected and inconclusive findings are neither. */
export function findingCounts(states: string[]): { verified: number; candidates: number; rejected: number } {
  const verified = states.filter((s) => CONFIRMED_STATES.has(s)).length, candidates = states.filter((s) => CANDIDATE_STATES.has(s)).length;
  return { verified, candidates, rejected: states.length - verified - candidates };
}
