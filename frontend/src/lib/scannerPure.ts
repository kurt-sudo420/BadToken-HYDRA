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
