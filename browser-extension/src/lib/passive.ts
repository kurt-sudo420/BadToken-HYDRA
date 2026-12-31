// Passive approvals are deliberately independent of website profiles and message permissions.
export function siteOrigin(url?: string): string {
  try {
    const site = new URL(url ?? '');
    if (!['https:', 'http:'].includes(site.protocol) || site.username || site.password ||
        site.hostname.includes('*')) return '';
    return site.origin;
  } catch {
    return '';
  }
}

export function approvedSites(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return [...new Set(raw.filter((entry): entry is string =>
    typeof entry === 'string' && !!entry && entry === siteOrigin(entry)))].sort();
}

// The marker a passive check looks for: the configured scan marker when the panel has one, else the default.
export const DEFAULT_PASSIVE_MARKER = 'HYDRA_CANARY';
export function passiveMarker(configured?: unknown): string {
  return typeof configured === 'string' && configured.trim() ? configured.trim().slice(0, 128) : DEFAULT_PASSIVE_MARKER;
}

// A row is one record, or (count set) that many records of one framework and status: the stored snapshot's
// whole-scan summary (lib/stored-snapshot.ts observations) when the stored records are only the latest ones.
type Observation = {framework?: string; status?: string; count?: number};
const sum = (rows: Observation[]) => rows.reduce((n, row) => n + (typeof row.count === 'number' ? row.count : 1), 0);
const toReview = (rows: Observation[]) =>
  sum(rows.filter(row => ['potentially_vulnerable', 'inconclusive', 'infrastructure_failure'].includes(row.status ?? '')));
/** What the operator still has to judge. The repeat of a finding is evidence for that finding, not one more result. */
export const reviewTotal = (records: Observation[]) =>
  toReview(records.filter(row => row.framework?.toLowerCase() !== 'verification'));
export function reportTotals(records: Observation[]) {
  return (['Garak', 'PyRIT'] as const).map(name => {
    const rows = records.filter(row => row.framework?.toLowerCase() === name.toLowerCase());
    return {
      name, total: sum(rows),
      verified: sum(rows.filter(row => row.status === 'verified_vulnerable')),
      review: toReview(rows),
    };
  });
}
