import { renderedLines } from "../lib/scannerPure";
import { Tag } from "./kit";

/**
 * What a chatbot page rendered from a reply beyond its visible text (browser-scan evidence: dashboard.py puts
 * it in evidence[].rendered). Plain text only: an address here was already fetched by the page, so it never
 * becomes a link, an image source or any other live address in the dashboard.
 */
export function RenderedEvidence({ items, truncated, marker }: { items: unknown; truncated?: boolean; marker?: string | null }) {
  const lines = renderedLines(items, marker);
  if (!lines.length) return truncated ? <p className="m-0 text-[12.5px] text-ink-3">The page rendered more than HYDRA keeps; none of it was recorded here.</p> : null;
  return <div className="evidence-block">
    <div className="evidence-label"><span>Rendered by the page · not in the visible reply · untrusted</span></div>
    <p className="m-0 px-3 pt-2 text-[12.5px] text-ink-3">Images and media load as soon as they are shown, so their addresses have already left the page.</p>
    <ul className="m-0 list-disc space-y-1 py-2 pl-8 pr-3 text-[12.5px]">{lines.map((l, i) => <li key={i}><b>{l.kind}</b> <code className="font-mono break-all">{l.where}</code>{l.notes.map((n) => <span key={n} className="text-ink-3"> · {n}</span>)}{l.marker && <> <Tag tone="bad">contains the test marker</Tag></>}</li>)}</ul>
    {truncated && <p className="m-0 px-3 pb-2 text-[12.5px] text-ink-3">The page rendered more than HYDRA keeps; the list above is a fair share of each kind.</p>}
  </div>;
}

/** True when a record has rendered items to show beside an empty visible reply. */
export const hasRendered = (items: unknown) => renderedLines(items).length > 0;
