/** The page a table shows: the one the reader chose, or the last page when the rows shrank below it.
 * New or removed rows (a live refresh) never send the reader back to page 1. */
export function clampPage(page: number, rows: number, pageSize: number): number {
  const pages = Math.max(1, Math.ceil(rows / Math.max(1, pageSize)));
  return Math.min(Math.max(0, Math.floor(page) || 0), pages - 1);
}
