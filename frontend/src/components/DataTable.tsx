// Generic data table: sortable headers (aria-sort), configurable columns, pagination,
// optional row selection and keyboard-activatable rows. Wide tables scroll inside their
// own container so the application never overflows horizontally.
import { ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { Icon } from "./Icon";
import { usePrefs } from "../lib/prefs";
import { clampPage } from "../lib/table";

export interface Column<T> {
  key: string; label: string; render: (row: T) => ReactNode; sort?: (row: T) => string | number | null;
  align?: "left" | "right"; width?: string; hidden?: boolean; required?: boolean; title?: string;
}
export function DataTable<T>({ rows, columns, rowKey, onRowClick, pageSize: pageSizeProp, initialSort, selectable = false, selected, onSelect, empty = "No rows match the current filters.", label, toolbar, activeKey, resetKey }:
  { rows: T[]; columns: Column<T>[]; rowKey: (row: T) => string; onRowClick?: (row: T) => void; pageSize?: number; initialSort?: { key: string; dir: "asc" | "desc" };
    selectable?: boolean; selected?: Set<string>; onSelect?: (next: Set<string>) => void; empty?: ReactNode; label: string; toolbar?: ReactNode; activeKey?: string | null;
    /** Changes when the caller's filters change: the table then starts again at page 1. */
    resetKey?: string }) {
  const prefs = usePrefs();
  const pageSize = pageSizeProp ?? prefs.pageSize;
  const [sort, setSort] = useState(initialSort ?? null);
  const [chosenPage, setPage] = useState(0);
  const [visible, setVisible] = useState(() => new Set(columns.filter((c) => !c.hidden).map((c) => c.key)));
  const [chooser, setChooser] = useState(false);
  const chooserRef = useRef<HTMLDivElement>(null);
  // A new sort or filter starts at page 1; rows that only arrive or leave keep the reader's page (clamped below).
  useEffect(() => setPage(0), [sort?.key, sort?.dir, resetKey]);
  useEffect(() => {
    if (!chooser) return;
    const close = (e: MouseEvent) => { if (!chooserRef.current?.contains(e.target as Node)) setChooser(false); };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [chooser]);
  const sorted = useMemo(() => {
    const col = columns.find((c) => c.key === sort?.key);
    if (!col?.sort || !sort) return rows;
    const dir = sort.dir === "asc" ? 1 : -1;
    return [...rows].sort((a, b) => {
      const x = col.sort!(a), y = col.sort!(b);
      if (x == null && y == null) return 0;
      if (x == null) return 1;
      if (y == null) return -1;
      return (x < y ? -1 : x > y ? 1 : 0) * dir;
    });
  }, [rows, columns, sort]);
  const pages = Math.max(1, Math.ceil(sorted.length / pageSize));
  const page = clampPage(chosenPage, sorted.length, pageSize);
  const shown = sorted.slice(page * pageSize, (page + 1) * pageSize);
  const cols = columns.filter((c) => visible.has(c.key));
  const allOnPage = selectable && shown.length > 0 && shown.every((r) => selected?.has(rowKey(r)));
  const toggle = (key: string) => { const next = new Set(selected); next.has(key) ? next.delete(key) : next.add(key); onSelect?.(next); };
  return (
    <div className="dt-wrap">
      <div className="dt-toolbar">
        <span className="dt-count num">{sorted.length.toLocaleString()} {sorted.length === 1 ? "row" : "rows"}{selectable && selected?.size ? ` · ${selected.size} selected` : ""}</span>
        <div className="flex flex-wrap items-center gap-2">{toolbar}
          <div className="relative" ref={chooserRef}>
            <button type="button" className="tool-btn" aria-expanded={chooser} aria-haspopup="true" onClick={() => setChooser(!chooser)}><Icon name="columns" size={14} /> Columns</button>
            {chooser && <div className="popover" role="group" aria-label="Visible columns">{columns.map((c) => <label key={c.key} className="popover-item">
              <input type="checkbox" checked={visible.has(c.key)} disabled={c.required} onChange={() => { const next = new Set(visible); next.has(c.key) ? next.delete(c.key) : next.add(c.key); setVisible(next); }} />{c.label}</label>)}</div>}
          </div>
        </div>
      </div>
      <div className="table-scroll" role="region" aria-label={label} tabIndex={0}>
        <table className="dt dt-nowrap">
          <thead><tr>
            {selectable && <th className="w-8"><input type="checkbox" aria-label="Select all rows on this page" checked={allOnPage} onChange={() => { const next = new Set(selected); shown.forEach((r) => allOnPage ? next.delete(rowKey(r)) : next.add(rowKey(r))); onSelect?.(next); }} /></th>}
            {cols.map((c) => {
              const active = sort?.key === c.key;
              return <th key={c.key} scope="col" style={{ width: c.width }} className={c.align === "right" ? "text-right" : ""} aria-sort={active ? (sort!.dir === "asc" ? "ascending" : "descending") : undefined} title={c.title}>
                {c.sort ? <button type="button" className="th-sort" onClick={() => setSort(active && sort!.dir === "desc" ? { key: c.key, dir: "asc" } : { key: c.key, dir: "desc" })}>{c.label}<span aria-hidden className={`sort-ind ${active ? "on" : ""}`}>{active ? (sort!.dir === "asc" ? "↑" : "↓") : "↕"}</span></button> : c.label}
              </th>;
            })}
          </tr></thead>
          <tbody>
            {shown.length === 0 && <tr><td colSpan={cols.length + (selectable ? 1 : 0)} className="dt-empty">{empty}</td></tr>}
            {shown.map((r) => {
              const key = rowKey(r);
              return <tr key={key} className={`${onRowClick ? "clickable" : ""} ${activeKey === key ? "is-active" : ""}`} onClick={onRowClick ? () => onRowClick(r) : undefined}
                tabIndex={onRowClick ? 0 : undefined} onKeyDown={onRowClick ? (e) => { if (e.target !== e.currentTarget) return; /* a checkbox, link or button in the row handles its own keys */ if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onRowClick(r); } } : undefined}>
                {selectable && <td onClick={(e) => e.stopPropagation()}><input type="checkbox" aria-label={`Select ${key}`} checked={!!selected?.has(key)} onChange={() => toggle(key)} /></td>}
                {cols.map((c) => <td key={c.key} className={c.align === "right" ? "num text-right" : ""}>{c.render(r)}</td>)}
              </tr>;
            })}
          </tbody>
        </table>
      </div>
      {pages > 1 && <nav className="dt-pager" aria-label={`${label} pages`}>
        <button type="button" className="tool-btn" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button>
        <span className="num">Page {page + 1} of {pages}</span>
        <button type="button" className="tool-btn" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Next</button>
      </nav>}
    </div>
  );
}
