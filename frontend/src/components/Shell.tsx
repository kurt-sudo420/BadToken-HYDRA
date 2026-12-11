import { ReactNode, useEffect, useRef, useState } from "react";
import { Icon, IconName } from "./Icon";
import { HydraMark } from "./Instrument";
import { DateRange, MultiSelect } from "./kit";
import { setPrefs, usePrefs } from "../lib/prefs";
import { activeFilterCount, EMPTY_FILTERS, Filters } from "../lib/portfolio";

export interface NavItem { key: string; label: string; icon: IconName; count?: number | null }
export const NAV: { group: string; items: NavItem[] }[] = [
  { group: "Operations", items: [{ key: "overview", label: "Overview", icon: "overview" }, { key: "assessments", label: "Assessments", icon: "assessments" }, { key: "findings", label: "Findings", icon: "findings" }, { key: "targets", label: "Targets", icon: "targets" }, { key: "coverage", label: "Coverage", icon: "coverage" }] },
  { group: "Scanner", items: [{ key: "scanner", label: "Scanner Overview", icon: "live" }, { key: "scan-new", label: "New Scan", icon: "play" }, { key: "scans-active", label: "Active Scans", icon: "refresh" }, { key: "scan-history", label: "Scan History", icon: "calendar" }, { key: "browser-scanner", label: "Browser Scanner", icon: "live" }, { key: "scan-profiles", label: "Scan Profiles", icon: "ablation" }, { key: "probe-library", label: "Probe Library", icon: "experiments" }, { key: "scan-targets", label: "Target Configuration", icon: "targets" }] },
  { group: "Intelligence", items: [{ key: "evidence", label: "Evidence Explorer", icon: "evidence" }, { key: "frameworks", label: "Framework Analytics", icon: "frameworks" }, { key: "atlas", label: "MITRE ATLAS", icon: "atlas" }, { key: "owasp", label: "OWASP GenAI", icon: "owasp" }] },
  { group: "Research", items: [{ key: "research", label: "Research Dashboard", icon: "research" }, { key: "benchmarks", label: "Benchmark Comparisons", icon: "benchmarks" }, { key: "experiments", label: "Experimental Results", icon: "experiments" }, { key: "ablation", label: "Ablation Studies", icon: "ablation" }] },
  { group: "Management", items: [{ key: "reports", label: "Reports", icon: "reports" }, { key: "integrations", label: "Integrations", icon: "integrations" }, { key: "settings", label: "Settings", icon: "settings" }] },
];
export const navLabel = (key: string) => NAV.flatMap((g) => g.items).find((i) => i.key === key)?.label;

export interface Status { mode: "report" | "live"; backend: "connected" | "unreachable" | "offline"; stream: string; runId: string | null; version: string }

export function Sidebar({ section, counts, status, mobileOpen, onClose }: { section: string; counts: Record<string, number | null | undefined>; status: Status; mobileOpen: boolean; onClose: () => void }) {
  const prefs = usePrefs();
  const compact = prefs.sidebar === "compact";
  const toggleGroup = (g: string) => setPrefs({ closedGroups: prefs.closedGroups.includes(g) ? prefs.closedGroups.filter((x) => x !== g) : [...prefs.closedGroups, g] });
  const backend = status.mode === "report" ? ["Offline report", "muted"] : status.backend === "connected" ? ["Backend connected", "good"] : ["Backend unreachable", "bad"];
  return <>
    {mobileOpen && <div className="nav-scrim" onClick={onClose} aria-hidden />}
    <nav className={`side ${compact ? "is-compact" : ""} ${mobileOpen ? "is-open" : ""}`} aria-label="Primary">
      <div className="side-brand">
        <a href="#/overview" className="brand-link" aria-label="BadToken HYDRA overview"><HydraMark /><span className="brand-words"><strong>HYDRA</strong><span>AI security assessment</span></span></a>
        <button type="button" className="icon-btn side-close" aria-label="Close navigation" onClick={onClose}><Icon name="close" /></button>
      </div>
      <div className="side-scroll">
        {NAV.map(({ group, items }) => {
          const closed = !compact && prefs.closedGroups.includes(group);
          return <div className="side-group" key={group}>
            {compact ? <div className="side-sep" aria-hidden /> : <button type="button" className="side-group-btn" aria-expanded={!closed} onClick={() => toggleGroup(group)}>{group}<Icon name="down" size={12} className={closed ? "-rotate-90" : ""} /></button>}
            {!closed && <ul>{items.map((item) => <li key={item.key}>
              <a href={`#/${item.key}`} className="side-link" aria-current={section === item.key ? "page" : undefined} title={compact ? item.label : undefined} aria-label={compact ? item.label : undefined}>
                <Icon name={item.icon} /><span className="side-label">{item.label}</span>{counts[item.key] != null && <span className="side-count num">{counts[item.key]}</span>}
              </a></li>)}</ul>}
          </div>;
        })}
      </div>
      <div className="side-foot">
        <div className="side-status" title={backend[0]}><span className={`dot dot-${backend[1]}`} aria-hidden /><span className="side-label">{backend[0]}</span></div>
        {status.mode === "live" && <div className="side-status" title={`Run event stream: ${status.stream}`}><Icon name="live" size={14} /><span className="side-label">Stream: {status.stream}</span></div>}
        <div className="side-meta side-label">HYDRA dashboard v{status.version}</div>
        <div className="side-foot-actions">
          <a href="#/settings" className="icon-btn" aria-label="Settings" title="Settings"><Icon name="settings" /></a>
          <button type="button" className="icon-btn side-compact-btn" aria-label={compact ? "Expand navigation" : "Collapse navigation"} title={compact ? "Expand navigation" : "Collapse navigation"} onClick={() => setPrefs({ sidebar: compact ? "full" : "compact" })}><Icon name={compact ? "expand" : "collapse"} /></button>
        </div>
      </div>
    </nav>
  </>;
}

export interface FilterOptions { models: string[]; frameworks: string[]; runtimes: string[] }
export function TopBar({ title, filters, setFilters, options, showFilters, onRefresh, refreshing, updatedAt, onMenu, onSearch, right, newScan }:
  { title: string; filters: Filters; setFilters: (f: Filters) => void; options: FilterOptions; showFilters: boolean; onRefresh?: () => void; refreshing?: boolean; updatedAt?: number | null; onMenu: () => void; onSearch: (q: string) => void; right?: ReactNode; newScan?: { enabled: boolean; reason: string } }) {
  const [q, setQ] = useState(filters.q);
  const searchRef = useRef<HTMLInputElement>(null);
  useEffect(() => setQ(filters.q), [filters.q]);
  useEffect(() => {
    const key = (e: KeyboardEvent) => { if (e.key === "/" && !(e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement || e.target instanceof HTMLSelectElement)) { e.preventDefault(); searchRef.current?.focus(); } };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, []);
  const n = activeFilterCount({ ...filters, q: "" });
  return <header className="topbar">
    <div className="topbar-row">
      <button type="button" className="icon-btn menu-btn" aria-label="Open navigation" onClick={onMenu}><Icon name="menu" /></button>
      <div className="topbar-title">{title}</div>
      <form role="search" className="search" onSubmit={(e) => { e.preventDefault(); onSearch(q.trim()); }}>
        <Icon name="search" size={14} />
        <input ref={searchRef} type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search findings, targets, runs" aria-label="Search findings, targets and assessments" />
        <kbd aria-hidden>/</kbd>
      </form>
      <div className="topbar-actions">
        {right}
        {newScan && (newScan.enabled ? <a className="btn-primary" href="#/scan-new"><Icon name="play" size={14} /><span className="hide-sm">New Scan</span></a>
          : <span className="btn-primary is-disabled" aria-disabled="true" title={newScan.reason}><Icon name="play" size={14} /><span className="hide-sm">New Scan</span></span>)}
        {onRefresh && <button type="button" className="tool-btn" onClick={onRefresh} disabled={refreshing} title={updatedAt ? `Last updated ${new Date(updatedAt).toLocaleTimeString()}` : undefined}><Icon name="refresh" size={14} className={refreshing ? "spin" : ""} /><span className="hide-sm">Refresh</span></button>}
      </div>
    </div>
    {showFilters && <div className="filterbar" role="group" aria-label="Global filters">
      <DateRange from={filters.from} to={filters.to} onChange={(from, to) => setFilters({ ...filters, from, to })} />
      <MultiSelect label="Target" icon="targets" options={options.models} value={filters.models} onChange={(models) => setFilters({ ...filters, models })} />
      <MultiSelect label="Framework" icon="frameworks" options={options.frameworks} value={filters.frameworks} onChange={(frameworks) => setFilters({ ...filters, frameworks })} />
      <MultiSelect label="Environment" icon="integrations" options={options.runtimes} value={filters.runtimes} onChange={(runtimes) => setFilters({ ...filters, runtimes })} />
      {filters.run && <span className="tag tag-accent">Run {filters.run.slice(0, 18)}<button type="button" aria-label="Clear run filter" onClick={() => setFilters({ ...filters, run: "" })}><Icon name="close" size={12} /></button></span>}
      {n > 0 && <button type="button" className="link-btn" onClick={() => setFilters({ ...EMPTY_FILTERS, q: filters.q })}>Reset filters ({n})</button>}
    </div>}
  </header>;
}
