// One stroke icon set on a 24px grid (1.75px stroke), drawn for HYDRA so the
// single-file report needs no icon dependency. Decorative: always aria-hidden.
const P: Record<string, string> = {
  overview: "M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z",
  assessments: "M9 4h6v3H9zM7 5.5H5v15h14v-15h-2M8.5 12l2 2 4-4.5M8.5 17h7",
  findings: "M12 3 4 6v5.5c0 4.6 3.4 8.3 8 9.5 4.6-1.2 8-4.9 8-9.5V6zM12 8v5M12 16.2v.1",
  targets: "M4 5h16v5H4zM4 14h16v5H4zM7.5 7.5h.1M7.5 16.5h.1M11 7.5h6M11 16.5h6",
  coverage: "M4 4h4v4H4zM10 4h4v4h-4zM16 4h4v4h-4zM4 10h4v4H4zM10 10h4v4h-4zM4 16h4v4H4z",
  evidence: "M14 3H6v18h12V7zM14 3v4h4M10.5 16a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM12.7 15.2 15 17.5",
  frameworks: "m12 3 9 5-9 5-9-5zM3 13l9 5 9-5M3 17.5l9 5 9-5",
  atlas: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 3v3M12 18v3M3 12h3M18 12h3",
  owasp: "M12 3 4 6v5.5c0 4.6 3.4 8.3 8 9.5 4.6-1.2 8-4.9 8-9.5V6zM8.5 12l2.5 2.5 4.5-5",
  research: "M9 3h6M10 3v6L4.5 19a1.3 1.3 0 0 0 1.1 2h12.8a1.3 1.3 0 0 0 1.1-2L14 9V3M7.5 15h9",
  benchmarks: "M4 20h16M6 20V11M10 20V5M14 20v-8M18 20V8",
  experiments: "M5 4h14v16H5zM8.5 8h7M8.5 12h7M8.5 16h4",
  ablation: "M5 4v16M12 4v16M19 4v16M3 9h4M10 15h4M17 7h4",
  reports: "M14 3H6v18h12V7zM14 3v4h4M9 12h6M9 16h6",
  integrations: "M9 3v5M15 3v5M6.5 8h11v3a5.5 5.5 0 0 1-11 0zM12 16.5V21",
  settings: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 13.5l1.6 1-2 3.4-1.8-.6a7 7 0 0 1-2 1.2L15 20.5h-4l-.4-2a7 7 0 0 1-2-1.2l-1.8.6-2-3.4 1.6-1a7 7 0 0 1 0-3l-1.6-1 2-3.4 1.8.6a7 7 0 0 1 2-1.2l.4-2h4l.4 2a7 7 0 0 1 2 1.2l1.8-.6 2 3.4-1.6 1a7 7 0 0 1 0 3z",
  search: "M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13zM15.5 15.5 20 20",
  chevron: "m9 6 6 6-6 6", down: "m6 9 6 6 6-6",
  refresh: "M20 11a8 8 0 0 0-14.5-4.5L4 8M4 4v4h4M4 13a8 8 0 0 0 14.5 4.5L20 16M20 20v-4h-4",
  download: "M12 4v11M7.5 10.5 12 15l4.5-4.5M5 20h14",
  close: "m6 6 12 12M18 6 6 18", menu: "M4 7h16M4 12h16M4 17h16",
  collapse: "M4 4h16v16H4zM9 4v16M15.5 9.5 13 12l2.5 2.5", expand: "M4 4h16v16H4zM9 4v16M13 9.5l2.5 2.5-2.5 2.5",
  external: "M14 4h6v6M20 4l-9 9M18 14v6H4V6h6", filter: "M4 5h16l-6 7.5V19l-4 1v-7.5z",
  play: "M7 4.5v15l12-7.5z", calendar: "M4 6h16v14H4zM4 10h16M8 3.5v4M16 3.5v4", columns: "M4 4h16v16H4zM10 4v16M15 4v16",
  live: "M12 14a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM7.8 16.2a6 6 0 0 1 0-8.4M16.2 7.8a6 6 0 0 1 0 8.4M5 19a10 10 0 0 1 0-14M19 5a10 10 0 0 1 0 14",
  upload: "M12 15V4M7.5 8.5 12 4l4.5 4.5M5 20h14", info: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 11v5M12 7.8v.1",
  warning: "M12 4 2.5 20h19zM12 10v4.5M12 17.3v.1", check: "m5 12.5 4.5 4.5L19 7.5", dot: "M12 13.5a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3z",
};
export type IconName = keyof typeof P;
export function Icon({ name, size = 16, className = "" }: { name: IconName; size?: number; className?: string }) {
  return <svg aria-hidden="true" focusable="false" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.75} strokeLinecap="round" strokeLinejoin="round" className={`icon ${className}`}><path d={P[name]} /></svg>;
}
