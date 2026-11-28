// Interface preferences only (theme, density, navigation layout, table size). Never targets,
// endpoints, keys or evidence: those must not reach browser storage.
import { useEffect, useState } from "react";

export interface Prefs { theme: "dark" | "light"; density: "compact" | "comfortable"; sidebar: "full" | "compact"; closedGroups: string[]; pageSize: number; landing: string; reducedMotion: boolean }
export const DEFAULT_PREFS: Prefs = { theme: "dark", density: "compact", sidebar: "full", closedGroups: [], pageSize: 25, landing: "overview", reducedMotion: false };
const KEY = "hydra.ui.v1";
const ALLOWED = new Set(Object.keys(DEFAULT_PREFS));

function read(): Prefs {
  try {
    const raw = JSON.parse(localStorage.getItem(KEY) ?? "{}");
    const clean = Object.fromEntries(Object.entries(raw).filter(([k]) => ALLOWED.has(k)));
    return { ...DEFAULT_PREFS, ...clean };
  } catch { return { ...DEFAULT_PREFS }; }
}
let current: Prefs = typeof localStorage === "undefined" ? { ...DEFAULT_PREFS } : read();
const listeners = new Set<(p: Prefs) => void>();
export function setPrefs(patch: Partial<Prefs>) {
  current = { ...current, ...patch };
  try { localStorage.setItem(KEY, JSON.stringify(current)); } catch { /* offline report on file:// may deny storage */ }
  listeners.forEach((l) => l(current));
}
export function usePrefs(): Prefs {
  const [p, setP] = useState(current);
  useEffect(() => { listeners.add(setP); return () => { listeners.delete(setP); }; }, []);
  return p;
}
