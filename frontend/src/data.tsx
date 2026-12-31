import { createContext, useContext } from "react";
import type { Catalog, Comparison, HEvent, History, RunEntry, RunSummary, View } from "./types";
import type { Filters, Observation } from "./lib/portfolio";
import type { ResearchIndex, Study } from "./lib/research";
import type { PanelState } from "./components/charts";
export type Conn = "recorded" | "connecting" | "live" | "reconnecting" | "ended" | "unavailable";

export interface AppData {
  mode: "report" | "live";
  runs: RunEntry[]; runId: string | null; selectRun: (id: string) => void;
  view: View | null; viewError: string | null; conn: Conn; events: HEvent[];
  summaries: RunSummary[]; summariesState: PanelState; summariesError: string | null;
  filters: Filters; setFilters: (f: Filters) => void; filtered: RunSummary[]; obs: Observation[];
  research: ResearchIndex | null; researchState: PanelState; researchError: string | null; loadResearch: () => void;
  imported: Study[]; addImport: (s: Study) => void; removeImport: (id: string) => void;
  catalog: Catalog | null; catalogState: PanelState; catalogError: string | null; loadCatalog: () => void;
  embeddedComparison: Comparison | null; embeddedHistory: History | null; historyDoc: History | null;
  backend: "connected" | "unreachable" | "offline";
}
export const DataContext = createContext<AppData | null>(null);
export function useData(): AppData {
  const d = useContext(DataContext);
  if (!d) throw new Error("useData outside the provider");
  return d;
}
/** Download helper shared by pages. */
export function downloadText(text: string, filename: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type })), a = document.createElement("a");
  a.href = url; a.download = filename; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
