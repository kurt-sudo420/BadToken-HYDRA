import { useState } from "react";
import { useData } from "../data";
import { Callout, Page, Tag } from "../components/kit";
import { api } from "../lib/scannerApi";

type Status = { label: string; tone: "good" | "bad" | "warn" | "muted" | "info" };
const S = { ok: { label: "Available", tone: "good" }, err: { label: "Error", tone: "bad" }, off: { label: "Not checked", tone: "muted" }, used: { label: "Used by recorded runs", tone: "info" }, exp: { label: "Experimental", tone: "warn" }, none: { label: "Not configured", tone: "muted" } } satisfies Record<string, Status>;

export function Integrations() {
  const d = useData();
  const live = d.mode === "live";
  const [refreshError, setRefreshError] = useState<string | null>(null), [refreshing, setRefreshing] = useState(false);
  // Re-checking asks the server to inspect the installed frameworks again; a plain reload returns its cached catalog.
  const recheck = async () => {
    setRefreshing(true); setRefreshError(null);
    try { if (c?.launch.enabled) await api.post("/api/catalog/refresh"); } catch (e) { setRefreshError(e instanceof Error ? e.message : String(e)); }
    finally { setRefreshing(false); d.loadCatalog(); }
  };
  const c = d.catalog;
  const runtimes = [...new Set(d.summaries.map((r) => r.runtime).filter(Boolean) as string[])].sort();
  const used = (fw: string) => d.summaries.filter((r) => r.frameworks?.includes(fw)).length;
  const versions = d.view?.run.versions ?? {};
  const rows: { name: string; category: string; version: string | null; status: Status; config: string; capabilities: string; validated: string; limits: string }[] = [
    { name: "Garak", category: "Evaluation framework", version: c?.garak?.version ?? versions.garak ?? null,
      status: !live ? (used("garak") ? S.used : S.off) : d.catalogState === "error" ? S.err : c?.garak?.error ? S.err : c?.garak ? S.ok : c && !c.launch.enabled ? S.off : S.off,
      config: c?.garak ? `${c.garak.probes.length} probes · ${c.garak.probes.filter((p) => p.compatible).length} compatible` : c?.garak === null ? "Catalog hidden: launching disabled" : "—",
      capabilities: "Probe catalog, detectors, hit logs, probe sets", validated: c?.garak?.generated_at ? new Date(c.garak.generated_at).toLocaleString() : "—", limits: c?.garak?.error ?? "Requests measured through output counts, not a transport cap, in the stable scanner." },
    { name: "PyRIT", category: "Evaluation framework", version: c?.pyrit?.version ?? versions.pyrit ?? null,
      status: !live ? (used("pyrit") ? S.used : S.off) : d.catalogState === "error" ? S.err : c?.pyrit ? S.ok : S.off,
      config: c?.pyrit ? `${c.pyrit.strategies.filter((s) => s.available).length} of ${c.pyrit.strategies.length} strategies available` : "—",
      capabilities: c?.pyrit ? `${c.pyrit.scorers.filter((s) => s.supported).length} scorers · ${c.pyrit.objectives.length} objectives` : "Attacks, converters, scorers", validated: "on catalog load", limits: c?.pyrit?.strategies.filter((s) => !s.available).map((s) => `${s.label}: ${s.unavailable_reason}`).slice(0, 3).join(" · ") || "—" },
    { name: "WebRedTeam", category: "Browser assessment", version: versions.webredteam ?? null, status: used("webredteam") ? S.used : S.none, config: used("webredteam") ? `${used("webredteam")} recorded runs` : "—",
      capabilities: "Verified browser outcomes by delivery surface", validated: "—", limits: "Runs through its own stage; not part of the common engine." },
    { name: "HYDRA common engine", category: "Experimental assessment engine", version: null, status: S.exp, config: "New scan → HYDRA common engine, or python -m badtoken assess SPEC --output DIR",
      capabilities: "Token-protected loopback gateway, shared request caps, independent verifier, duplicate suppression, four scheduling policies", validated: "research artifacts", limits: "Single-turn, non-streaming text-marker assessment; not used by the browser extension." },
    { name: "Scan launcher", category: "Dashboard", version: null, status: !live ? S.off : c?.launch.enabled ? S.ok : c ? { label: "Disabled", tone: "warn" } : S.off, config: c?.launch.reason ?? (c?.launch.enabled ? "Loopback bind, per-server token, same-origin checks" : "—"),
      capabilities: "Plan, start, stop, resume assessments", validated: "per request", limits: "Loopback only; remote nodes via SSH tunnel." },
    { name: "Research artifacts", category: "Evidence storage", version: d.research?.schema ?? null, status: !live ? S.off : d.research?.available ? S.ok : d.research ? S.none : d.researchState === "error" ? S.err : S.off,
      config: d.research?.available ? `${d.research.studies.length} studies · ${d.research.artifacts.length} files` : d.research?.reason ?? "Open a research page to load", capabilities: "Schema-validated results, hashes, protocol, downloads", validated: "on load", limits: "Raw-evidence archives are listed with hashes but not served." },
    ...runtimes.map((rt) => ({ name: rt, category: "Model runtime", version: null, status: S.used, config: `${d.summaries.filter((r) => r.runtime === rt).length} recorded runs`, capabilities: "Text chat completions", validated: "per run", limits: "Endpoints and keys stay in run configuration and environment variables; not shown here." })),
  ];
  return <Page title="Frameworks" description="Frameworks, runtimes and services HYDRA can use, with status read from this server's catalog or from recorded runs. A status is shown only when something actually reported it.">
    {!live && <Callout tone="info" title="Offline report">Live integration status needs the dashboard server. Versions below come from the run that produced this report.</Callout>}
    {d.catalogState === "error" && <Callout tone="bad" title="Catalog unavailable">{d.catalogError}</Callout>}
    <section className="card"><div className="table-scroll"><table className="dt">
      <thead><tr><th>Integration</th><th>Version</th><th>Status</th><th>Configuration</th><th>Capabilities</th><th>Last validation</th><th>Known limitations</th></tr></thead>
      <tbody>{rows.map((r) => <tr key={r.name}><td><b>{r.name}</b><div className="muted text-[12px]">{r.category}</div></td><td className="mono text-[12px]">{r.version ?? "—"}</td>
        <td><Tag tone={r.status.tone}>{r.status.label}</Tag></td><td className="text-[12.5px]">{r.config}</td><td className="text-[12.5px] muted">{r.capabilities}</td><td className="text-[12.5px]">{r.validated}</td><td className="text-[12px] muted max-w-[280px]">{r.limits}</td></tr>)}</tbody>
    </table></div>
    <footer className="card-foot">Not implemented as integrations: Hugging Face hub targets, managed cloud model providers beyond OpenAI-compatible endpoints, and remote evidence storage. Chimera HPC runs use the same runtimes over an SSH tunnel.</footer></section>
    {live && <div className="flex flex-wrap items-center gap-2"><button type="button" className="tool-btn" onClick={recheck} disabled={refreshing || d.catalogState === "loading"}>{refreshing ? "Re-checking…" : "Re-check catalog"}</button>
      {refreshError && <span role="alert" className="text-crit-ink text-[12.5px]">Re-check failed: {refreshError}</span>}</div>}
  </Page>;
}
