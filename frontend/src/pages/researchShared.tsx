import { ReactNode, useRef, useState } from "react";
import { useData } from "../data";
import { Callout, EvidenceClass, Tag } from "../components/kit";
import { Icon } from "../components/Icon";
import { validateImport } from "../lib/research";

const MAX_IMPORT_BYTES = 5_000_000;

/** Renders children once research data exists (server index or imported files); otherwise a precise reason. */
export function ResearchGate({ children }: { children: ReactNode }) {
  const d = useData();
  const has = (d.research?.studies.length ?? 0) > 0 || d.imported.length > 0;
  return <>
    {d.researchState === "loading" && d.mode === "live" && <div className="state" role="status">Loading research artifacts…</div>}
    {d.researchState === "error" && <Callout tone="bad" title="Research index unavailable">{d.researchError} <button type="button" className="link-btn" onClick={d.loadResearch}>Retry</button></Callout>}
    {d.research?.rejected.length ? <Callout tone="warn" title={`${d.research.rejected.length} artifact folder${d.research.rejected.length === 1 ? " was" : "s were"} rejected by schema validation`}><ul className="drawer-list">{d.research.rejected.map((r) => <li key={r.directory}><span className="mono">{r.directory}</span>: {r.reason}</li>)}</ul></Callout> : null}
    {(d.researchState === "ready" || d.mode === "report") && !has && <div className="state">
      <p className="m-0">{d.mode === "report" ? "Research artifacts are not embedded in offline run reports." : d.research?.reason ?? "The research index has no studies."}</p>
      <p className="m-0 mt-2 muted">Serve <code>badtoken dashboard RUNS --research research/validation</code> from a source checkout, or import a <code>results.json</code> below.</p>
    </div>}
    <ImportPanel />
    {has && children}
  </>;
}

export function ImportPanel() {
  const d = useData();
  const input = useRef<HTMLInputElement>(null);
  const [error, setError] = useState<string | null>(null);
  const onFile = async (file: File) => {
    setError(null);
    if (file.size > MAX_IMPORT_BYTES) { setError(`${file.name} is larger than 5 MB; import results.json, not raw evidence archives.`); return; }
    try { d.addImport(validateImport(JSON.parse(await file.text()), file.name)); }
    catch (e) { setError(`${file.name}: ${e instanceof Error ? e.message : String(e)}`); }
  };
  return <details className="import-panel">
    <summary><Icon name="upload" size={14} /> Import experiment results {d.imported.length > 0 && <Tag tone="warn">{d.imported.length} imported</Tag>}</summary>
    <div className="import-body">
      <p className="m-0 muted">Validate a <code>results.json</code> from a local or Chimera HPC run (schemas <code>badtoken.component-efficiency/v1</code>, <code>badtoken.sharing-ablation/v1</code>). Imported results stay in this browser tab only, are labeled <EvidenceClass value="imported" />, and never enter reports or server data.</p>
      <input ref={input} type="file" accept="application/json,.json" className="sr-only" aria-label="Import experiment results file" onChange={(e) => { const f = e.target.files?.[0]; if (f) onFile(f); e.target.value = ""; }} />
      <button type="button" className="tool-btn" onClick={() => input.current?.click()}><Icon name="upload" size={14} />Choose results.json</button>
      {error && <p role="alert" className="text-crit-ink m-0">{error}</p>}
      {d.imported.length > 0 && <ul className="drawer-list">{d.imported.map((s) => <li key={s.id}>{s.title} <button type="button" className="link-btn" onClick={() => d.removeImport(s.id)}>Remove</button></li>)}</ul>}
    </div>
  </details>;
}

export const artifactHref = (path: string) => `/api/research/artifacts/${path.split("/").map(encodeURIComponent).join("/")}`;
export function ArtifactLink({ path, children }: { path: string; children?: ReactNode }) {
  const d = useData();
  const a = d.research?.artifacts.find((x) => x.path === path);
  if (!a || d.mode !== "live") return <span className="mono">{children ?? path}</span>;
  return a.servable ? <a className="mono" href={artifactHref(path)} target="_blank" rel="noreferrer noopener" download={path.endsWith(".html") ? undefined : path.split("/").pop()}>{children ?? path}</a>
    : <span className="mono" title={`Not served by the dashboard (sha256 ${a.sha256}); open it from disk`}>{children ?? path}</span>;
}
