import { useRef, useState } from "react";
import { useData, downloadText } from "../../data";
import { Callout, Drawer, JsonBlock, KeyValue, Page, Tag, activateOnKey } from "../../components/kit";
import { Icon } from "../../components/Icon";
import { api, BuiltinProfile, jsonDiff, SavedProfile, Target, useResource } from "../../lib/scannerApi";

export function ScanProfiles() {
  const d = useData();
  const live = d.mode === "live";
  const res = useResource<{ builtin: BuiltinProfile[]; saved: SavedProfile[] }>(live ? "/api/profiles" : null);
  const targets = useResource<{ targets: Target[] }>(live ? "/api/targets" : null);
  const [open, setOpen] = useState<SavedProfile | null>(null);
  const [builtinOpen, setBuiltinOpen] = useState<BuiltinProfile | null>(null);
  const [compare, setCompare] = useState<[number, number] | null>(null);
  const [editing, setEditing] = useState<{ name: string; description: string; request: string; target_ids: string[]; note: string } | null>(null);
  const [error, setError] = useState<string | null>(null), [msg, setMsg] = useState<string | null>(null);
  const file = useRef<HTMLInputElement>(null);
  const canEdit = live && !!d.catalog?.launch.enabled;
  const saved = (res.data?.saved ?? []).filter((p) => !p.archived);
  const latest = (p: SavedProfile) => p.versions[p.versions.length - 1];
  const save = async (p: SavedProfile | null, body: Record<string, unknown>) => {
    setError(null); setMsg(null);
    try { const r = p ? await api.put<SavedProfile>(`/api/profiles/${p.id}`, body) : await api.post<SavedProfile>("/api/profiles", body); await res.reload(); setOpen(r); setEditing(null); setMsg(`${r.name} is now at v${r.versions.length}.`); }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  };
  const exportProfile = (p: SavedProfile) => downloadText(JSON.stringify({ schema: "hydra.scan-profile/v1", name: p.name, engine: p.engine, description: p.description, version: latest(p).version, sha256: latest(p).sha256, request: latest(p).request }, null, 2), `hydra-profile-${p.id}.json`, "application/json");
  const importProfile = async (f: File) => {
    try {
      const j = JSON.parse(await f.text());
      if (j?.schema !== "hydra.scan-profile/v1" || typeof j.request !== "object") throw new Error("Not a hydra.scan-profile/v1 file");
      await save(null, { name: `${j.name} (imported)`, engine: j.engine, description: j.description, request: j.request, source: `imported from ${f.name}` });
    } catch (e) { setError(`${f.name}: ${e instanceof Error ? e.message : String(e)}`); }
  };
  if (!live) return <Page title="Scan profiles"><div className="state">Profiles are stored by the dashboard server.</div></Page>;
  return <Page title="Scan profiles" crumbs={[{ label: "Scanner", href: "#/scanner" }, { label: "Profiles" }]}
    description="Reusable assessment configurations. Every edit creates a new immutable version, so a scan that recorded profile and version can be reproduced exactly. Profiles never store authorization or a target scope; both are confirmed per scan."
    actions={canEdit ? <><input ref={file} type="file" accept=".json,application/json" className="sr-only" aria-label="Import a scan profile file" onChange={(e) => { const f = e.target.files?.[0]; if (f) importProfile(f); e.target.value = ""; }} />
      <button type="button" className="tool-btn" onClick={() => file.current?.click()}><Icon name="upload" size={14} />Import</button><a className="btn-primary" href="#/scan-new">Create from a new scan</a></> : undefined}>
    {error && <Callout tone="bad" title="Profile change failed">{error}</Callout>}
    {msg && <Callout tone="info" title={msg} />}
    <section className="card"><header className="card-head"><div><h2>Built-in profiles</h2><span className="card-unit">read-only; duplicate to customize</span></div></header>
      <div className="table-scroll"><table className="dt"><thead><tr><th>Profile</th><th>Engine</th><th>Coverage</th><th>Limits</th><th /></tr></thead>
        <tbody>{(res.data?.builtin ?? []).map((p) => <tr key={p.id} className="clickable" tabIndex={0} onClick={() => setBuiltinOpen(p)} onKeyDown={activateOnKey(() => setBuiltinOpen(p))}><td><b>{p.label}</b><div className="muted text-[12px]">{p.summary}</div></td>
          <td><Tag tone={p.engine === "hydra_common" ? "violet" : p.engine === "pipeline" ? "good" : "muted"}>{p.engine === "hydra_common" ? "common engine · experimental" : p.engine}</Tag></td>
          <td className="text-[12.5px]">{p.coverage}</td><td className="mono text-[11.5px]">{JSON.stringify(p.limits ?? p.request ?? {})}</td>
          <td>{canEdit && p.engine !== "connectivity" && <button type="button" className="link-btn" onClick={(e) => { e.stopPropagation(); setEditing({ name: `${p.label} copy`, description: p.summary, request: JSON.stringify(p.request ?? {}, null, 2), target_ids: [], note: `duplicated from ${p.id}` }); setOpen(null); }}>Duplicate</button>}</td></tr>)}</tbody></table></div></section>
    {editing && <section className="card"><header className="card-head"><div><h2>{open ? `New version of ${open.name}` : "New profile"}</h2><span className="card-unit">The request is validated by the planner when a scan uses it</span></div></header>
      <div className="card-body form-grid">
        <label className="field">Name<input value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} /></label>
        <label className="field">Version note<input value={editing.note} onChange={(e) => setEditing({ ...editing, note: e.target.value })} /></label>
        <label className="field span-full">Description<input value={editing.description} onChange={(e) => setEditing({ ...editing, description: e.target.value })} /></label>
        <label className="field span-full">Request (JSON)<textarea rows={10} className="mono" value={editing.request} onChange={(e) => setEditing({ ...editing, request: e.target.value })} spellCheck={false} /></label>
        <fieldset className="auth-box span-full"><legend>Associated authorized targets</legend>{(targets.data?.targets ?? []).map((t) => <label key={t.id} className="check"><input type="checkbox" checked={editing.target_ids.includes(t.id)}
          onChange={() => setEditing({ ...editing, target_ids: editing.target_ids.includes(t.id) ? editing.target_ids.filter((x) => x !== t.id) : [...editing.target_ids, t.id] })} />{t.name} <span className="muted">{t.model}</span></label>)}</fieldset>
        <div className="form-actions span-full"><button type="button" className="tool-btn" onClick={() => setEditing(null)}>Cancel</button>
          <button type="button" className="btn-primary" onClick={() => { let request: unknown; try { request = JSON.parse(editing.request); } catch { setError("The request is not valid JSON."); return; }
            const engine = open?.engine ?? ((request as Record<string, unknown>).policy !== undefined || (request as Record<string, unknown>).request_budget !== undefined && !(request as Record<string, unknown>).profile ? "hydra_common" : "pipeline");
            save(open, { name: editing.name, description: editing.description, engine, request, target_ids: editing.target_ids, note: editing.note }); }}>Save version</button></div>
      </div></section>}
    <section className="card"><header className="card-head"><div><h2>Saved profiles</h2><span className="card-unit">{saved.length} profiles</span></div></header>
      {saved.length === 0 ? <div className="state">No saved profiles. Save one from the review step of New scan, duplicate a built-in profile, or import a file.</div> :
        <div className="table-scroll"><table className="dt"><thead><tr><th>Profile</th><th>Engine</th><th>Latest version</th><th>Targets</th><th>Created</th></tr></thead>
          <tbody>{saved.map((p) => <tr key={p.id} className="clickable" tabIndex={0} onClick={() => { setOpen(p); setCompare(null); }} onKeyDown={activateOnKey(() => { setOpen(p); setCompare(null); })}>
            <td><b>{p.name}</b><div className="muted text-[12px]">{p.description}</div></td><td><Tag tone={p.engine === "hydra_common" ? "violet" : "good"}>{p.engine}</Tag></td>
            <td className="mono text-[12px]">v{latest(p).version} · {latest(p).sha256.slice(0, 10)}</td><td>{p.target_ids.map((t) => targets.data?.targets.find((x) => x.id === t)?.name ?? t).join(", ") || "—"}</td>
            <td>{new Date(p.created_at).toLocaleDateString()}</td></tr>)}</tbody></table></div>}
    </section>
    <Drawer open={!!builtinOpen} onClose={() => setBuiltinOpen(null)} title={<h2 className="drawer-title">{builtinOpen?.label}</h2>}>
      {builtinOpen && <><p className="drawer-p">{builtinOpen.summary}</p><KeyValue items={[["Engine", builtinOpen.engine], ["Coverage", builtinOpen.coverage], ["Strategies", builtinOpen.strategies?.join(", ")]]} /><JsonBlock value={{ request: builtinOpen.request, limits: builtinOpen.limits }} label="Defaults" open /></>}
    </Drawer>
    <Drawer open={!!open && !editing} onClose={() => setOpen(null)} title={<div><div className="drawer-kicker mono">{open?.id}</div><h2 className="drawer-title">{open?.name}</h2></div>}
      actions={open && canEdit ? <><a className="tool-btn" href={`#/scan-new?profile=${open.id}`}>Use</a><button type="button" className="tool-btn" onClick={() => setEditing({ name: open.name, description: open.description ?? "", request: JSON.stringify(latest(open).request, null, 2), target_ids: open.target_ids, note: "" })}>Edit</button>
        <button type="button" className="tool-btn" onClick={() => { setEditing({ name: `${open.name} copy`, description: open.description ?? "", request: JSON.stringify(latest(open).request, null, 2), target_ids: open.target_ids, note: `duplicated from ${open.id} v${latest(open).version}` }); setOpen(null); }}>Duplicate</button>
        <button type="button" className="tool-btn" onClick={() => exportProfile(open)}>Export</button></> : undefined}>
      {open && <>
        <KeyValue items={[["Engine", open.engine], ["Source", open.source ?? "created in the dashboard"], ["Associated targets", open.target_ids.join(", ") || "none"]]} />
        <h3 className="drawer-h">Versions</h3>
        <ul className="drawer-list">{[...open.versions].reverse().map((v) => <li key={v.version}><b>v{v.version}</b> · {new Date(v.created_at).toLocaleString()} · <span className="mono">{v.sha256.slice(0, 12)}</span>{v.note ? ` · ${v.note}` : ""}
          {open.versions.length > 1 && v.version > 1 && <button type="button" className="link-btn ml-2" onClick={() => setCompare([v.version - 1, v.version])}>diff with v{v.version - 1}</button>}</li>)}</ul>
        {compare && (() => { const a = open.versions[compare[0] - 1].request, b = open.versions[compare[1] - 1].request; const diff = jsonDiff(a, b);
          return <><h3 className="drawer-h">v{compare[0]} → v{compare[1]}</h3>{diff.length === 0 ? <p className="muted">No differences.</p> :
            <table className="dt dt-compact"><thead><tr><th>Field</th><th>Before</th><th>After</th></tr></thead><tbody>{diff.map((x) => <tr key={x.path}><td className="mono">{x.path}</td><td className="mono">{JSON.stringify(x.before) ?? "—"}</td><td className="mono">{JSON.stringify(x.after) ?? "—"}</td></tr>)}</tbody></table>}</>; })()}
        <JsonBlock value={latest(open).request} label={`Request v${latest(open).version}`} />
        {canEdit && <button type="button" className="link-btn text-crit-ink" onClick={async () => { if (!confirm(`Archive ${open.name}? Its versions are kept.`)) return; setError(null); try { await api.del(`/api/profiles/${encodeURIComponent(open.id)}`); setOpen(null); res.reload(); } catch (e) { setError(`Archive failed: ${e instanceof Error ? e.message : String(e)}`); } }}>Archive profile (versions are kept)</button>}
      </>}
    </Drawer>
  </Page>;
}
