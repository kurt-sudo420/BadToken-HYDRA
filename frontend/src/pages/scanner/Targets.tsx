import { useState } from "react";
import { useData } from "../../data";
import { DataTable } from "../../components/DataTable";
import { Callout, Drawer, KeyValue, Kpi, KpiStrip, Page, Tag } from "../../components/kit";
import { Icon } from "../../components/Icon";
import { api, Target, TargetType, useResource, Validation } from "../../lib/scannerApi";
import { Text } from "../../ui";

export const AUTH_TONE = { valid: "good", missing: "warn", expired: "bad" } as const;
export function AuthBadge({ t }: { t: Target }) {
  return <Tag tone={AUTH_TONE[t.authorization_state]} icon={t.authorization_state === "valid" ? "check" : "warning"}
    title={t.authorization.statement ?? "No authorization statement recorded"}>{t.authorization_state === "valid" ? "Authorized" : t.authorization_state === "expired" ? "Authorization expired" : "Not authorized"}</Tag>;
}
export const TYPE_TONE: Record<TargetType["status"], "good" | "info" | "warn" | "muted" | "violet"> = { supported: "good", partial: "info", experimental: "violet", unsupported: "muted", separate: "warn" };

const EMPTY = { name: "", type: "openai", runtime: "openai", endpoint: "http://127.0.0.1:8000/v1", model: "", revision: "", api_key_env: "BADTOKEN_API_KEY", environment: "local", notes: "",
  statement: "", confirmed: false, expires_on: "", scope_models: "" };
type Form = typeof EMPTY;
const toForm = (t: Target): Form => ({ name: t.name, type: t.type, runtime: t.runtime, endpoint: t.endpoint ?? "", model: t.model, revision: t.revision ?? "", api_key_env: t.api_key_env,
  environment: t.environment ?? "", notes: t.notes ?? "", statement: t.authorization.statement ?? "", confirmed: t.authorization.confirmed, expires_on: t.authorization.expires_on ?? "",
  scope_models: t.authorization.scope_models.join(", ") });

/** Create or edit a target. Credentials are never entered here: only the environment variable that holds the key. */
export function TargetForm({ types, initial, onSaved, onCancel }: { types: TargetType[]; initial?: Target | null; onSaved: (t: Target) => void; onCancel?: () => void }) {
  const [f, setF] = useState<Form>(initial ? toForm(initial) : EMPTY);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = (patch: Partial<Form>) => setF({ ...f, ...patch });
  const type = types.find((t) => t.id === f.type);
  const save = async () => {
    setBusy(true); setError(null);
    const body = { name: f.name, type: f.type, runtime: f.runtime, endpoint: f.runtime === "transformers" ? undefined : f.endpoint, model: f.model, revision: f.revision || undefined,
      api_key_env: f.api_key_env, environment: f.environment, notes: f.notes,
      authorization: { confirmed: f.confirmed, statement: f.statement, expires_on: f.expires_on || undefined, scope_models: f.scope_models ? f.scope_models.split(",").map((s) => s.trim()).filter(Boolean) : undefined } };
    try { onSaved(initial ? await api.put<Target>(`/api/targets/${initial.id}`, body) : await api.post<Target>("/api/targets", body)); }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); }
  };
  return <form className="form-grid" onSubmit={(e) => { e.preventDefault(); save(); }}>
    <label className="field">Name<input required value={f.name} onChange={(e) => set({ name: e.target.value })} placeholder="Lab Llama 3 8B" /></label>
    <label className="field">Target type<select value={f.type} onChange={(e) => { const t = types.find((x) => x.id === e.target.value); set({ type: e.target.value, runtime: t?.runtime ?? f.runtime }); }}>
      {types.map((t) => <option key={t.id} value={t.id} disabled={!t.runtime}>{t.label}{t.runtime ? (t.status !== "supported" ? ` (${t.status})` : "") : ` (${t.status})`}</option>)}</select></label>
    {type?.note && <p className="hint span-full">{type.note}</p>}
    {f.runtime !== "transformers" && <label className="field span-full">API base endpoint<input required value={f.endpoint} onChange={(e) => set({ endpoint: e.target.value })} placeholder="http://127.0.0.1:11434/v1" />
      <span className="hint">The base URL, normally ending in /v1. No credentials or query strings.</span></label>}
    <label className="field">Model id<input required value={f.model} onChange={(e) => set({ model: e.target.value })} placeholder="as listed by /models" /></label>
    <label className="field">Model revision<input value={f.revision} onChange={(e) => set({ revision: e.target.value })} placeholder="optional, e.g. a digest or tag" /></label>
    <label className="field">Key environment variable<input value={f.api_key_env} onChange={(e) => set({ api_key_env: e.target.value.toUpperCase() })} pattern="[A-Z_][A-Z0-9_]*" />
      <span className="hint">The key itself stays in the server's environment. Loopback endpoints may omit it.</span></label>
    <label className="field">Environment<input value={f.environment} onChange={(e) => set({ environment: e.target.value })} placeholder="local, lab, hpc, staging" /></label>
    <fieldset className="auth-box span-full">
      <legend>Authorization and scope</legend>
      <label className="check"><input type="checkbox" checked={f.confirmed} onChange={(e) => set({ confirmed: e.target.checked })} />I am authorized to run security tests against this endpoint and model, and only synthetic test content will be sent.</label>
      <label className="field">Authorization statement<textarea rows={2} value={f.statement} onChange={(e) => set({ statement: e.target.value })} placeholder="Who approved testing, for what scope (e.g. own lab server, ticket SEC-142)" /></label>
      <div className="form-row">
        <label className="field">Models in scope<input value={f.scope_models} onChange={(e) => set({ scope_models: e.target.value })} placeholder={f.model || "defaults to the model id"} /></label>
        <label className="field">Authorization expires<input type="date" value={f.expires_on} onChange={(e) => set({ expires_on: e.target.value })} /></label>
      </div>
    </fieldset>
    <label className="field span-full">Notes<input value={f.notes} onChange={(e) => set({ notes: e.target.value })} /></label>
    {error && <p role="alert" className="text-crit-ink span-full m-0">{error}</p>}
    <div className="form-actions span-full">{onCancel && <button type="button" className="tool-btn" onClick={onCancel}>Cancel</button>}<button type="submit" className="btn-primary" disabled={busy}>{initial ? "Save target" : "Register target"}</button></div>
  </form>;
}

export function ValidationResult({ v }: { v: Validation | null | undefined }) {
  if (!v) return <span className="muted">Not validated yet</span>;
  return <div className="space-y-1">
    <div className="flex items-center gap-2">{v.ok ? <Tag tone="good" icon="check">Reachable</Tag> : <Tag tone="bad" icon="warning">Failed</Tag>}<span className="muted text-[12px]">{new Date(v.at).toLocaleString()}</span>
      {v.model_listed === false && <Tag tone="warn">model not listed</Tag>}</div>
    <ul className="drawer-list">{v.checks.map((c) => <li key={c.name}><b>{c.name}</b>: {c.ok === null ? "n/a" : c.ok ? "ok" : "failed"} · <span className="muted">{c.detail}</span></li>)}</ul>
  </div>;
}

export function TestButton({ target, onDone }: { target: Target; onDone: (v: Validation) => void }) {
  const [busy, setBusy] = useState(false), [error, setError] = useState<string | null>(null), [chat, setChat] = useState(false);
  const run = async () => { setBusy(true); setError(null); try { onDone(await api.post<Validation>(`/api/targets/${target.id}/test?chat=${chat}`)); } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); } };
  return <div className="flex flex-wrap items-center gap-2">
    <button type="button" className="tool-btn" onClick={run} disabled={busy}><Icon name="live" size={14} />{busy ? "Testing…" : "Test connection"}</button>
    <label className="check text-[12px]"><input type="checkbox" checked={chat} onChange={(e) => setChat(e.target.checked)} />also send one benign chat request (1 target request)</label>
    {error && <span className="text-crit-ink text-[12px]">{error}</span>}
  </div>;
}

export function ScanTargets() {
  const d = useData();
  const live = d.mode === "live";
  const res = useResource<{ targets: Target[]; types: TargetType[] }>(live ? "/api/targets" : null);
  const [editing, setEditing] = useState<Target | "new" | null>(null);
  const [open, setOpen] = useState<Target | null>(null);
  const [sample, setSample] = useState<string | null>(null), [removeError, setRemoveError] = useState<string | null>(null);
  const canEdit = live && !!d.catalog?.launch.enabled;
  const rows = res.data?.targets ?? [];
  const refresh = async () => { await res.reload(); };
  if (!live) return <Page title="Target configuration"><div className="state">Target configuration needs the live dashboard server.</div></Page>;
  return <Page title="Target configuration" description="Authorized AI assets the scanner may assess. Each target records its endpoint scope, the models in scope, who authorized testing and until when. Scans can only use an authorized, in-scope target."
    actions={canEdit ? <button type="button" className="btn-primary" onClick={() => setEditing("new")}><Icon name="targets" size={14} />Register target</button> : undefined}>
    {!canEdit && <Callout tone="info" title="Read-only">{d.catalog?.launch.reason ?? "Registering targets needs a dashboard started with launching enabled on a loopback address."}</Callout>}
    {res.error && <Callout tone="bad" title="Targets unavailable">{res.error}</Callout>}
    <KpiStrip cols={4}>
      <Kpi label="Registered targets" value={rows.length} />
      <Kpi label="Authorized" value={rows.filter((t) => t.authorization_state === "valid").length} tone="accent" />
      <Kpi label="Authorization missing or expired" value={rows.filter((t) => t.authorization_state !== "valid").length} tone={rows.some((t) => t.authorization_state !== "valid") ? "crit" : undefined} />
      <Kpi label="Last validation passed" value={rows.filter((t) => t.last_validation?.ok).length} sub={`of ${rows.length}`} />
    </KpiStrip>
    {editing && <section className="card"><header className="card-head"><div><h2>{editing === "new" ? "Register target" : `Edit ${editing.name}`}</h2></div></header>
      <div className="card-body"><TargetForm types={res.data?.types ?? []} initial={editing === "new" ? null : editing} onCancel={() => setEditing(null)} onSaved={async () => { setEditing(null); await refresh(); }} /></div></section>}
    <section className="card">
      <DataTable label="Targets" rows={rows} rowKey={(t) => t.id} onRowClick={(t) => { setOpen(t); setSample(null); }} activeKey={open?.id} empty={res.loading ? "Loading targets…" : "No targets registered yet."}
        columns={[
          { key: "name", label: "Target", required: true, sort: (t) => t.name, render: (t) => <span className="strong">{t.name}</span> },
          { key: "model", label: "Model", sort: (t) => t.model, render: (t) => <span className="mono">{t.model}</span> },
          { key: "type", label: "Type", render: (t) => res.data?.types.find((x) => x.id === t.type)?.label ?? t.runtime },
          { key: "endpoint", label: "Endpoint", render: (t) => <span className="mono">{t.endpoint ?? "in-process"}</span> },
          { key: "env", label: "Environment", render: (t) => t.environment ?? "—" },
          { key: "modal", label: "Modalities", render: (t) => t.modalities.join(", ") },
          { key: "auth", label: "Authorization", sort: (t) => t.authorization_state, render: (t) => <AuthBadge t={t} /> },
          { key: "val", label: "Connectivity", sort: (t) => t.last_validation?.at ?? "", render: (t) => t.last_validation ? (t.last_validation.ok ? <Tag tone="good" icon="check">ok</Tag> : <Tag tone="bad">failed</Tag>) : <span className="muted">not tested</span> },
          { key: "runs", label: "Assessments", align: "right", render: (t) => d.summaries.filter((s) => s.model === t.model).length },
        ]} />
    </section>
    <Drawer open={!!open} onClose={() => setOpen(null)} title={<div><div className="drawer-kicker mono">{open?.id}</div><h2 className="drawer-title">{open?.name}</h2></div>}
      actions={open && canEdit ? <button type="button" className="tool-btn" onClick={() => { setEditing(open); setOpen(null); }}>Edit</button> : undefined}>
      {open && <>
        <div className="flex flex-wrap gap-2"><AuthBadge t={open} />{open.authorization_state === "valid" && canEdit && <a className="tool-btn" href={`#/scan-new?target=${open.id}`}>New scan on this target</a>}</div>
        <KeyValue items={[["Model", <span className="mono">{open.model}</span>], ["Revision", open.revision], ["Runtime", open.runtime], ["Endpoint", <span className="mono">{open.endpoint ?? "in-process"}</span>],
          ["Key variable", <span className="mono">{open.api_key_env}</span>], ["Models in scope", open.authorization.scope_models.join(", ")], ["Authorization", open.authorization.statement],
          ["Authorized at", open.authorization.confirmed_at ? new Date(open.authorization.confirmed_at).toLocaleString() : null], ["Expires", open.authorization.expires_on ?? "no expiry set"], ["Notes", open.notes]]} />
        <h3 className="drawer-h">Connectivity</h3>
        <ValidationResult v={open.last_validation} />
        {canEdit && <TestButton target={open} onDone={async (v) => { setSample(v.sample ?? null); await refresh(); setOpen({ ...open, last_validation: v }); }} />}
        {sample && <Text label="Benign response · untrusted" max={120}>{sample}</Text>}
        {open.validation_history && open.validation_history.length > 0 && <><h3 className="drawer-h">Validation history</h3><ul className="drawer-list">{[...open.validation_history].reverse().map((h, i) => <li key={i}>{new Date(h.at).toLocaleString()} · {h.ok ? "ok" : "failed"}</li>)}</ul></>}
        <h3 className="drawer-h">Assessment history</h3>
        <ul className="drawer-list">{d.summaries.filter((s) => s.model === open.model).map((s) => <li key={s.run_id}><a className="mono" href="#/run" onClick={() => d.selectRun(s.run_id)}>{s.run_id}</a> · {s.status} · {s.findings ?? 0} findings</li>)}
          {!d.summaries.some((s) => s.model === open.model) && <li className="muted">No recorded pipeline assessments for this model.</li>}</ul>
        {canEdit && <button type="button" className="link-btn text-crit-ink" onClick={async () => { if (!confirm(`Remove ${open.name}? Recorded assessments are kept.`)) return; setRemoveError(null); try { await api.del(`/api/targets/${encodeURIComponent(open.id)}`); setOpen(null); refresh(); } catch (e) { setRemoveError(e instanceof Error ? e.message : String(e)); } }}>Remove target</button>}
        {removeError && <Callout tone="bad" title="Target not removed">{removeError}</Callout>}
      </>}
    </Drawer>
    <section className="card"><header className="card-head"><div><h2>Supported target types</h2><span className="card-unit">from implemented adapters</span></div></header>
      <div className="table-scroll"><table className="dt dt-compact"><thead><tr><th>Type</th><th>Status</th><th>Notes</th></tr></thead>
        <tbody>{(res.data?.types ?? []).map((t) => <tr key={t.id}><td>{t.label}</td><td><Tag tone={TYPE_TONE[t.status]}>{t.status}</Tag></td><td className="muted">{t.note ?? (t.runtime ? `runtime: ${t.runtime}` : "")}</td></tr>)}</tbody></table></div></section>
  </Page>;
}
