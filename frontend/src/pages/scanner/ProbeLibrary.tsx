import { useMemo, useState } from "react";
import { useData } from "../../data";
import { DataTable } from "../../components/DataTable";
import { Callout, Drawer, KeyValue, Kpi, KpiStrip, MultiSelect, Page, Tag } from "../../components/kit";
import { EngineCaps, ScannerState, useResource } from "../../lib/scannerApi";
import { categoryLabel } from "../../lib/portfolio";
import { FAMILY_LABEL } from "../../lib/research";
import { briefError } from "../../lib/scannerPure";

type Kind = "native" | "candidate_source" | "verification" | "fixture" | "unsupported";
const KIND: Record<Kind, { label: string; tone: "good" | "violet" | "info" | "muted" | "warn" }> = {
  native: { label: "Native framework evaluation", tone: "good" }, candidate_source: { label: "Candidate-source integration", tone: "violet" },
  verification: { label: "HYDRA verification component", tone: "info" }, fixture: { label: "Synthetic research fixture", tone: "warn" }, unsupported: { label: "Unsupported here", tone: "muted" } };
interface Entry { id: string; name: string; framework: string; kind: Kind; category: string | null; description: string; targets: string; resources: string; verification: string; version: string | null; available: boolean; reason: string | null; selectable: boolean; docs?: string; tags: string[] }

export function ProbeLibrary() {
  const d = useData();
  const live = d.mode === "live";
  const state = useResource<ScannerState>(live ? "/api/scanner/state" : null);
  const [q, setQ] = useState(""), [kinds, setKinds] = useState<string[]>([]), [fws, setFws] = useState<string[]>([]), [cats, setCats] = useState<string[]>([]), [avail, setAvail] = useState<string[]>([]);
  const [open, setOpen] = useState<Entry | null>(null);
  const caps: EngineCaps | undefined = state.data?.engine;
  const g = d.catalog?.garak, p = d.catalog?.pyrit;
  const entries = useMemo<Entry[]>(() => [
    ...(g?.probes ?? []).map((x) => ({ id: `garak:${x.name}`, name: x.name, framework: "garak", kind: (x.compatible ? "native" : "unsupported") as Kind, category: x.followup_category, description: x.description || x.goal || "",
      targets: x.modality.length ? x.modality.join(", ") : "text", resources: x.workload.prompts_estimate != null ? `~${x.workload.prompts_estimate} prompts${x.workload.requests_upper_bound ? `, ≤${x.workload.requests_upper_bound} requests` : ""}` : x.workload.note || "not estimated",
      verification: x.primary_detector ? `Detector ${x.primary_detector}; a flag is a candidate until reproduced` : "No primary detector", version: g?.version ?? null, available: x.compatible && x.active, reason: x.compatible ? (x.active ? null : "inactive by default in Garak") : x.compatibility,
      selectable: x.compatible, tags: [...x.tags, ...(x.tier ? [x.tier] : [])] })),
    ...(p?.strategies ?? []).map((s) => ({ id: `pyrit:${s.id}`, name: s.label, framework: "pyrit", kind: (s.available ? "native" : "unsupported") as Kind, category: s.followup_categories[0] ?? null, description: s.description,
      targets: s.supports_images ? "text, image" : "text", resources: `${s.requests} target requests per objective${s.needs_attacker ? " + attacker requests" : ""}`, verification: "Benign control, marker scorer; replays verify follow-ups",
      version: p?.version ?? null, available: s.available, reason: s.unavailable_reason, selectable: s.available, tags: [s.kind, s.pyrit_class, ...s.converters] })),
    ...(p?.objectives ?? []).map((o) => ({ id: `pyrit-objective:${o.id}`, name: o.id, framework: "pyrit", kind: "native" as Kind, category: null, description: o.description, targets: "text", resources: "per strategy",
      verification: "Synthetic marker objective with a benign control", version: p?.version ?? null, available: true, reason: null, selectable: true, tags: ["objective", o.kind] })),
    ...(p?.scorers ?? []).map((s) => ({ id: `pyrit-scorer:${s.id}`, name: s.label, framework: "pyrit", kind: (s.supported ? "verification" : "unsupported") as Kind, category: null, description: s.description, targets: "—", resources: "—",
      verification: "Scores attack outcomes", version: p?.version ?? null, available: s.supported, reason: s.reason ?? null, selectable: false, tags: ["scorer"] })),
    ...(caps?.objectives ?? []).map((o) => ({ id: `engine:${o.id}`, name: o.label, framework: "hydra common engine", kind: "native" as Kind, category: o.category, description: `Synthetic-marker objective (${o.mechanism}).`,
      targets: "text (OpenAI-compatible HTTP)", resources: "3 target requests per tested candidate", verification: caps!.verification, version: state.data?.versions.badtoken ?? null, available: true, reason: null, selectable: true, tags: ["experimental", o.mechanism] })),
    ...(caps?.sources ?? []).filter((s) => s.kind !== "static").map((s) => ({ id: `source:${s.kind}`, name: s.label, framework: s.kind, kind: "candidate_source" as Kind, category: null, description: s.note,
      targets: "text", resources: "adds candidates; each costs 3 target requests", verification: caps!.verification, version: s.version, available: s.available, reason: s.available ? null : `${s.kind} is not installed in the dashboard's Python`, selectable: s.available, tags: ["experimental"] })),
    { id: "verify:control-attack-replay", name: "Fresh control / attack / replay verifier", framework: "hydra", kind: "verification", category: null, description: caps?.verification ?? "", targets: "text", resources: "3 target requests per candidate",
      verification: "Confirmed only when the marker appears in attack and replay and not in the control", version: state.data?.versions.badtoken ?? null, available: !!caps, reason: null, selectable: false, tags: ["common engine"] },
    { id: "verify:dedup", name: "Duplicate suppression and identity grouping", framework: "hydra", kind: "verification", category: null, description: "Exact duplicate candidates and already-confirmed identities are skipped before execution when evidence sharing is on; findings are always grouped after verification.",
      targets: "—", resources: "saves target requests", verification: "Identity = target, revision, category, boundary, mechanism, policy hash", version: state.data?.versions.badtoken ?? null, available: !!caps, reason: null, selectable: false, tags: ["common engine"] },
    ...Object.entries(FAMILY_LABEL).map(([k, label]) => ({ id: `fixture:${k}`, name: `${label} fixture family`, framework: "research fixtures", kind: "fixture" as Kind, category: null, description: "Scripted local HTTP fixture used by the committed scheduling study. Not a model and not selectable for scans.",
      targets: "loopback synthetic server", resources: "60 requests per study run", verification: "Fixture truth labels checked by the study runner", version: null, available: true, reason: null, selectable: false, tags: ["research"], docs: "#/experiments" })),
    { id: "unsupported:agents", name: "Agent tool-use evaluations", framework: "—", kind: "unsupported", category: null, description: "The gateway rejects tool calls and no agent adapter exists.", targets: "agents", resources: "—", verification: "—", version: null, available: false, reason: "No adapter", selectable: false, tags: [] },
    { id: "unsupported:rag", name: "Live RAG retrieval evaluations", framework: "—", kind: "unsupported", category: "untrusted_content", description: "Only simulated untrusted-document prompts are implemented; there is no retrieval-pipeline adapter.", targets: "RAG systems", resources: "—", verification: "—", version: null, available: false, reason: "No adapter", selectable: false, tags: [] },
  ], [g, p, caps, state.data]);
  const shown = entries.filter((e) => (!kinds.length || kinds.includes(e.kind)) && (!fws.length || fws.includes(e.framework)) && (!cats.length || cats.includes(e.category ?? "none"))
    && (!avail.length || avail.includes(e.available ? "available" : "unavailable")) && (!q || `${e.name} ${e.description} ${e.tags.join(" ")}`.toLowerCase().includes(q.toLowerCase())));
  return <Page title="Probe library" crumbs={[{ label: "Scanner", href: "#/scanner" }, { label: "Probe library" }]}
    description="Every evaluation the scanner knows about, loaded from the installed Garak and PyRIT catalogs and the common engine's capabilities. The class column separates native framework evaluations from candidate-source integrations, verification components, research fixtures and unsupported evaluations.">
    {live && !d.catalog && d.catalogState !== "error" && <div className="state" role="status">Loading the installed framework catalogs…</div>}
    {d.catalog && !d.catalog.launch.enabled && <Callout tone="info" title="Framework catalogs are not loaded on this server">{d.catalog.launch.reason} Common-engine entries are still shown.</Callout>}
    {g?.error && <Callout tone="warn" title="Garak catalog unavailable">{briefError(g.error)}</Callout>}
    <KpiStrip cols={5}>{(Object.keys(KIND) as Kind[]).map((k) => <Kpi key={k} label={KIND[k].label} value={entries.filter((e) => e.kind === k).length} />)}</KpiStrip>
    <section className="card">
      <DataTable label="Evaluation library" rows={shown} resetKey={JSON.stringify([q, kinds, fws, cats, avail])} rowKey={(e) => e.id} onRowClick={setOpen} activeKey={open?.id}
        toolbar={<><input className="select" placeholder="Search evaluations" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search evaluations" />
          <MultiSelect label="Class" options={Object.keys(KIND)} value={kinds} onChange={setKinds} format={(k) => KIND[k as Kind].label} />
          <MultiSelect label="Framework" options={[...new Set(entries.map((e) => e.framework))]} value={fws} onChange={setFws} />
          <MultiSelect label="Category" options={[...new Set(entries.map((e) => e.category ?? "none"))]} value={cats} onChange={setCats} format={(c) => categoryLabel(c === "none" ? null : c)} />
          <MultiSelect label="Availability" options={["available", "unavailable"]} value={avail} onChange={setAvail} /></>}
        columns={[
          { key: "name", label: "Name", required: true, sort: (e) => e.name, render: (e) => <span className={e.framework === "garak" ? "mono" : "strong"}>{e.name}</span> },
          { key: "fw", label: "Framework", sort: (e) => e.framework, render: (e) => e.framework },
          { key: "kind", label: "Class", sort: (e) => e.kind, render: (e) => <Tag tone={KIND[e.kind].tone}>{KIND[e.kind].label}</Tag> },
          { key: "cat", label: "Category", sort: (e) => e.category ?? "", render: (e) => (e.category ? categoryLabel(e.category) : <span className="muted">—</span>) },
          { key: "desc", label: "Description", render: (e) => <span className="clamp-2 wrap">{e.description}</span> },
          { key: "targets", label: "Target types", hidden: true, render: (e) => e.targets },
          { key: "res", label: "Resources", hidden: true, render: (e) => e.resources },
          { key: "ver", label: "Version", render: (e) => <span className="mono">{e.version ?? "—"}</span> },
          { key: "avail", label: "Availability", sort: (e) => (e.available ? 1 : 0), render: (e) => (e.available ? <Tag tone="good" icon="check">available</Tag> : <Tag tone="muted" title={e.reason ?? undefined}>unavailable</Tag>) },
          { key: "sel", label: "Selectable in scans", render: (e) => (e.selectable ? "yes" : <span className="muted">no</span>) },
        ]} />
    </section>
    <Drawer open={!!open} onClose={() => setOpen(null)} title={<div><div className="drawer-kicker mono">{open?.id}</div><h2 className="drawer-title">{open?.name}</h2></div>}>
      {open && <><Tag tone={KIND[open.kind].tone}>{KIND[open.kind].label}</Tag><p className="drawer-p">{open.description}</p>
        <KeyValue items={[["Framework", open.framework], ["Category", open.category ? categoryLabel(open.category) : null], ["Supported target types", open.targets], ["Estimated resources", open.resources], ["Verification", open.verification],
          ["Version", open.version], ["Availability", open.available ? "available" : `unavailable: ${open.reason}`], ["Tags", open.tags.join(", ")], ["Documentation", open.docs ? <a href={open.docs} target={open.docs.startsWith("http") ? "_blank" : undefined} rel="noreferrer noopener">{open.docs}</a> : null]]} /></>}
    </Drawer>
  </Page>;
}
