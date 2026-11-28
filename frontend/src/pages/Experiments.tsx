import { useState } from "react";
import { useData } from "../data";
import { DataTable } from "../components/DataTable";
import { Drawer, EvidenceClass, JsonBlock, KeyValue, Page, Tag } from "../components/kit";
import type { Study } from "../lib/research";
import { policyLabel } from "../lib/research";
import { ArtifactLink, ResearchGate } from "./researchShared";

const seeds = (s: Study) => { const p = (s.protocol ?? {}) as Record<string, unknown>; return [p.dev_seeds, p.holdout_seeds, p.seeds].filter(Array.isArray).flat().join(", ") || null; };
const budget = (s: Study) => { const p = (s.protocol ?? {}) as Record<string, unknown>; return typeof p.target_requests === "number" ? `${p.target_requests} target requests per run` : null; };
function headline(s: Study): string {
  if (s.kind === "scheduler_efficiency") return `Held-out: ${Object.entries(s.holdout).map(([p, v]) => `${policyLabel(p)} ${v.verified_findings}`).join(", ")}. Strongest: ${policyLabel(s.strongest_policy)}.`;
  if (s.kind === "sharing_ablation") return s.comparisons.map((c) => `${c.family}/${c.policy} ${c.unshared.verified_findings}→${c.shared.verified_findings}`).join("; ");
  return `Verifier fixtures ${s.verification_cases.matching}/${s.verification_cases.total}; attacker cap ${s.budget_regression?.baseline.attacker}→${s.budget_regression?.proposed.attacker}.`;
}
const limitation = (s: Study) => [s.scope, (s.protocol as Record<string, unknown> | null)?.statistics].filter(Boolean).join(" ");

export function Experiments() {
  const d = useData();
  const studies = [...(d.research?.studies ?? []), ...d.imported];
  const [open, setOpen] = useState<Study | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const compare = studies.filter((s) => picked.has(s.id));
  const fields: [string, (s: Study) => React.ReactNode][] = [["Schema", (s) => <span className="mono">{s.schema}</span>], ["Class", (s) => <EvidenceClass value={s.imported ? "imported" : s.evidence_class} />], ["Registered", (s) => s.registered ?? "—"],
    ["Trial runs", (s) => s.rows?.length ?? "—"], ["Target requests", (s) => s.totals?.target_requests.toLocaleString() ?? "—"], ["Request budget", (s) => budget(s) ?? "—"], ["Token budget", () => "not recorded"], ["Seeds", (s) => seeds(s) ?? "—"],
    ["Environment", (s) => { const e = (s as { environment?: Record<string, string> | null }).environment; return e ? `Python ${e.python} · ${e.platform}` : "—"; }], ["Result", headline], ["Limitations", limitation]];
  return <Page title="Experimental Results" description="Each registered experiment with its protocol, environment, budgets, seeds, results and limitations. Select two to compare side by side; import results from local or HPC runs.">
    <ResearchGate>
      <section className="card">
        <DataTable label="Experiments" rows={studies} rowKey={(s) => s.id} selectable selected={picked} onSelect={setPicked} onRowClick={setOpen} activeKey={open?.id}
          toolbar={<span className="muted text-[12px]">{picked.size >= 2 ? `Comparing ${picked.size} experiments below` : "Select two or more to compare"}</span>}
          columns={[
            { key: "id", label: "Experiment", required: true, sort: (s) => s.id, render: (s) => <span><span className="mono strong">{s.id}</span><span className="block muted text-[12px]">{s.title}</span></span> },
            { key: "class", label: "Class", render: (s) => <EvidenceClass value={s.imported ? "imported" : s.evidence_class} /> },
            { key: "protocol", label: "Protocol", render: (s) => s.protocol ? <span className="mono text-[12px]">{s.schema}</span> : <span className="muted">none</span> },
            { key: "commit", label: "Git commit", hidden: true, render: (s) => (s.kind === "fixture_regression" && s.baseline_commit ? <span className="mono">{s.baseline_commit.slice(0, 10)} (baseline)</span> : <span className="muted">source hashes only</span>) },
            { key: "budget", label: "Request budget", render: (s) => budget(s) ?? <span className="muted">—</span> },
            { key: "seeds", label: "Seeds", hidden: true, render: (s) => seeds(s) ?? <span className="muted">—</span> },
            { key: "trials", label: "Trials", align: "right", sort: (s) => s.rows?.length ?? 0, render: (s) => s.rows?.length ?? "—" },
            { key: "status", label: "Status", render: (s) => <Tag tone="good" icon="check">completed</Tag> },
            { key: "result", label: "Result", render: (s) => <span className="clamp-2 text-[12.5px]">{headline(s)}</span> },
          ]} />
      </section>
      {compare.length >= 2 && <section className="card"><header className="card-head"><div><h2>Experiment comparison</h2><span className="card-unit">recorded fields only</span></div></header>
        <div className="table-scroll"><table className="dt"><thead><tr><th>Field</th>{compare.map((s) => <th key={s.id}>{s.id}</th>)}</tr></thead>
          <tbody>{fields.map(([k, fn]) => <tr key={k}><th scope="row" className="text-left font-normal">{k}</th>{compare.map((s) => <td key={s.id} className="align-top text-[12.5px]">{fn(s)}</td>)}</tr>)}</tbody></table></div></section>}
    </ResearchGate>
    <Drawer open={!!open} onClose={() => setOpen(null)} title={<div><div className="drawer-kicker mono">{open?.schema}</div><h2 className="drawer-title">{open?.title}</h2></div>}>
      {open && <>
        <KeyValue items={fields.map(([k, fn]) => [k, fn(open)])} />
        {open.files && <><h3 className="drawer-h">Artifacts</h3><ul className="drawer-list">{open.files.map((f) => <li key={f}><ArtifactLink path={`${open.directory}/${f}`}>{f}</ArtifactLink></li>)}</ul></>}
        {open.results_sha256 && <p className="muted text-[12px] break-all">results.json sha256 {open.results_sha256}</p>}
        <JsonBlock value={open.protocol} label="Registered protocol" />
        <JsonBlock value={(open as { source_sha256?: unknown }).source_sha256 ?? null} label="Source file hashes at execution" />
      </>}
    </Drawer>
  </Page>;
}
