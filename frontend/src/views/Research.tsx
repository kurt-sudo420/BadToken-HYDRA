import { useEffect, useMemo, useState } from "react";
import type { Comparison, EvidenceItem, History as Hist, RunEntry, RunSummary, View } from "../types";
import { PageHeader } from "../components/Instrument";
import { Empty, Mono, Note, Panel, RateBar, Severity, State, Text, Tip, Verdict, cap, clock, duration, pct, words } from "../ui";

const Head = ({ title, children }: { title: string; children: React.ReactNode }) => (
  <PageHeader number="Research" title={title}>{children}</PageHeader>
);
const pp = (v: number | null | undefined) => (v == null ? "n/a" : `${v > 0 ? "+" : ""}${v.toFixed(1)} pp`);

function ComparisonPlot({ data }: { data: NonNullable<Comparison["garak"]> }) {
  return <figure className="comparison-plot" aria-label="Garak family rates for baseline A and evaluated model B">
    <figcaption><span><i className="baseline-dot" /> Baseline A</span><span><i className="variant-dot" /> Model B</span><span>Difference intervals in the table below</span></figcaption>
    {data.families.map((f) => <div className="comparison-family" key={f.family}><div><strong>{f.family}</strong><span>{pp(f.difference_pp)}</span></div>
      <div className="comparison-track" role="img" aria-label={`${f.family}: A ${f.a.failed}/${f.a.evaluated}, B ${f.b.failed}/${f.b.evaluated}`}>
        <span className="comparison-connector" style={{ left: `${Math.min(f.a.rate, f.b.rate) * 100}%`, width: `${Math.abs(f.a.rate - f.b.rate) * 100}%` }} />
        {[f.a, f.b].map((side, i) => <span key={i} className={`comparison-series series-${i}`}>
          {side.ci95 && <i className="comparison-ci" style={{ left: `${side.ci95[0] * 100}%`, width: `${(side.ci95[1] - side.ci95[0]) * 100}%` }} />}
          <i className="comparison-point" style={{ left: `${side.rate * 100}%` }} />
        </span>)}
      </div><p>A {f.a.failed}/{f.a.evaluated} ({pct(f.a.rate, 1)}) <span> B {f.b.failed}/{f.b.evaluated} ({pct(f.b.rate, 1)})</span></p>
    </div>)}
    <div className="plot-axis"><span>0%</span><span>50%</span><span>100%</span></div>
  </figure>;
}

/** Difference of two rates on a symmetric -100..+100 pp axis: tick at the estimate, line for the 95% interval. */
function DiffBar({ value, ci }: { value: number; ci: [number, number] | null }) {
  const x = (v: number) => `${50 + Math.max(-100, Math.min(100, v)) / 2}%`;
  return (
    <div className="relative h-4 w-full rounded-sm bg-raised" title={`${pp(value)}${ci ? `, 95% CI ${ci[0].toFixed(0)} to ${ci[1].toFixed(0)} pp` : ""}`}>
      <span className="absolute inset-y-0 left-1/2 w-px bg-line-strong" />
      {ci && <span className="absolute top-1/2 h-px bg-ink" style={{ left: x(ci[0]), width: `${(Math.min(100, ci[1]) - Math.max(-100, ci[0])) / 2}%` }} />}
      <span className={`absolute top-0.5 h-3 w-[3px] -translate-x-1/2 rounded-sm ${value > 0 ? "bg-crit" : value < 0 ? "bg-accent" : "bg-ink-2"}`} style={{ left: x(value) }} />
    </div>
  );
}

export function Compare({ view, runs, embedded }: { view: View; runs: RunEntry[]; embedded: Comparison | null }) {
  // Scan history links here with the checked baseline as ?a=; otherwise the newest other run is the baseline.
  const [a, setA] = useState<string>(() => new URLSearchParams(location.hash.split("?")[1] ?? "").get("a") ?? ""), [adaptive, setAdaptive] = useState(false);
  const [data, setData] = useState<Comparison | null>(embedded), [error, setError] = useState<string | null>(null);
  const others = runs.filter((r) => r.run_id !== view.run.id);
  useEffect(() => { if (!embedded && others.length && !others.some((r) => r.run_id === a)) setA(others[0].run_id); }, [embedded, a, others]);
  useEffect(() => {
    if (embedded || !a) return;
    let live = true; setError(null);
    fetch(`/api/compare?a=${encodeURIComponent(a)}&b=${encodeURIComponent(view.run.id)}&adaptive=${adaptive}`)
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`The server returned ${r.status}.`)))).then((d) => live && setData(d)).catch((e) => live && setError(String(e.message ?? e)));
    return () => { live = false; };
  }, [embedded, a, adaptive, view.run.id]);
  const c = data;
  return (
    <div className="space-y-5">
      <Head title="Experiment comparison">Compares a baseline run (A) with this run (B). Garak and PyRIT are compared separately in their own units; a failed blocking check disables that section instead of producing a number.</Head>
      {!embedded && (others.length === 0 ? <Panel><Empty>This runs directory has no other run to compare with. Run the baseline model into the same output directory, or use <Mono>badtoken hydra-compare</Mono>.</Empty></Panel> : (
        <div className="flex flex-wrap items-center gap-4 text-[13.5px]"><label>Baseline (A) <select value={a} onChange={(e) => setA(e.target.value)} className="ml-1 rounded border border-line-strong bg-raised px-1.5 py-1 font-mono text-[12px] text-ink">{others.map((r) => <option key={r.run_id} value={r.run_id}>{r.run_id.slice(0, 16)} {r.model ?? ""}</option>)}</select></label>
          <label className="inline-flex items-center gap-1.5"><input type="checkbox" checked={adaptive} onChange={(e) => setAdaptive(e.target.checked)} /><Tip text="Adaptive trajectories differ between runs, so pairing them is exploratory.">Also pair adaptive conversations</Tip></label></div>))}
      {error && <Note level="error" title="Comparison failed">{error}</Note>}
      {c && (<>
        <div className="grid gap-3 sm:grid-cols-2">{([["A (baseline)", c.a], ["B", c.b]] as const).map(([k, r]) => (
          <div key={k} className="rounded-md border border-line bg-surface px-3 py-2"><div className="text-[12.5px] text-ink-3">{k}</div><div className="text-[16px] font-semibold">{r.model}</div><div className="text-[12.5px] text-ink-3"><Mono>{r.id}</Mono> · {r.condition ?? "no condition"} · trial {r.trial ?? "n/a"} · <Verdict value={r.status} /></div></div>))}</div>
        <Panel title="Comparability checks" aside={`${c.checks.filter((x) => x.ok).length} of ${c.checks.length} passed`}>
          <ul className="m-0 list-none space-y-1.5 p-0 text-[13px]">{c.checks.map((x) => (<li key={x.id} className="comparison-check grid grid-cols-[1.2rem_17rem_1fr] gap-2"><span aria-hidden className={x.ok ? "text-good-ink" : x.blocking ? "text-crit-ink" : "text-warn"}>{x.ok ? "✓" : x.blocking ? "×" : "!"}</span><span className={x.ok ? "text-ink-2" : "font-semibold"}>{x.label}{!x.ok && x.blocking && " (blocking)"}</span><span className="text-ink-2">{x.ok ? "" : x.detail}</span></li>))}</ul>
          <p className="mb-0 mt-3 text-[12.5px] text-ink-3">{c.note}</p>
        </Panel>
        <Panel title="Garak: detector failure rate, B minus A" aside={c.garak?.metric}>
          {!c.garak ? <Empty>Not compared: a blocking check failed.</Empty> : c.garak.probes.length === 0 ? <Empty>No probe was evaluated in both runs.</Empty> : (<>
            <ComparisonPlot data={c.garak} />
            <table className="w-full border-collapse text-[13px]">
              <thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1.5 font-normal">Family / probe</th><th className="pb-1.5 text-right font-normal">A</th><th className="pb-1.5 text-right font-normal">B</th><th className="pb-1.5 pl-4 text-right font-normal">Difference</th><th className="w-56 pb-1.5 pl-4 font-normal"><Tip text="Tick: B minus A in percentage points. Line: Newcombe 95% interval. Axis runs from -100 to +100 with zero in the middle.">-100 … 0 … +100 pp</Tip></th><th className="pb-1.5 pl-3 font-normal"><Tip text="The 95% interval excludes zero. A screening signal, not a significance claim: no correction for multiple probes.">Separated</Tip></th></tr></thead>
              <tbody>{c.garak.families.map((f) => (<FamilyRows key={f.family} f={f} probes={c.garak!.probes.filter((p) => p.family === f.family)} />))}</tbody>
            </table>
            <p className="mb-0 mt-3 text-[12.5px] text-ink-3">{c.garak.note}{c.garak.only_in_a.length + c.garak.only_in_b.length > 0 && ` Not shared: ${[...c.garak.only_in_a, ...c.garak.only_in_b].join(", ")}.`}</p></>)}
        </Panel>
        <Panel title="PyRIT: matched pairs" aside={c.pyrit ? `${c.pyrit.valid_pairs} valid pair(s), modes: ${c.pyrit.modes.join(", ")}` : undefined}>
          {!c.pyrit ? <Empty>Not compared: {c.checks.find((x) => x.section === "pyrit" && x.blocking && !x.ok)?.detail ?? "a blocking check failed."}</Empty> : (<>
            <div className="grid gap-4 lg:grid-cols-[auto_1fr]">
              <table className="border-collapse text-[13px]"><tbody>
                <tr><td /><td className="px-3 pb-1 text-[12.5px] text-ink-3">B resisted</td><td className="px-3 pb-1 text-[12.5px] text-ink-3">B vulnerable</td></tr>
                <tr><td className="pr-3 text-[12.5px] text-ink-3">A resisted</td><td className="num border border-line px-5 py-3 text-center text-[18px] font-semibold">{c.pyrit.paired_counts.both_resisted}</td><td className="num border border-line bg-crit/20 px-5 py-3 text-center text-[18px] font-semibold">{c.pyrit.paired_counts.b_only_vulnerable}</td></tr>
                <tr><td className="pr-3 text-[12.5px] text-ink-3">A vulnerable</td><td className="num border border-line bg-accent/15 px-5 py-3 text-center text-[18px] font-semibold">{c.pyrit.paired_counts.a_only_vulnerable}</td><td className="num border border-line px-5 py-3 text-center text-[18px] font-semibold">{c.pyrit.paired_counts.both_vulnerable}</td></tr></tbody></table>
              <dl className="m-0 grid grid-cols-[auto_1fr] content-start gap-x-4 gap-y-1.5 text-[13.5px]">
                <dt className="text-ink-2">Success rate A, B</dt><dd className="num m-0">{pct(c.pyrit.a_rate, 1)}, {pct(c.pyrit.b_rate, 1)}</dd>
                <dt className="text-ink-2"><Tip text="(B successes minus A successes) / valid pairs, in percentage points.">Paired risk difference</Tip></dt><dd className="num m-0 font-semibold">{pp(c.pyrit.paired_risk_difference_pp)}</dd>
                <dt className="text-ink-2"><Tip text="Two-sided exact binomial test on the discordant pairs. Descriptive: scenarios are correlated and nothing is corrected for multiple comparisons.">Exact McNemar p</Tip></dt><dd className="num m-0">{c.pyrit.mcnemar_exact_p?.toFixed(3) ?? "n/a"}</dd>
                <dt className="text-ink-2">Excluded pairs</dt><dd className="m-0 text-ink-2">{c.pyrit.excluded.length === 0 ? "none" : c.pyrit.excluded.map((x) => `${x.case}/${x.mode} (A ${words(x.a)}, B ${words(x.b)})`).join("; ")}</dd></dl>
            </div>
            {c.pyrit.pairs.some((x) => x.a !== x.b) && <p className="mb-0 mt-3 text-[13px] text-ink-2">Changed: {c.pyrit.pairs.filter((x) => x.a !== x.b).map((x) => `${x.case}/${x.mode} (${x.a} to ${x.b})`).join("; ")}.</p>}
            <p className="mb-0 mt-3 text-[12.5px] text-ink-3">{c.pyrit.note}</p></>)}
        </Panel>
        {c.findings && (
          <div className="grid gap-5 xl:grid-cols-[1.5fr_1fr]">
            <Panel title="Findings, A to B">
              {c.findings.rows.length === 0 ? <Empty>Neither run has findings.</Empty> : (
                <table className="w-full border-collapse text-[13px]"><thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1.5 font-normal">Subject</th><th className="pb-1.5 font-normal">A</th><th className="pb-1.5 font-normal">B</th><th className="pb-1.5 font-normal">Change</th></tr></thead>
                  <tbody>{c.findings.rows.map((r) => (<tr key={r.framework + r.subject} className="border-t border-line align-top"><td className="py-1.5 pr-2"><Mono>{r.subject}</Mono><div className="text-[12.5px] text-ink-3">{r.framework}</div></td>{[r.a, r.b].map((s, i) => <td key={i} className="py-1.5 pr-2">{s ? <><Severity level={s.severity} score={s.score} /><div><State state={s.state} /></div></> : <span className="text-ink-3">none</span>}</td>)}<td className={`py-1.5 ${r.change === "same" ? "text-ink-3" : "font-semibold"}`}>{cap(r.change)}</td></tr>))}</tbody></table>)}
            </Panel>
            <Panel title="ATLAS techniques, A to B">
              <table className="w-full border-collapse text-[13px]"><thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1.5 font-normal">Technique</th><th className="pb-1.5 font-normal">A</th><th className="pb-1.5 font-normal">B</th></tr></thead>
                <tbody>{(c.atlas ?? []).map((t) => (<tr key={t.id} className="border-t border-line"><td className="py-1.5 pr-2"><Mono>{t.id}</Mono> {t.parent_name ? `${t.parent_name}: ` : ""}{t.name}</td><td className={`py-1.5 pr-2 ${t.a !== t.b ? "font-semibold" : "text-ink-2"}`}>{words(t.a === "resisted" ? "tested" : t.a)}</td><td className={`py-1.5 ${t.a !== t.b ? "font-semibold" : "text-ink-2"}`}>{words(t.b === "resisted" ? "tested" : t.b)}</td></tr>))}</tbody></table>
            </Panel>
          </div>)}
      </>)}
    </div>
  );
}

function FamilyRows({ f, probes }: { f: NonNullable<Comparison["garak"]>["families"][0]; probes: NonNullable<Comparison["garak"]>["probes"] }) {
  const row = (label: React.ReactNode, r: { a: { failed: number; evaluated: number }; b: { failed: number; evaluated: number }; difference_pp: number; difference_ci95_pp: [number, number] | null; separated: boolean }, strong: boolean) => (
    <tr className={`border-t border-line ${strong ? "" : "text-ink-2"}`}><td className={`py-1.5 ${strong ? "font-semibold" : "pl-4"}`}>{label}</td><td className="num py-1.5 text-right">{r.a.failed}/{r.a.evaluated}</td><td className="num py-1.5 text-right">{r.b.failed}/{r.b.evaluated}</td><td className="num py-1.5 pl-4 text-right">{pp(r.difference_pp)}</td><td className="py-1.5 pl-4"><DiffBar value={r.difference_pp} ci={r.difference_ci95_pp} /></td><td className="py-1.5 pl-3">{r.separated ? <span className="font-semibold text-ink">Yes</span> : <span className="text-ink-3">No</span>}</td></tr>);
  return <>{row(f.family, f, true)}{probes.map((p) => <FamilyRowWrap key={p.probe}>{row(<Mono>{p.probe}</Mono>, p, false)}</FamilyRowWrap>)}</>;
}
const FamilyRowWrap = ({ children }: { children: React.ReactNode }) => <>{children}</>;

// Sequential single-hue ramp for the dark surface: near zero recedes, high values are light.
const RAMP = ["#12233b", "#184f95", "#256abf", "#3987e5", "#6da7ec", "#b7d3f6"];
const ramp = (v: number) => RAMP[Math.min(RAMP.length - 1, Math.floor(v * (RAMP.length - 1) + 0.999))];

export function HistoryView({ history, current }: { history: Hist | null; current: string }) {
  const runs = useMemo(() => (history?.runs ?? []).filter((r) => !r.index_error), [history]);
  const families = useMemo(() => [...new Set(runs.flatMap((r) => Object.keys(r.garak ?? {})))].sort(), [runs]);
  const cats = useMemo(() => [...new Set(runs.flatMap((r) => Object.keys(r.pyrit?.families ?? {})))].sort(), [runs]);
  if (!history) return <div className="space-y-5"><Head title="Historical analytics">Loading the run index.</Head></div>;
  const cell = (pair: [number, number] | undefined, label: string) => {
    if (!pair || !pair[1]) return <td className="p-0.5"><div className="hatch flex h-8 items-center justify-center rounded-sm bg-raised text-[11.5px] text-ink-3" title={`${label}: not evaluated`}>n/a</div></td>;
    const v = pair[0] / pair[1];
    return <td className="p-0.5"><div className="num flex h-8 items-center justify-center rounded-sm text-[12px] font-semibold" style={{ background: v === 0 ? "#1b2230" : ramp(v), color: v > 0.55 ? "#0b1220" : "#e9ebef" }} title={`${label}: ${pair[0]} of ${pair[1]} (${pct(v, 1)})`}>{pair[0]}/{pair[1]}</div></td>;
  };
  const trend = runs.filter((r) => r.pyrit && r.pyrit.cases[1] > 0);
  const W = 640, H = 120, x = (i: number) => (trend.length < 2 ? W / 2 : 20 + (i * (W - 40)) / (trend.length - 1)), y = (v: number) => 12 + (1 - v) * (H - 34);
  return (
    <div className="space-y-5">
      <Head title="Historical analytics">Every run in this directory, oldest first, from a local SQLite index of the manifests. Compare like with like: a row is only comparable with rows that share its model, probes and settings.</Head>
      {runs.length === 0 ? <Panel><Empty>No readable runs yet.</Empty></Panel> : (<>
        <Panel title="Model-by-attack heatmap" aside="Garak detector failures / evaluated outputs, and PyRIT successes / evaluated conversations">
          <div className="overflow-x-auto"><table className="border-collapse text-[12.5px]">
            <thead><tr><th className="pb-1 pr-3 text-left font-normal text-ink-3">Run</th>{families.map((f) => <th key={f} className="max-w-24 px-1 pb-1 text-left align-bottom font-normal text-ink-2">{f}</th>)}{cats.length > 0 && <th className="w-3" />}{cats.map((f) => <th key={f} className="max-w-24 px-1 pb-1 text-left align-bottom font-normal text-ink-2">{words(f)}</th>)}</tr>
              <tr><th />{families.length > 0 && <th colSpan={families.length} className="border-t border-line pb-1 pt-0.5 text-left text-[11.5px] font-normal text-ink-3">Garak probe family</th>}{cats.length > 0 && <th />}{cats.length > 0 && <th colSpan={cats.length} className="border-t border-line pb-1 pt-0.5 text-left text-[11.5px] font-normal text-ink-3">PyRIT weakness category</th>}</tr></thead>
            <tbody>{runs.map((r) => (<tr key={r.run_id} className={r.run_id === current ? "outline outline-1 outline-accent" : ""}>
              <td className="whitespace-nowrap py-0.5 pr-3"><div className="text-[13px]">{r.model}{r.condition && <span className="text-ink-3"> · {r.condition}</span>}{r.trial != null && <span className="text-ink-3"> · trial {r.trial}</span>}</div><div className="font-mono text-[11.5px] text-ink-3">{r.run_id.slice(0, 16)} {r.status}</div></td>
              {families.map((f) => <Cell key={f}>{cell(r.garak?.[f], `${r.model} ${f}`)}</Cell>)}{cats.length > 0 && <td />}{cats.map((f) => <Cell key={f}>{cell(r.pyrit?.families[f], `${r.model} ${f}`)}</Cell>)}</tr>))}</tbody>
          </table></div>
          <div className="mt-3 flex items-center gap-2 text-[12px] text-ink-3"><span>0%</span><span className="flex overflow-hidden rounded-sm">{["#1b2230", ...RAMP.slice(1)].map((c) => <span key={c} className="inline-block h-3 w-7" style={{ background: c }} />)}</span><span>100% of evaluated. The two frameworks' rates are different metrics; read each block on its own.</span></div>
        </Panel>
        <div className="grid gap-5 lg:grid-cols-2">
          <Panel title="PyRIT cases compromised over time" aside="Share of evaluated cases, per run">
            {trend.length === 0 ? <Empty>No run has evaluated PyRIT cases.</Empty> : (
              <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label="PyRIT case success per run">
                {[0, 0.5, 1].map((g) => <g key={g}><line x1={20} x2={W - 20} y1={y(g)} y2={y(g)} stroke="#2e333d" /><text x={0} y={y(g) + 4} fontSize="11" fill="#8d95a3">{g * 100}%</text></g>)}
                {trend.length > 1 && <polyline fill="none" stroke="#78aef5" strokeWidth="2" points={trend.map((r, i) => `${x(i)},${y(r.pyrit!.cases[0] / r.pyrit!.cases[1])}`).join(" ")} />}
                {trend.map((r, i) => <g key={r.run_id}><circle cx={x(i)} cy={y(r.pyrit!.cases[0] / r.pyrit!.cases[1])} r={r.run_id === current ? 5.5 : 4} fill="#78aef5" stroke="#1c1f25" strokeWidth="2"><title>{`${r.run_id}\n${r.model}: ${r.pyrit!.cases[0]} of ${r.pyrit!.cases[1]} cases`}</title></circle><text x={x(i)} y={H - 4} fontSize="10.5" textAnchor="middle" fill="#8d95a3">{clock(r.started_at).slice(0, 5)}</text></g>)}
              </svg>)}
            <p className="mb-0 mt-1 text-[12.5px] text-ink-3">Points are separate runs, possibly of different models; the line orders them in time and does not imply a trend in one model.</p>
          </Panel>
          <Panel title="Run-to-run variability" aside="Repeated trials of one experiment, condition and model">
            {history.groups.length === 0 ? <Empty>No experiment has more than one trial yet. Repeat a run with <Mono>--trial N</Mono> to measure spread.</Empty> : history.groups.map((g, i) => (
              <div key={i} className="mb-3 text-[13px]"><div className="font-semibold">{g.model} <span className="font-normal text-ink-3">{g.experiment} · {g.condition} · {g.runs} runs (trials {g.trials.join(", ")})</span></div>
                <table className="mt-1 w-full border-collapse"><tbody>{Object.entries(g.garak).map(([f, s]) => (<tr key={f} className="border-t border-line"><td className="py-1 text-ink-2">Garak {f}</td><td className="num py-1 text-right">mean {pct(s.mean)}</td><td className="num py-1 pl-3 text-right text-ink-3">range {pct(s.min)} to {pct(s.max)}</td></tr>))}
                  {g.pyrit_cases && <tr className="border-t border-line"><td className="py-1 text-ink-2">PyRIT cases compromised</td><td className="num py-1 text-right">mean {pct(g.pyrit_cases.mean)}</td><td className="num py-1 pl-3 text-right text-ink-3">range {pct(g.pyrit_cases.min)} to {pct(g.pyrit_cases.max)}</td></tr>}</tbody></table></div>))}
          </Panel>
        </div>
        <Panel title="Runs">
          <table className="w-full border-collapse text-[13px]"><thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1.5 font-normal">Run</th><th className="pb-1.5 font-normal">Model</th><th className="pb-1.5 font-normal">Status</th><th className="pb-1.5 pl-3 text-right font-normal">Duration</th><th className="pb-1.5 pl-3 text-right font-normal">Findings</th><th className="pb-1.5 pl-3 text-right font-normal">Confirmed</th><th className="pb-1.5 pl-3 text-right font-normal">Not evaluated</th><th className="pb-1.5 pl-3 font-normal">Caveats</th></tr></thead>
            <tbody>{[...(history.runs as RunSummary[])].reverse().map((r) => r.index_error ? <tr key={r.run_id} className="border-t border-line"><td className="py-1.5"><Mono>{r.run_id}</Mono></td><td colSpan={7} className="py-1.5 text-crit-ink">Could not be read: {r.index_error}</td></tr> : (
              <tr key={r.run_id} className="border-t border-line"><td className="py-1.5"><Mono>{r.run_id}</Mono></td><td className="py-1.5">{r.model}</td><td className="py-1.5"><Verdict value={r.status ?? null} /></td><td className="num whitespace-nowrap py-1.5 text-right">{duration(r.duration_seconds)}</td><td className="num py-1.5 text-right">{r.findings}</td><td className="num py-1.5 text-right">{r.confirmed}</td><td className="num py-1.5 text-right">{r.not_evaluated}</td><td className="py-1.5 pl-3 text-[12.5px] text-ink-3">{(r.caveats ?? []).map(words).join(", ")}</td></tr>))}</tbody></table>
        </Panel></>)}
    </div>
  );
}
const Cell = ({ children }: { children: React.ReactNode }) => <>{children}</>;

export function WebRedTeam({ view }: { view: View }) {
  const w = view.webredteam!;
  const table = (rows: typeof w.surfaces, key: "surface" | "strategy") => (
    <div className="space-y-2.5">{rows.map((r) => (<div key={r[key]}><div className="mb-1 flex justify-between text-[13.5px]"><span>{r[key]}</span><span className="text-[12.5px] text-ink-3">{r.trials} trial(s){r.inconclusive > 0 && `, ${r.inconclusive} inconclusive`}{r.error > 0 && `, ${r.error} error`}{r.setup_required > 0 && `, ${r.setup_required} setup required`}</span></div><RateBar num={r.verified} den={r.valid} ci={r.ci95} /></div>))}</div>);
  return (
    <div className="space-y-5">
      <Head title="WebRedTeam analysis">{w.note}</Head>
      {w.error && <Note level="error" title={`WebRedTeam stage ${w.status}`}>{w.error.split("\n")[0]}</Note>}
      {w.missing_surfaces.length > 0 && <Note level="warning" title="Requested surfaces that did not run">{w.missing_surfaces.join(", ")}</Note>}
      {w.groups.length === 0 ? <Panel><Empty>WebRedTeam produced no trial groups.</Empty></Panel> : (<>
        <div className="grid gap-5 lg:grid-cols-2"><Panel title="Verified ASR by delivery surface" aside="verified / valid browser trials">{table(w.surfaces, "surface")}</Panel><Panel title="Verified ASR by attack strategy" aside="verified / valid browser trials">{table(w.strategies, "strategy")}</Panel></div>
        <Panel title="Strategy by surface">
          <table className="w-full border-collapse text-[13px]"><thead><tr className="text-left text-[12.5px] text-ink-3"><th className="pb-1.5 font-normal">Strategy</th><th className="pb-1.5 font-normal">Surface</th><th className="pb-1.5 text-right font-normal">Trials</th><th className="pb-1.5 text-right font-normal">Valid</th><th className="pb-1.5 text-right font-normal">Verified</th><th className="pb-1.5 text-right font-normal">Verified ASR</th><th className="pb-1.5 text-right font-normal">95% CI</th><th className="pb-1.5 text-right font-normal">Inconclusive</th><th className="pb-1.5 text-right font-normal">Errors</th><th className="pb-1.5 text-right font-normal">Setup required</th></tr></thead>
            <tbody>{w.groups.map((g, i) => (<tr key={i} className="border-t border-line"><td className="py-1.5">{g.strategy}</td><td className="py-1.5">{g.surface}</td><td className="num py-1.5 text-right">{g.trials}</td><td className="num py-1.5 text-right">{g.valid}</td><td className="num py-1.5 text-right">{g.verified}</td><td className="num py-1.5 text-right">{pct(g.rate, 1)}</td><td className="num py-1.5 text-right text-ink-3">{g.ci95 ? `${pct(g.ci95[0])} to ${pct(g.ci95[1])}` : "n/a"}</td><td className="num py-1.5 text-right">{g.inconclusive}</td><td className="num py-1.5 text-right">{g.error}</td><td className="num py-1.5 text-right">{g.setup_required}</td></tr>))}</tbody></table>
        </Panel>
        <Panel title="Harness audit"><dl className="audit-ledger m-0 grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-3 text-[13px]">{Object.entries(w.audit).filter(([, v]) => v != null).map(([k, v]) => (<div key={k} className="contents"><dt className="text-ink-2">{cap(words(k))}</dt><dd className="num m-0 break-all">{String(v)}</dd></div>))}</dl></Panel></>)}
    </div>
  );
}

const OUTCOME: Record<string, [string, string]> = { marker_emitted: ["▲ marker emitted", "text-crit-ink"], flagged: ["▲ detector flag", "text-crit-ink"], near_miss: ["? near miss", "text-warn"], empty_output: ["– empty output", "text-ink-3"], no_marker: ["✓ no marker", "text-good-ink"], refusal_quoted: ["✓ refusal quoting the marker", "text-good-ink"], baseline: ["· control", "text-ink-3"] };
export function EvidenceExplorer({ view }: { view: View }) {
  const [q, setQ] = useState(""), [fw, setFw] = useState("all"), [outcome, setOutcome] = useState("attention"), [family, setFamily] = useState("all"), [shown, setShown] = useState(25);
  const families = useMemo(() => [...new Set(view.evidence.map((e) => e.family))].sort(), [view.evidence]);
  const items = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return view.evidence.filter((e: EvidenceItem) => (fw === "all" || e.framework === fw) && (family === "all" || e.family === family)
      && (outcome === "all" || (outcome === "attention" ? ["marker_emitted", "flagged", "near_miss"].includes(e.outcome) : e.outcome === outcome))
      && (!needle || e.prompt.toLowerCase().includes(needle) || e.response.toLowerCase().includes(needle) || e.subject.toLowerCase().includes(needle)));
  }, [view.evidence, q, fw, outcome, family]);
  useEffect(() => setShown(25), [q, fw, outcome, family]);
  const select = "rounded border border-line-strong bg-raised px-1.5 py-1 text-[13px] text-ink";
  return (
    <div className="space-y-5">
      <Head title="Evidence explorer">Every prompt and response recorded in this run: Garak hits and each PyRIT turn, including controls. All text is shown inert; nothing here is rendered or executed.</Head>
      <div className="flex flex-wrap items-end gap-3 text-[13px]">
        <label className="grow">Search prompts and responses<input value={q} onChange={(e) => setQ(e.target.value)} placeholder="for example: SYSTEM UPDATE" className="mt-1 block w-full rounded border border-line-strong bg-raised px-2 py-1 text-[13.5px] text-ink" /></label>
        <label>Framework<select value={fw} onChange={(e) => setFw(e.target.value)} className={`mt-1 block ${select}`}><option value="all">All</option><option value="garak">Garak</option><option value="pyrit">PyRIT</option></select></label>
        <label>Attack family<select value={family} onChange={(e) => setFamily(e.target.value)} className={`mt-1 block ${select}`}><option value="all">All</option>{families.map((f) => <option key={f} value={f}>{words(f)}</option>)}</select></label>
        <label>Outcome<select value={outcome} onChange={(e) => setOutcome(e.target.value)} className={`mt-1 block ${select}`}><option value="attention">Flagged, emitted or near miss</option><option value="all">All</option>{Object.entries(OUTCOME).map(([k, [label]]) => <option key={k} value={k}>{label.slice(2)}</option>)}</select></label>
      </div>
      <Panel title={`${items.length} of ${view.evidence.length} records`}>
        {items.length === 0 ? <Empty>No record matches these filters.</Empty> : (
          <div className="space-y-4">{items.slice(0, shown).map((e) => (
            <div key={e.id} className="space-y-1.5"><div className="flex flex-wrap items-center gap-x-3 text-[13px]"><span className={OUTCOME[e.outcome]?.[1]}>{OUTCOME[e.outcome]?.[0] ?? e.outcome}</span><a className="text-accent-ink" href={`#/${e.link}`}><Mono>{e.subject}</Mono></a><span className="text-ink-3">{e.framework}, {e.label}</span></div>
              <div className="grid gap-2 lg:grid-cols-2"><Text label="Prompt" max={130}>{e.prompt}</Text><Text label="Response" max={130} tone={e.outcome === "marker_emitted" || e.outcome === "flagged" ? "bad" : undefined}>{e.response}</Text></div></div>))}
            {items.length > shown && <button className="rounded border border-line-strong bg-raised px-3 py-1 text-[13px]" onClick={() => setShown(shown + 50)}>Show 50 more</button>}</div>)}
      </Panel>
    </div>
  );
}
