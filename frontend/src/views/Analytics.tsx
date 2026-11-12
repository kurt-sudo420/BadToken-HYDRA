import { useState } from "react";
import type { View } from "../types";
import { Empty, Panel } from "../ui";
import { FamilyPlot, PageHeader } from "../components/Instrument";
import { exportChart } from "../chartExport";

export function Analytics({ view }: { view: View }) {
  const charts = view.research?.charts ?? [];
  const [selected, setSelected] = useState(charts[0]?.id ?? "");
  const [page, setPage] = useState(0), [error, setError] = useState("");
  const chart = charts.find(c => c.id === selected) ?? charts[0];
  return <div className="space-y-5"><PageHeader number="Research" title="Research analytics">Inspect exact counts, eligibility rules, and framework-specific measurements. Export full datasets or the current chart page.</PageHeader>
    {!chart ? <Empty>No research datasets are available in this report.</Empty> : <>
      <label className="block text-[13px]">Measurement<select className="ml-3 max-w-full rounded border border-line bg-surface p-2 text-ink" value={chart.id} onChange={e => { setSelected(e.target.value); setPage(0); setError(""); }}>{charts.map(c => <option key={c.id} value={c.id}>{c.title}</option>)}</select></label>
      <Panel title={chart.title} aside={chart.unit}>
        <p className="text-ink-2">{chart.definition}</p>
        <div className="mb-4 flex flex-wrap gap-2" aria-label="Export research chart">{(["svg", "png", "csv", "json"] as const).map(format => <button key={format} className="rounded border border-line-strong px-3 py-1.5 text-[12px]" onClick={() => exportChart(chart, view.run.id, format, page).catch(e => setError(String(e)))}>Export {format.toUpperCase()}</button>)}</div>
        {error && <p role="alert" className="text-crit-ink">{error}</p>}
        <FamilyPlot label={chart.title} caption={chart.methodology} countLabel={chart.unit} rows={chart.rows.slice(page * 20, (page + 1) * 20).map(r => ({ name: r.label, numerator: r.numerator, denominator: r.denominator, ci: r.ci95 }))} />
        {chart.rows.length > 20 && <div className="flex gap-4 text-[13px]"><button disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button><span>Page {page + 1} / {Math.ceil(chart.rows.length / 20)}</span><button disabled={(page + 1) * 20 >= chart.rows.length} onClick={() => setPage(page + 1)}>Next</button></div>}
        <p className="plot-method">SVG and PNG export the current page. CSV and JSON include every row, exact counts, definitions, and methodology. PNG is rendered at twice the SVG dimensions.</p>
      </Panel>
    </>}</div>;
}
