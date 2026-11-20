import type { ResearchChart } from "./types";

const xml = (value: unknown) => String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" }[c]!));
const csv = (value: unknown) => {
  let text = String(value ?? "");
  if (typeof value === "string" && /^[=+@\-\t\r]/.test(text)) text = "'" + text;
  return '"' + text.replace(/"/g, '""') + '"';
};

export function chartCsv(chart: ResearchChart, run: string): string {
  const headers = ["run_id", "chart", "label", "numerator", "denominator", "value", "ci95_low", "ci95_high", "unit", "definition", "methodology"];
  return [headers.map(csv).join(","), ...chart.rows.map(r => [run, chart.id, r.label, r.numerator, r.denominator, r.value, r.ci95?.[0], r.ci95?.[1], r.unit, r.definition, chart.methodology].map(csv).join(","))].join("\r\n");
}

/** Standalone, paginated SVG with full labels, counts and methodology. */
export function chartSvg(chart: ResearchChart, run: string, page = 0): string {
  const rows = chart.rows.slice(page * 20, (page + 1) * 20);
  const wrap = (text: string, max: number) => text.match(new RegExp('.{1,' + max + '}(?:\\s|$)|.{1,' + max + '}', 'g')) || [''];
  let cursor = 105;
  const positioned = rows.map(row => { const labels = wrap(row.label, 44); const y = cursor; cursor += Math.max(55, labels.length * 17 + 12); return { row, labels, y }; });
  const notes = [...wrap(chart.definition, 145), ...wrap(chart.methodology, 145)];
  const width = 1200, height = cursor + 35 + notes.length * 17;
  const metadata = { schema: "hydra.chart/2.1", run_id: run, ...chart, page: page + 1, page_size: 20, exported_rows: rows };
  const footer = notes.map((line, i) => '<text x="24" y="' + (cursor + 20 + i * 17) + '" font-size="12">' + xml(line) + '</text>').join('');
  const bars = positioned.map(({ row: r, labels, y }) => labels.map((label, i) => '<text x="24" y="' + (y + 14 + i * 17) + '" font-size="13">' + xml(label) + '</text>').join('') +
    '<rect x="400" y="' + y + '" width="' + (570 * (r.value ?? 0)) + '" height="17" fill="#237c80"/>' +
    (r.ci95 ? '<line x1="' + (400 + 570 * r.ci95[0]) + '" x2="' + (400 + 570 * r.ci95[1]) + '" y1="' + (y + 9) + '" y2="' + (y + 9) + '" stroke="#19303c" stroke-width="2"/>' : '') +
    '<text x="1000" y="' + (y + 14) + '" font-size="13">' + (r.value == null ? 'n/a' : (r.value * 100).toFixed(1) + '%') + '</text>' +
    '<text x="400" y="' + (y + 34) + '" font-size="12">' + r.numerator + ' / ' + r.denominator + (r.ci95 ? ' · 95% CI ' + (100 * r.ci95[0]).toFixed(1) + '–' + (100 * r.ci95[1]).toFixed(1) + '%' : ' · no interval') + '</text>').join('');
  const grid = [0, 0.5, 1].map(v => '<line x1="' + (400 + 570 * v) + '" x2="' + (400 + 570 * v) + '" y1="92" y2="' + cursor + '" stroke="#d8e1e5"/><text x="' + (400 + 570 * v) + '" y="85" font-size="12">' + v * 100 + '%</text>').join('');
  return '<svg xmlns="http://www.w3.org/2000/svg" width="' + width + '" height="' + height + '" viewBox="0 0 ' + width + ' ' + height + '" role="img" aria-label="' + xml(chart.title) + '"><title>' + xml(chart.title) + '</title><desc>' + xml(chart.definition) + '</desc><metadata>' + xml(JSON.stringify(metadata)) + '</metadata><rect width="100%" height="100%" fill="#ffffff"/><g font-family="Arial, sans-serif" fill="#19303c"><text x="24" y="36" font-size="23" font-weight="bold">' + xml(chart.title) + '</text><text x="24" y="60" font-size="12">Run ' + xml(run) + ' · ' + xml(chart.unit) + ' · page ' + (page + 1) + '/' + Math.max(1, Math.ceil(chart.rows.length / 20)) + '</text>' + grid + bars + footer + '</g></svg>';
}

export function download(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob), a = document.createElement("a");
  a.href = url; a.download = filename; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function exportChart(chart: ResearchChart, run: string, format: "svg" | "png" | "csv" | "json", page = 0) {
  const filename = `hydra-${chart.id}${format === "svg" || format === "png" ? `-page-${page + 1}` : ""}.${format}`;
  if (format === "json") return download(new Blob([JSON.stringify({ schema: "hydra.chart/2.1", run_id: run, ...chart }, null, 2)], { type: "application/json" }), filename);
  if (format === "csv") return download(new Blob([chartCsv(chart, run)], { type: "text/csv;charset=utf-8" }), filename);
  const svg = new Blob([chartSvg(chart, run, page)], { type: "image/svg+xml;charset=utf-8" });
  if (format === "svg") return download(svg, filename);
  const url = URL.createObjectURL(svg);
  try {
    const img = new Image();
    await new Promise<void>((resolve, reject) => { img.onload = () => resolve(); img.onerror = () => reject(new Error("Chart image could not be rendered")); img.src = url; });
    const canvas = document.createElement("canvas");
    canvas.width = img.width * 2; canvas.height = img.height * 2;
    canvas.getContext("2d")!.drawImage(img, 0, 0, canvas.width, canvas.height);
    const png = await new Promise<Blob>((resolve, reject) => canvas.toBlob(blob => blob ? resolve(blob) : reject(new Error("PNG export failed")), "image/png"));
    download(png, filename);
  } finally { URL.revokeObjectURL(url); }
}
