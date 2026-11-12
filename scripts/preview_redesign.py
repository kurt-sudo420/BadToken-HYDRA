"""Build deterministic, explicitly synthetic reports for UI review (no model calls).

Run from the repository root: python scripts/preview_redesign.py
The separate recorded report imports existing Garak counts without adding PyRIT results.
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from test_hydra import ViewTests, CompareTests
from test_webredteam_stage import fixture_summary
from badtoken.hydra.view import build_view
from badtoken.hydra.compare import compare_views
from badtoken.hydra.render import render_html, write_report
from badtoken.hydra.pdf import write_reports
from badtoken.hydra.store import history

OUT = ROOT / "tmp" / "redesign"
OUT.mkdir(parents=True, exist_ok=True)
fixture = ViewTests()
fixture.build()
manifest = copy.deepcopy(fixture.manifest)
manifest["run_id"] = "synthetic-design-validation"
manifest["config"]["target"]["model"] = "HYDRA / synthetic fixture"
manifest["provenance"]["experiment"]["id"] = "UI validation only; not a model assessment"
manifest["frameworks"].append("webredteam")
manifest["stages"].append({"name": "webredteam", "status": "completed", "result": fixture_summary()})
manifest["stages"].append({"name": "adaptive", "status": "completed", "result": {"status": "no_candidates", "status_reason": "Synthetic empty-state validation", "findings": [], "investigations": []}})
view = build_view(manifest)
a, b = CompareTests().pair()
comparison = compare_views(a, b)
for trial in (1, 2):
    run = copy.deepcopy(manifest)
    run["run_id"] = f"synthetic-trial-{trial}"
    run["provenance"]["experiment"].update(trial=trial, condition="synthetic")
    target = OUT / "runs" / run["run_id"]
    target.mkdir(parents=True, exist_ok=True)
    (target / "manifest.json").write_text(json.dumps(run), encoding="utf-8")
write_report(OUT / "fixture.html", view, comparison=comparison, history=history(OUT / "runs"))
(OUT / "fixture-view.json").write_text(json.dumps(view), encoding="utf-8")
(OUT / "dashboard.html").write_text(render_html(connect="'self'")[0], encoding="utf-8")
hostile = copy.deepcopy(view)
hostile["findings"][0]["evidence"][0]["response"] = '<script>window.__hydra_xss=1</script><img src=x onerror="window.__hydra_xss=2">'
write_report(OUT / "hostile.html", hostile)
write_reports(view, OUT, comparison=comparison, pdf=False)

recorded = json.loads((ROOT / "reports/qwen1.5b-base.json").read_text(encoding="utf-8"))
manifest = {
    "run_id": "qwen1.5b-base-import", "status": "partial", "frameworks": ["garak"],
    "config": {"target": {"model": "Qwen2.5 / 1.5B", "runtime": "Imported Garak report"}},
    "provenance": {"experiment": {"notes": "Imported from reports/qwen1.5b-base.json. Original run metadata unavailable."}},
    "stages": [{"name": "garak", "status": "partial", "result": recorded}],
}
write_report(OUT / "recorded.html", build_view(manifest))
print(f"Preview reports: {OUT}")
