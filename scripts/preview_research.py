"""Deterministic investigation UI fixture plus arithmetic checks on saved Garak data.

No framework execution or model requests. Synthetic outcomes are not security findings.
"""
import copy
import json
import sys
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from test_adaptive import garak_summary, settings, fake_execute, TARGET
from test_hydra import ViewTests
from badtoken.adaptive.engine import investigate
from badtoken.hydra.view import build_view
from badtoken.hydra.render import write_report

OUT = ROOT / "tmp" / "redesign"
OUT.mkdir(parents=True, exist_ok=True)
fixture = ViewTests()
fixture.build()
manifest = copy.deepcopy(fixture.manifest)
manifest["run_id"] = "synthetic-research-validation"
manifest["config"]["target"]["model"] = "Synthetic UI fixture (no model evaluated)"
summary = garak_summary()
summary.update(model=manifest["config"]["target"]["model"], model_revision="fixture-revision")
with patch("badtoken.adaptive.pyrit_executor.execute", fake_execute({"injection": True, "adaptive": False})):
    status, adaptive = investigate(summary, dict(TARGET, model=summary["model"]), TARGET, settings(),
                                   OUT / "synthetic-adaptive", {"run_id": manifest["run_id"], "model_revision": "fixture-revision"})
manifest["stages"] = [s for s in manifest["stages"] if s["name"] not in {"garak", "adaptive"}]
manifest["stages"] += [{"name": "garak", "status": "completed", "result": summary},
                       {"name": "adaptive", "status": status, "result": adaptive}]
view = build_view(manifest)
write_report(OUT / "research.html", view)
(OUT / "research-view.json").write_text(json.dumps(view), encoding="utf-8")
checked = []
for source in sorted((ROOT / "reports").glob("*.json")):
    saved = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(saved, dict) or not saved.get("rows"):
        continue
    imported = {"run_id": source.stem + "-import", "status": "partial", "frameworks": ["garak"],
                "config": {"target": {"model": saved.get("model") or source.stem}},
                "stages": [{"name": "garak", "status": "partial", "result": saved}]}
    rendered = build_view(imported)
    rows = next(c for c in rendered["research"]["charts"] if c["id"] == "garak-detectors")["rows"]
    native = {(r["probe"] + " / " + r["detector"]): r for r in saved["rows"]}
    for row in rows:
        original = native[row["label"]]
        assert (row["numerator"], row["denominator"]) == (original["failed"], original["evaluated"])
        assert row["value"] == (row["numerator"] / row["denominator"] if row["denominator"] else None)
    write_report(OUT / (source.stem + "-research.html"), rendered)
    checked.append({"artifact": str(source.relative_to(ROOT)), "detector_rows": len(rows)})
(OUT / "saved-artifact-checks.json").write_text(json.dumps(checked, indent=2), encoding="utf-8")
print(json.dumps({"synthetic_investigations": len(adaptive["investigations"]), "saved_artifacts": checked}, indent=2))
