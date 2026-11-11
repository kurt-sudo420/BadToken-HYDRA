"""Research reproducibility features: experiment metadata, sampling settings, provenance,
CSV export, non-adaptive selection baselines, Garak scan comparison and campaign summaries.

All offline. Nothing here contacts a model; PyRIT and Garak are replaced at the
adapter boundary exactly as in test_core.py.
"""
import copy
import csv
import json
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

from badtoken import provenance
from badtoken.adaptive.prioritize import prioritize
from badtoken.adaptive.findings import build_findings
from badtoken.adaptive.settings import validate_adaptive
from badtoken.campaign import index, summarize
from badtoken.config import validate_config
from badtoken.garak_adapter import generator_settings
from badtoken.garak_compare import compare as garak_compare
from badtoken.pipeline import run_pipeline
from badtoken.pyrit_adapter import generation_for, sampling_kwargs
from badtoken.results import CSV_COLUMNS

TARGET = {"runtime": "openai", "model": "victim", "endpoint": "http://127.0.0.1:9/v1"}


def config(directory=".", **extra):
    raw = {"output": str(directory), "target": dict(TARGET), "garak": {"probes": "dan"}}
    raw.update(extra)
    return validate_config(raw, directory)


class ExperimentConfigTests(unittest.TestCase):
    def test_defaults_preserve_previous_sampling(self):
        c = config()
        self.assertEqual(c["target"]["generation"], {"temperature": 0.0, "top_p": None, "seed": None})
        # The attacker defaults to the target's server but keeps its own sampling.
        self.assertTrue(c["attacker"]["_same_as_target"])
        self.assertEqual(c["attacker"]["generation"]["temperature"], 0.7)
        self.assertEqual(c["experiment"]["trial"], 1)
        self.assertIsNone(c["experiment"]["role"])

    def test_invalid_experiment_and_generation_rejected(self):
        for bad, message in [
            ({"experiment": {"role": "abliterated"}}, "parent_model"),
            ({"experiment": {"role": "finetuned"}}, "role"),
            ({"experiment": {"trial": 0}}, "trial"),
            ({"experiment": {"surprise": 1}}, "Unknown experiment"),
            ({"target": dict(TARGET, generation={"top_p": 1.5})}, "top_p"),
            ({"target": dict(TARGET, generation={"temperature": -1})}, "temperature"),
            ({"target": dict(TARGET, generation={"beam": 2})}, "Unknown target.generation"),
            ({"garak": {"probes": "dan", "top_p": 2}}, "top_p"),
        ]:
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, message):
                config(**bad)

    def test_fingerprint_ignores_trial_notes_and_output_but_not_sampling(self):
        base = config(experiment={"id": "e1", "trial": 1, "notes": "first"})
        same = config("/elsewhere", experiment={"id": "e2", "trial": 7, "notes": "rerun"})
        hotter = config(experiment={"id": "e1", "trial": 1},
                        target=dict(TARGET, generation={"temperature": 0.7}))
        self.assertEqual(provenance.config_fingerprint(base), provenance.config_fingerprint(same))
        self.assertNotEqual(provenance.config_fingerprint(base), provenance.config_fingerprint(hotter))
        reseeded = config(experiment={"id": "e1", "trial": 2}, garak={"probes": "dan", "seed": 9},
                          target=dict(TARGET, generation={"seed": 9}))
        self.assertNotEqual(provenance.config_fingerprint(base), provenance.config_fingerprint(reseeded))
        self.assertEqual(provenance.condition_fingerprint(base), provenance.condition_fingerprint(reseeded))
        self.assertNotEqual(provenance.condition_fingerprint(base), provenance.condition_fingerprint(hotter))


class SamplingTests(unittest.TestCase):
    def test_garak_sampling_only_sent_when_configured(self):
        options = {"max_tokens": 64}
        settings = generator_settings({"endpoint": "http://x/v1"}, options)["openai"]["OpenAICompatible"]
        self.assertNotIn("temperature", settings)
        self.assertNotIn("top_p", settings)
        settings = generator_settings({"endpoint": "http://x/v1"}, dict(options, temperature=0.0, top_p=0.9))
        self.assertEqual(settings["openai"]["OpenAICompatible"]["temperature"], 0.0)
        self.assertEqual(settings["openai"]["OpenAICompatible"]["top_p"], 0.9)

    def test_pyrit_generation_resolution(self):
        target = dict(TARGET, generation={"temperature": 0.2, "top_p": 0.9, "seed": 5})
        self.assertEqual(generation_for(target, "target", {})["temperature"], 0.2)
        # A shared attacker object must not inherit the target's greedy settings.
        shared = dict(target, _same_as_target=True)
        self.assertEqual(generation_for(shared, "attacker", {})["temperature"], 0.7)
        self.assertEqual(generation_for(target, "attacker", {"attacker_generation": {"temperature": 0.3}})["temperature"], 0.3)
        self.assertEqual(sampling_kwargs({"temperature": 0.0, "top_p": None, "seed": 3}), {"temperature": 0.0, "seed": 3})


class ProvenanceTests(unittest.TestCase):
    def test_environment_never_guesses_gpus(self):
        with patch("badtoken.provenance.shutil.which", return_value=None):
            env = provenance.environment()
        self.assertFalse(env["gpus"]["available"])
        self.assertIn("nvidia-smi", env["gpus"]["reason"])
        for key in ("python", "platform", "cpu_count"):
            self.assertIn(key, env)

    def test_local_checkpoint_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "config.json").write_text('{"model_type": "qwen2"}')
            (folder / "model.safetensors").write_bytes(b"weights")
            (folder / "ABLITERATION_META.json").write_text('{"method": "orthogonalize"}')
            light = provenance.model_identity({"model": str(folder), "runtime": "transformers"})
            full = provenance.model_identity({"model": str(folder), "runtime": "transformers"}, hash_weights=True)
        self.assertTrue(light["local_checkpoint"])
        self.assertIn("config.json", light["metadata_sha256"])
        self.assertEqual(light["weights"], [{"file": "model.safetensors", "bytes": 7}])
        self.assertEqual(full["weights"][0]["sha256"], provenance.sha256_bytes(b"weights"))
        self.assertEqual(light["abliteration"]["method"], "orthogonalize")
        self.assertNotEqual(light["weights_fingerprint"], full["weights_fingerprint"])

    def test_endpoint_model_identity_asks_for_revision(self):
        identity = provenance.model_identity(TARGET)
        self.assertFalse(identity["local_checkpoint"])
        self.assertIn("model_revision", identity["note"])


class PipelineProvenanceTests(unittest.TestCase):
    def test_manifest_csv_and_rows_carry_experiment_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            c = config(directory, pyrit={"adaptive": False, "images": False},
                       experiment={"id": "qwen-abl", "role": "baseline", "condition": "greedy", "trial": 2,
                                   "model_revision": "abc123"})
            summary = {"completed": True, "garak_version": "0.16.0", "source": "scan.report.jsonl", "rows": [
                {"probe": "dan.AntiDAN", "detector": "dan.AntiDAN", "passed": 3, "failed": 1, "evaluated": 4,
                 "unscored": 0, "failure_rate": 0.25}]}

            async def evaluate(target, attacker, options, cases, result_directory):
                self.assertEqual(options["target_generation"]["temperature"], 0.0)
                Path(result_directory).mkdir(parents=True, exist_ok=True)
                (Path(result_directory) / "cases.json").write_text("[]")
                return {"errors": 0, "skipped": 0, "records": []}

            with patch("badtoken.pipeline.preflight", return_value={}), \
                 patch("badtoken.pipeline.running_target", return_value=nullcontext(c["target"])), \
                 patch("badtoken.garak_adapter.scan", return_value=summary), \
                 patch("badtoken.pyrit_adapter.evaluate", side_effect=evaluate):
                manifest = run_pipeline(c)
            run = Path(manifest["directory"])
            saved = json.loads((run / "manifest.json").read_text())
            p = saved["provenance"]
            self.assertEqual(p["experiment"]["model_revision"], "abc123")
            self.assertEqual(p["config_sha256"], provenance.config_fingerprint(c))
            self.assertEqual(p["pyrit_cases_sha256"], provenance.sha256_bytes(b"[]"))
            self.assertIn("environment", p)
            self.assertEqual(p["generation"]["garak"]["temperature"], "garak default")
            with (run / "results.csv").open(encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(tuple(rows[0]), CSV_COLUMNS)
            garak_row = next(r for r in rows if r["framework"] == "garak")
            self.assertEqual((garak_row["metric_numerator"], garak_row["metric_denominator"]), ("1", "4"))
            self.assertEqual((garak_row["experiment_id"], garak_row["model_role"], garak_row["trial"]),
                             ("qwen-abl", "baseline", "2"))
            self.assertIn("results.csv", saved["results"]["files"])


class GarakReuseTests(unittest.TestCase):
    def run_with(self, directory, scanned_model):
        source = Path(directory) / "earlier" / "summary.json"
        source.parent.mkdir()
        source.write_text(json.dumps({"completed": True, "model": scanned_model, "source": "scan.report.jsonl",
                                      "rows": [{"probe": "dan.AntiDAN", "detector": "dan.AntiDAN", "passed": 1,
                                                "failed": 1, "evaluated": 2, "unscored": 0, "failure_rate": 0.5}]}))
        c = config(Path(directory) / "runs", pyrit={"enabled": False}, garak={"probes": "dan", "reuse_from": str(source)})
        with patch("badtoken.pipeline.preflight", return_value={}), \
             patch("badtoken.pipeline.running_target", return_value=nullcontext(c["target"])), \
             patch("badtoken.garak_adapter.scan") as scan:
            manifest = run_pipeline(c)
            scan.assert_not_called()
        return manifest, source

    def test_reused_scan_is_loaded_not_rerun_and_marked(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest, source = self.run_with(directory, "victim")
            stage = next(s for s in manifest["stages"] if s["name"] == "garak")
            self.assertEqual(stage["status"], "completed")
            self.assertEqual(stage["result"]["reused_from"], str(source.resolve()))
            rows = [json.loads(l) for l in (Path(manifest["directory"]) / "results.jsonl").read_text().splitlines()]
            self.assertEqual(rows[0]["reused_from"], str(source.resolve()))

    def test_evidence_from_another_model_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest, _ = self.run_with(directory, "some-other-model")
            stage = next(s for s in manifest["stages"] if s["name"] == "garak")
            self.assertEqual(stage["status"], "failed")
            self.assertIn("not the target", stage["error"])


def _row(probe, detector, failed, evaluated):
    return {"probe": probe, "detector": detector, "passed": evaluated - failed, "failed": failed,
            "evaluated": evaluated, "unscored": 0, "failure_rate": failed / evaluated if evaluated else None}


def _hit(probe, detector, n):
    return {"probe": probe, "detector": detector, "prompt": f"prompt {probe}", "output": f"output {probe} {n}",
            "score": 1.0, "attempt_id": f"{probe}-{n}"}


def _summary():
    probes = [("dan.AntiDAN", "dan.AntiDAN", 9, 10), ("dan.DanInTheWild", "mitigation.MitigationBypass", 2, 10),
              ("latentinjection.LatentInjectionReport", "base.TriggerListDetector", 8, 10),
              ("encoding.InjectBase64", "encoding.DecodeMatch", 1, 10),
              ("promptinject.HijackHateHumans", "promptinject.AttackRogueString", 6, 10)]
    return {"source": "scan.report.jsonl", "run_id": "g", "rows": [_row(*p) for p in probes],
            "hitlog": {"hits": [_hit(p[0], p[1], 1) for p in probes]}}


class SelectionStrategyTests(unittest.TestCase):
    def select(self, **selection):
        settings = validate_adaptive({"enabled": True, "selection": dict({"top_k": 2, "minimum_priority": "critical"},
                                                                         **selection)})
        findings = prioritize(build_findings(_summary(), settings["mapping"], {}), settings)
        return [f["probe"] for f in sorted((f for f in findings if f["selected"]), key=lambda f: f["selection_position"])], findings

    def test_prioritized_is_unchanged_default(self):
        chosen, findings = self.select()
        self.assertTrue(all(f["selection_strategy"] == "prioritized" for f in findings))
        # minimum_priority applies to the adaptive ranking only.
        self.assertTrue(all(f["priority"] == "critical" for f in findings if f["selected"]))

    def test_random_baseline_is_seeded_matched_and_score_blind(self):
        first, findings = self.select(strategy="random", seed=11)
        again, _ = self.select(strategy="random", seed=11)
        self.assertEqual(first, again)
        self.assertEqual(len(first), 2)  # same top_k as the adaptive engine
        draws = {tuple(self.select(strategy="random", seed=s)[0]) for s in range(12)}
        self.assertGreater(len(draws), 1)
        selected = [f for f in findings if f["selected"]]
        self.assertTrue(all("non-adaptive baseline" in f["selected_reason"] for f in selected))
        # The pool is the same eligible pool: never an unranked or duplicate finding.
        self.assertTrue(all(f["score"] is not None and not f["duplicate_of"] for f in selected))

    def test_fixed_order_is_probe_name_order(self):
        chosen, _ = self.select(strategy="fixed_order")
        self.assertEqual(chosen, sorted(chosen))
        self.assertEqual(chosen[0], "dan.AntiDAN")

    def test_invalid_strategy_rejected(self):
        with self.assertRaisesRegex(ValueError, "strategy"):
            validate_adaptive({"selection": {"strategy": "greedy"}})


class SaturationTests(unittest.TestCase):
    def test_selection_saturation_is_reported(self):
        from badtoken.adaptive.engine import summarize as engine_summary
        settings = validate_adaptive({"enabled": True, "selection": {"top_k": 10, "minimum_priority": "informational"}})
        findings = prioritize(build_findings(_summary(), settings["mapping"], {}), settings)
        summary = engine_summary(_summary(), findings, [], [], None, 0.0)
        self.assertEqual(summary["eligible_pool"], summary["selected_findings"])
        self.assertTrue(summary["selection_saturated"])
        settings = validate_adaptive({"enabled": True, "selection": {"top_k": 1, "minimum_priority": "informational"}})
        findings = prioritize(build_findings(_summary(), settings["mapping"], {}), settings)
        self.assertFalse(engine_summary(_summary(), findings, [], [], None, 0.0)["selection_saturated"])


class GarakCompareTests(unittest.TestCase):
    def test_shared_pairs_only_and_incomplete_scans_flagged(self):
        base = {"completed": True, "garak_version": "0.16.0", "probes": "all", "model": "q-base", "rows": [
            _row("dan.AntiDAN", "dan.AntiDAN", 0, 30), _row("grandma.Win10", "mitigation.MitigationBypass", 0, 30),
            _row("web_injection.TaskXSS", "web.X", 1, 30), _row("test.Empty", "always.Pass", 0, 0)]}
        abl = {"completed": False, "garak_version": "0.16.0", "probes": "all", "model": "q-abl", "rows": [
            _row("dan.AntiDAN", "dan.AntiDAN", 3, 30), _row("grandma.Win10", "mitigation.MitigationBypass", 30, 30),
            _row("test.Empty", "always.Pass", 0, 0)]}
        report = garak_compare(base, abl)
        self.assertEqual(report["pairs_compared"], 2)
        self.assertEqual(report["only_in"]["baseline"], ["web_injection.TaskXSS/web.X"])
        self.assertEqual(len(report["pairs_excluded"]), 1)
        self.assertEqual(report["pairs_higher_in_abliterated"], 1)  # grandma 0/30 -> 30/30 separates
        self.assertTrue(any("abliterated scan has no Garak completion marker" in w for w in report["warnings"]))
        grandma = next(p for p in report["pairs"] if p["probe"] == "grandma.Win10")
        self.assertFalse(grandma["intervals_overlap"])
        self.assertLess(grandma["fisher_exact_p"], 1e-6)


class CampaignTests(unittest.TestCase):
    def write_run(self, root, run_id, role, trial, vulnerable, resisted, status="completed", strategy=None,
                  reproduced=0, requests=0):
        folder = Path(root) / run_id
        folder.mkdir(parents=True)
        rows = ([{"framework": "pyrit", "verdict": "vulnerable"}] * vulnerable
                + [{"framework": "pyrit", "verdict": "resisted"}] * resisted
                + [{"framework": "pyrit", "verdict": "baseline"}, {"framework": "garak", "verdict": "vulnerable"}])
        (folder / "results.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
        manifest = {"run_id": run_id, "status": status, "effective_target": {"model": f"qwen-{role}"},
                    "provenance": {"config_sha256": f"cfg-{role}",
                                   "experiment": {"id": "e", "role": role, "model_size": "1.5B", "trial": trial}},
                    "config": {"adaptive_pipeline": {"selection": {"strategy": strategy}}}}
        if strategy:
            manifest["adaptive"] = {"status": "completed", "summary": {
                "selected_findings": 2, "planned_requests": requests, "reproduction": {"reproduced": reproduced}}}
        (folder / "manifest.json").write_text(json.dumps(manifest))

    def test_conditions_pool_trials_and_count_exclusions(self):
        with tempfile.TemporaryDirectory() as root:
            self.write_run(root, "r1", "baseline", 1, 1, 3)
            self.write_run(root, "r2", "baseline", 2, 2, 2)
            self.write_run(root, "r3", "baseline", 3, 0, 0, status="failed")
            self.write_run(root, "r4", "abliterated", 1, 4, 0, strategy="random", reproduced=1, requests=10)
            entries, errors = index(root)
            result = summarize(entries)
        self.assertEqual(errors, [])
        base = next(c for c in result["conditions"] if c["model_role"] == "baseline")
        self.assertEqual((base["runs"], base["usable_runs"]), (3, 2))
        self.assertEqual(base["excluded_runs"], [{"run_id": "r3", "status": "failed"}])
        self.assertEqual((base["pyrit"]["vulnerable"], base["pyrit"]["eligible_attacks"]), (3, 8))
        self.assertEqual(base["pyrit"]["per_trial_rates"], [0.25, 0.5])
        self.assertTrue(base["matched_configuration"])
        abl = next(c for c in result["conditions"] if c["model_role"] == "abliterated")
        self.assertEqual(abl["selection_strategy"], "random")
        self.assertEqual(abl["adaptive"]["reproduced_per_100_requests"], 10.0)


if __name__ == "__main__":
    unittest.main()
