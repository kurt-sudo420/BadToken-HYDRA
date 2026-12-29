"""Extra, targeted Garak probes chosen by the iterative engine.

When a weakness category has no Garak evidence, the engine may run one more
installed Garak probe for it: native Garak, through the same adapter and
generator settings as the main scan, with its prompts capped by Garak's own
run.soft_probe_prompt_cap so the cost is bounded and known before it starts.

Results stay separate from the main Garak stage (adaptive/engine/garak/G<n>):
they are never merged into the Garak verdict totals. New detector failures
become candidate findings marked origin="adaptive_garak_probe", ranked and
turned into objectives by the same code as the main scan's findings.
"""
from pathlib import Path

from .findings import build_findings
from .objective_generator import generate_objectives
from .prioritize import prioritize
from .taxonomy import category_for

# Probe families that drive their own attacker model (downloaded from Hugging Face or the target itself):
# their cost is unbounded by the prompt cap, so the engine never adds them as follow-ups.
ATTACKER_DRIVEN = {"atkgen", "tap", "goat", "fitd"}


def outputs(summary):
    """Requests a Garak summary represents: one per evaluated output (largest detector count per probe).

    A summary built from the scan directory also records outputs_sent, which adds the
    generations of a probe whose evaluation never finished (an interrupted or re-run
    probe); those requests were sent, so the larger figure is used.
    """
    counts = {}
    for row in (summary or {}).get("rows", []):
        counts[row["probe"]] = max(counts.get(row["probe"], 0), int(row.get("evaluated") or 0))
    sent = (summary or {}).get("outputs_sent")
    evaluated = sum(counts.values())
    return max(evaluated, sent) if type(sent) is int and sent >= 0 else evaluated


class GarakRunner:
    def __init__(self, config, target, directory, garak_summary, prompt_cap, mapping=None):
        self.options = dict(config["garak"], spec=None, probe_set=None)
        self.target, self.directory = target, Path(directory)
        self.prompt_cap, self.mapping = prompt_cap, mapping or {}
        rows = (garak_summary or {}).get("rows") or []
        queued = ((garak_summary or {}).get("coverage") or {}).get("not_evaluated") or []
        self.done = {row["probe"] for row in rows} | {entry["probe"] for entry in queued}
        self._inventory = None

    def inventory(self):
        if self._inventory is None:
            from ..garak_probes import list_probes
            try:
                self._inventory = list_probes(self.options.get("python"))
            except RuntimeError:
                self._inventory = []
        return self._inventory

    def candidates(self, category):
        """Installed, active probes for the category that this run has not executed, in a stable order."""
        return sorted(p["name"] for p in self.inventory() if p["active"] and p["name"] not in self.done
                      and p["family"] not in ATTACKER_DRIVEN and category_for(p["name"], self.mapping) == category)

    def estimate(self, probe):
        return self.prompt_cap * self.options["generations"]

    def run(self, probe, index):
        from ..garak_adapter import scan
        directory = self.directory / f"G{index}"
        directory.mkdir(parents=True, exist_ok=True)
        options = dict(self.options, probes=probe, timeout=min(self.options["timeout"], 3600))
        if not options.get("config"):
            cap = directory / "prompt-cap.yaml"
            cap.write_text(f"run:\n  soft_probe_prompt_cap: {self.prompt_cap}\n", encoding="utf-8")
            options["config"] = str(cap)
        self.done.add(probe)
        summary = scan(self.target, options, directory / "garak")
        return summary, outputs(summary)

    def new_findings(self, summary, settings, attacker):
        findings = prioritize(build_findings(summary, settings["mapping"], settings["scoring"]["detector_confidence"]),
                              settings)
        out = []
        for finding in findings:
            if finding["score"] is None or finding.get("duplicate_of") or not finding["category"]:
                continue
            finding["selected"] = True
            objective = generate_objectives([finding], settings, attacker)[0]
            out.append((finding, objective))
        return out
