"""Extra, targeted Garak probes chosen by the iterative engine.

When a weakness category has no Garak evidence, the engine may run one more
installed Garak probe for it: native Garak, through the same adapter and
generator settings as the main scan, with its prompts capped by Garak's own
run.soft_probe_prompt_cap so the cost is bounded and known before it starts.
A user garak.config is merged, not replaced: its keys are kept and the cap is
the smaller of its own soft_probe_prompt_cap and loop.garak_prompt_cap. When
that file cannot be read, no follow-up probe runs (its cost would be unknown).

Results stay separate from the main Garak stage (adaptive/engine/garak/G<n>):
they are never merged into the Garak verdict totals. New detector failures
become candidate findings marked origin="adaptive_garak_probe", ranked and
turned into objectives by the same code as the main scan's findings.
"""
import json
import subprocess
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


def _exponent_floats(value):
    """Floats whose JSON spelling has an exponent, which YAML 1.1 (PyYAML) can read back as a string."""
    if isinstance(value, float):
        return "e" in json.dumps(value).lower()
    if isinstance(value, dict):
        return any(_exponent_floats(v) for v in value.values())
    if isinstance(value, list):
        return any(_exponent_floats(v) for v in value)
    return False


def config_text(config):
    """The merged Garak config as YAML text Garak reads back unchanged; ValueError when it cannot be.

    With PyYAML this is a YAML dump. Without it the file is JSON, which is YAML, but only when JSON's spelling
    round-trips through a YAML 1.1 reader: Infinity/NaN and exponent floats (1e-05) would come back as
    strings, so such configs are refused rather than silently changed. Text is written unescaped, so a
    character outside the Basic Multilingual Plane is not split into a surrogate pair.
    """
    try:
        import yaml
    except ImportError:
        yaml = None
    if yaml is not None:
        try:
            return yaml.safe_dump(config, sort_keys=True, allow_unicode=True, default_flow_style=False)
        except yaml.YAMLError as exc:
            raise ValueError(str(exc)) from exc
    try:
        text = json.dumps(config, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{exc}; install PyYAML to keep such values") from exc
    if _exponent_floats(config):
        raise ValueError("a number in exponent form (such as 1e-05) would be read back as text without PyYAML; "
                         "write it as a decimal or install PyYAML")
    return text + "\n"


class GarakRunner:
    def __init__(self, config, target, directory, garak_summary, prompt_cap, mapping=None):
        self.options = dict(config["garak"], spec=None, probe_set=None)
        self.target, self.directory = target, Path(directory)
        self.prompt_cap, self.mapping = prompt_cap, mapping or {}
        rows = (garak_summary or {}).get("rows") or []
        queued = ((garak_summary or {}).get("coverage") or {}).get("not_evaluated") or []
        self.done = {row["probe"] for row in rows} | {entry["probe"] for entry in queued}
        self._inventory = None
        self._cap = None  # (Garak config with the prompt cap, effective cap, problem), built once
        self._text = ""   # that config as the YAML file Garak reads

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

    def _read_user_config(self, path):
        """The user's garak.config as a mapping; ValueError says why it cannot be read."""
        try:
            text = Path(path).read_text(encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"garak.config {path!r} is not a file this run can read ({type(exc).__name__}); "
                             "a named Garak config cannot be merged") from exc
        try:
            import yaml
        except ImportError:
            yaml = None
        try:
            if yaml is not None:
                data = yaml.safe_load(text)
            else:
                # Garak itself needs PyYAML, so its interpreter can read the file when this one cannot.
                from ..garak_adapter import interpreter
                done = subprocess.run([interpreter(self.options), "-c", "import json, sys, yaml; print(json.dumps("
                                       "yaml.safe_load(open(sys.argv[1], encoding='utf-8'))))", str(path)],
                                      capture_output=True, text=True, timeout=120)
                if done.returncode:
                    raise ValueError((done.stderr or "").strip().splitlines()[-1:] or "PyYAML unavailable")
                data = json.loads(done.stdout)
        except Exception as exc:
            raise ValueError(f"garak.config {path!r} could not be parsed ({type(exc).__name__}: {exc})") from exc
        data = {} if data is None else data
        if not isinstance(data, dict) or not isinstance(data.get("run") or {}, dict):
            raise ValueError(f"garak.config {path!r} is not a Garak config mapping with a `run` mapping")
        return data

    def capped_config(self):
        """(config, effective cap, None), or (None, None, reason) when the prompt cap cannot be applied.

        The user's garak.config is kept and merged: every key stays, and run.soft_probe_prompt_cap becomes
        the smaller of the user's value and loop.garak_prompt_cap, so estimate() is an upper bound.
        """
        if self._cap is None:
            config, cap, problem = {}, self.prompt_cap, None
            if self.options.get("config"):
                try:
                    config = self._read_user_config(self.options["config"])
                except ValueError as exc:
                    config, cap, problem = None, None, str(exc)
            if config is not None:
                run = dict(config.get("run") or {})
                existing = run.get("soft_probe_prompt_cap")
                if type(existing) is int and existing > 0:
                    cap = min(existing, cap)
                run["soft_probe_prompt_cap"] = cap
                config = dict(config, run=run)
                buffs = self._buffs(config)
                if buffs:
                    config, cap, problem = None, None, (
                        f"Garak buffs are set ({buffs}); each buff adds transformed copies of every prompt, so "
                        "run.soft_probe_prompt_cap no longer bounds the requests sent")
            if config is not None:
                try:
                    self._text = config_text(config)
                except ValueError as exc:
                    config, cap, problem = None, None, (f"garak.config {self.options['config']!r} holds values that "
                                                        f"cannot be rewritten ({exc})")
            self._cap = (config, cap, problem)
        return self._cap

    def _buffs(self, config):
        """Where buffs are enabled for a follow-up, or "" (plugins.buff_spec, or --buffs in garak.extra_args)."""
        found = []
        plugins = config.get("plugins")
        if isinstance(plugins, dict) and plugins.get("buff_spec"):
            found.append(f"plugins.buff_spec {plugins['buff_spec']!r} in garak.config")
        args = [str(a) for a in self.options.get("extra_args") or []]
        if any(a.split("=", 1)[0] in {"--buffs", "-b"} or (a.startswith("-b") and not a.startswith("--"))
               for a in args):
            found.append("--buffs in garak.extra_args")
        return "; ".join(found)

    def unavailable(self):
        """Why no follow-up probe can run with a known cost, or None."""
        problem = self.capped_config()[2]
        return None if problem is None else ("the follow-up's prompt cap cannot be applied: " + problem
                                             + ". Its cost would be unbounded, so no extra Garak probe runs")

    def estimate(self, probe):
        cap = self.capped_config()[1]
        return None if cap is None else cap * self.options["generations"]

    def run(self, probe, index):
        from ..garak_adapter import scan
        config, _, problem = self.capped_config()
        if problem:
            raise RuntimeError(self.unavailable())
        directory = self.directory / f"G{index}"
        directory.mkdir(parents=True, exist_ok=True)
        options = dict(self.options, probes=probe, timeout=min(self.options["timeout"], 3600))
        cap = directory / "prompt-cap.yaml"
        cap.write_text(self._text, encoding="utf-8")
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
