"""Generate one validated BadToken configuration per model x trial x selection strategy.

    python scripts/make_campaign.py campaigns/qwen2.5-abliteration/campaign.json

Writes <campaign>/configs/<size>-<role>/trial-<n>/<strategy>.json and
<campaign>/jobs.tsv (one line per model x trial, the unit a Slurm array task
runs). Nothing is executed and no model is contacted. Every generated file is
checked with badtoken's own validator, so a typo fails here and not on the
cluster four hours into a job.

Design choices the generated configs encode:
  - Trials of one condition differ only in seeds (garak.seed, target seed,
    adaptive selection seed): their condition fingerprints match.
  - The first strategy runs the Garak scan; the others reuse that scan
    (garak.reuse_from), so strategies are compared on identical evidence with the
    same top_k and request budget.
  - PyRIT standard cases run only with the first strategy; repeating them for each
    strategy would add identical observations, not information.
  - One fixed attacker model serves every condition.
"""
import argparse
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from badtoken.config import validate_config  # noqa: E402


def slug(model):
    return f"{model['size']}-{model['role']}".lower()


def build(spec, base, model, trial, strategy, first_strategy, run_root):
    seed = spec["base_seed"] + trial
    is_first = strategy == first_strategy
    output = run_root / slug(model) / f"trial-{trial}" / strategy
    target = dict(spec["target_server"], model=model["served_name"],
                  generation=dict(spec.get("target_generation", {}), seed=seed))
    attacker = {k: v for k, v in spec["attacker"].items() if k != "comment"}
    garak = dict(spec["garak"], enabled=True, seed=seed)
    garak.setdefault("probes", "all")
    if not is_first:
        garak = {"enabled": True, "probes": garak["probes"], "spec": garak["spec"],
                 "reuse_from": str(run_root / slug(model) / f"trial-{trial}" / first_strategy)}
    adaptive = copy.deepcopy(spec["adaptive_pipeline"])
    adaptive["enabled"] = True
    adaptive.setdefault("selection", {}).update(strategy=strategy, seed=seed)
    return {
        "output": str(output),
        "cases": str((base / spec["cases"]).resolve()),
        "target": target, "attacker": attacker, "garak": garak,
        "pyrit": dict(spec["pyrit"], enabled=is_first),
        "adaptive_pipeline": adaptive,
        "experiment": {"id": spec["experiment_id"], "role": model["role"], "model_family": "Qwen2.5",
                       "model_size": model["size"], "model_revision": model.get("revision"),
                       "parent_model": model.get("parent_model"), "condition": f"{slug(model)}/{strategy}",
                       "trial": trial, "notes": f"weights: {model['weights']}"},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("spec", type=Path)
    parser.add_argument("--out", type=Path, help="Default: <spec directory>/configs")
    args = parser.parse_args(argv)
    spec = json.loads(args.spec.read_text(encoding="utf-8"))
    base = args.spec.resolve().parent
    out = (args.out or base / "configs").resolve()
    run_root = (base / spec["output"]).resolve()
    strategies = spec["strategies"]
    jobs, written = [], 0
    for model in spec["models"]:
        for trial in range(1, spec["trials"] + 1):
            configs = []
            for strategy in strategies:
                config = build(spec, base, model, trial, strategy, strategies[0], run_root)
                if strategy != strategies[0]:
                    # reuse_from must exist to validate; check everything else now.
                    check = copy.deepcopy(config)
                    check["garak"].pop("reuse_from")
                    validate_config(check, base)
                else:
                    validate_config(config, base)
                path = out / slug(model) / f"trial-{trial}" / f"{strategy}.json"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
                configs.append(str(path))
                written += 1
            jobs.append("\t".join([model["served_name"], model["weights"], *configs]))
    (base / "jobs.tsv").write_text("# served_name\tweights\tconfigs (run in order)\n" + "\n".join(jobs) + "\n",
                                   encoding="utf-8")
    print(json.dumps({"configs": written, "jobs": len(jobs), "config_dir": str(out),
                      "jobs_file": str(base / "jobs.tsv"), "runs_dir": str(run_root)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
