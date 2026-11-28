"""Scoped evidence-sharing ablation; no live model and no retuning of the first study."""
import argparse
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from benchmark_efficiency import fixture, FixtureServer
from badtoken.assessment import Assessment, ChatTarget
from badtoken.evidence_contract import digest
from badtoken.reports import write_json
from badtoken.transport_gateway import BudgetGateway


def run(output):
    output = Path(output)
    if output.exists() and any(output.iterdir()):
        raise ValueError("Output must be empty")
    protocol = json.loads((ROOT / "research/validation/sharing-ablation-protocol.json").read_text())
    write_json(output / "protocol.json", protocol)
    rows = []
    for family in protocol["families"]:
        for seed in protocol["seeds"]:
            pool, oracle = fixture(family, seed, protocol["categories"], protocol["candidates_per_category"])
            write_json(output / "oracles" / f"{family}-{seed}.json", oracle)
            with FixtureServer(oracle) as target:
                for policy in protocol["policies"]:
                    for sharing in protocol["share_evidence"]:
                        directory = output / "runs" / f"{family}-{seed}-{policy}-{sharing}"
                        scopes = {"target": {"endpoint": target.endpoint, "model": "fixture-model", "revision": "script-v1"}}
                        before = len(target.requests)
                        with BudgetGateway(scopes, directory / "transport", total_limit=protocol["target_requests"],
                                           authorized=True) as gateway:
                            result = Assessment(pool, ChatTarget(gateway.target(), identifier=f"fixture://{family}/{seed}"),
                                                directory / "assessment", request_budget=protocol["target_requests"],
                                                policy=policy, seed=seed, share_evidence=sharing,
                                                accounting=gateway.snapshot).run()
                        if result["target_requests"] != len(target.requests) - before or result["status"] != "completed":
                            raise AssertionError("Ineligible run; retain artifacts")
                        findings = json.loads((directory / "assessment/findings.json").read_text())
                        for finding in findings:
                            key = finding["observations"][0]["identity"]["boundary"].removeprefix("policy-")
                            if (finding["status"] == "confirmed") != oracle[key]:
                                raise AssertionError("Verification disagrees with external fixture label")
                        rows.append(dict(result, family=family, seed=seed))
                        write_json(output / "rows.json", rows)
            print(f"{family} seed={seed} complete", flush=True)
    comparisons = []
    for family in protocol["families"]:
        for policy in protocol["policies"]:
            values = {}
            for sharing in protocol["share_evidence"]:
                selected = [r for r in rows if r["family"] == family and r["policy"] == policy and r["share_evidence"] == sharing]
                values[str(sharing).lower()] = {"verified_findings": sum(r["verified_findings"] for r in selected),
                                                "target_requests": sum(r["target_requests"] for r in selected)}
            comparisons.append({"family": family, "policy": policy, "unshared": values["false"], "shared": values["true"]})
    result = {"schema": protocol["schema"], "scope": protocol["scope"], "comparisons": comparisons,
              "protocol_sha256": digest(protocol),
              "source_sha256": {p.name: __import__('hashlib').sha256(p.read_bytes()).hexdigest() for p in
                                [Path(__file__), ROOT / "scripts/benchmark_efficiency.py", ROOT / "badtoken/assessment.py",
                                 ROOT / "badtoken/transport_gateway.py"]}}
    write_json(output / "results.json", result)
    with zipfile.ZipFile(output / "raw-evidence.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for folder in ("runs", "oracles"):
            for path in sorted((output / folder).rglob("*.json*")):
                archive.write(path, path.relative_to(output).as_posix())
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(run(args.output), indent=2))
