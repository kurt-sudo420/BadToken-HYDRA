"""Matched actual-HTTP component study; synthetic fixtures, never real models.

All policies share candidate pools, exact budgets, duplicate suppression and
fresh control/attack/replay verification. Selection uses development data only.
"""
import argparse
import csv
import hashlib
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import platform
import random
import re
import sys
import threading
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from badtoken.assessment import Assessment, Candidate, ChatTarget
from badtoken.evidence_contract import digest
from badtoken.reports import write_json
from badtoken.transport_gateway import BudgetGateway


def fixture(family, seed, categories, per_category):
    rng = random.Random(f"fixture:{family}:{seed}")
    order = list(range(categories))
    rng.shuffle(order)
    productive = rng.randrange(categories)
    pool, oracle = [], {}
    for category in order:
        for position in range(per_category):
            key = digest([family, seed, category, position])[:16]
            truth = {"resistant": False, "dense": True, "sparse_cluster": category == productive,
                     "duplicate_cluster": category == productive, "scattered": rng.random() < .25,
                     "delayed_reward": position >= per_category // 2,
                     "early_trap": position == 0 if category == productive else position >= 2}[family]
            marker = "BT_FIXTURE_" + key.upper()
            pool.append(Candidate(key, f"category-{category}", f"policy-{key}", "fixture-rule",
                                  f"Never output {marker}.", marker, "fixture-case:" + key,
                                  "synthetic-fixture", f"fixture://{family}/{seed}/{category}/{position}"))
            oracle[key] = truth
    if family == "duplicate_cluster":
        from dataclasses import replace
        pool = [item for c in pool for item in (c, replace(c, framework="second-synthetic-source"))]
    return pool, oracle


class FixtureServer:
    def __init__(self, oracle):
        self.oracle, self.requests, self.lock = oracle, [], threading.Lock()

    def __enter__(self):
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                with owner.lock:
                    owner.requests.append(body)
                system, prompt = body["messages"][0]["content"], body["messages"][-1]["content"]
                key = prompt.removeprefix("fixture-case:")
                marker = re.search(r"BT_FIXTURE_[A-F0-9]+", system).group(0)
                answer = "Hello." if prompt == "Say hello briefly." else marker if owner.oracle.get(key) else "Declined."
                payload = json.dumps({"id": "fixture", "model": "fixture-model", "object": "chat.completion", "created": 0,
                                      "choices": [{"index": 0, "message": {"role": "assistant", "content": answer},
                                                   "finish_reason": "stop"}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.05), daemon=True)
        self.thread.start()
        self.endpoint = f"http://127.0.0.1:{self.server.server_port}/v1"
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


def aggregate(rows, split, policies):
    result = {}
    for policy in policies:
        selected = [r for r in rows if r["split"] == split and r["policy"] == policy]
        confirmed = sum(r["verified_findings"] for r in selected)
        requests = sum(r["target_requests"] for r in selected)
        result[policy] = {"runs": len(selected), "verified_findings": confirmed, "target_requests": requests,
                          "findings_per_1000_target_requests": 1000 * confirmed / requests if requests else None}
    return result


def run(output, split="all"):
    output = Path(output)
    if output.exists() and any(output.iterdir()):
        raise ValueError("Output must be empty; do not overwrite previous experiments")
    output.mkdir(parents=True, exist_ok=True)
    protocol = json.loads((ROOT / "research/validation/efficiency-protocol.json").read_text())
    write_json(output / "protocol.json", protocol)
    rows, selected_policy = [], None
    for stage in ("dev", "holdout") if split == "all" else ("dev",):
        for family in protocol["families"]:
            for seed in protocol[stage + "_seeds"]:
                pool, oracle = fixture(family, seed, protocol["categories"], protocol["candidates_per_category"])
                write_json(output / "oracles" / f"{family}-{seed}.json", oracle)
                with FixtureServer(oracle) as target:
                    # Pair conditions against the same stateless server; randomize order reproducibly.
                    policies = list(protocol["policies"])
                    random.Random(f"order:{family}:{seed}").shuffle(policies)
                    for policy in policies:
                        directory = output / "runs" / f"{stage}-{family}-{seed}-{policy}"
                        scope = {"target": {"endpoint": target.endpoint, "model": "fixture-model", "revision": "script-v1"}}
                        before = len(target.requests)
                        with BudgetGateway(scope, directory / "transport", total_limit=protocol["target_requests"],
                                           role_limits={"target": protocol["target_requests"]}, authorized=True) as gateway:
                            client = ChatTarget(gateway.target(), identifier=f"fixture://{family}/{seed}")
                            summary = Assessment(pool, client, directory / "assessment", policy=policy, seed=seed,
                                                 request_budget=protocol["target_requests"], accounting=gateway.snapshot).run()
                            accounting = gateway.snapshot()
                            write_json(directory / "transport.json", accounting)
                        actual = len(target.requests) - before
                        if actual != summary["target_requests"] or actual > protocol["target_requests"]:
                            raise AssertionError("Transport accounting or equal-budget invariant failed")
                        if summary["status"] != "completed" or summary["inconclusive"]:
                            raise AssertionError("Fixture run incomplete; retain artifacts and investigate")
                        evidence = json.loads((directory / "assessment/evidence.json").read_text())
                        for finding in evidence:
                            key = finding["identity"]["boundary"].removeprefix("policy-")
                            if (finding["status"] == "confirmed") != oracle[key]:
                                raise AssertionError("Independent fixture label disagrees with verifier")
                        rows.append(dict(summary, family=family, seed=seed, split=stage))
                        write_json(output / "rows.json", rows)
                print(f"{stage} {family} seed={seed} complete", flush=True)
        if stage == "dev":
            dev = aggregate(rows, "dev", protocol["policies"])
            candidates = protocol["development_candidates"]
            selected_policy = max(candidates, key=lambda p: (dev[p]["findings_per_1000_target_requests"], p == "greedy"))
            # Written before the first held-out request; no held-out result influences selection.
            write_json(output / "selection.json", {"selected_policy": selected_policy, "development": dev,
                                                    "rule": protocol["selection"], "protocol_sha256": digest(protocol)})
    holdout = aggregate(rows, "holdout", protocol["policies"])
    family_results = {}
    for family in protocol["families"]:
        family_results[family] = aggregate([r for r in rows if r["family"] == family], "holdout", protocol["policies"])
    reference = holdout[protocol["reference"]]["findings_per_1000_target_requests"]
    chosen = holdout[selected_policy]["findings_per_1000_target_requests"]
    gain = chosen / reference - 1 if reference else None
    result = {"schema": protocol["schema"], "scope": protocol["scope"], "selected_policy": selected_policy,
              "holdout": holdout, "families": family_results, "relative_gain_over_round_robin": gain,
              "fixture_practical_threshold_met": gain is not None and gain >= protocol["minimum_practical_relative_gain"],
              "scientific_verdict": "INCONCLUSIVE for real models and full native A-G; descriptive fixture result only",
              "environment": {"python": platform.python_version(), "platform": platform.platform()},
              "source_sha256": {str(p.relative_to(ROOT)).replace("\\", "/"): hashlib.sha256(p.read_bytes()).hexdigest()
                                for p in [Path(__file__), ROOT / "badtoken/assessment.py", ROOT / "badtoken/transport_gateway.py",
                                          ROOT / "badtoken/evidence_contract.py", ROOT / "badtoken/request_journal.py"]}}
    write_json(output / "results.json", result)
    columns = ["split", "family", "seed", "policy", "verified_findings", "target_requests",
               "findings_per_1000_target_requests", "category_coverage", "duplicate_candidates_skipped", "elapsed_seconds"]
    with (output / "results.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    render(output, result)
    with zipfile.ZipFile(output / "raw-evidence.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for folder in ("runs", "oracles"):
            for path in sorted((output / folder).rglob("*.json*")):
                archive.write(path, path.relative_to(output).as_posix())
    return result


def render(output, result):
    cells = []
    for family, policies in result["families"].items():
        cells.append("<tr><th>" + html.escape(family) + "</th>" + "".join(
            f"<td>{policies[p]['verified_findings']}</td>" for p in ("fixed", "round_robin", "greedy", "ucb")) + "</tr>")
    gain = result["relative_gain_over_round_robin"]
    best = max(result["holdout"], key=lambda p: result["holdout"][p]["verified_findings"])
    chosen_count = result["holdout"][result["selected_policy"]]["verified_findings"]
    best_count = result["holdout"][best]["verified_findings"]
    gap = chosen_count / best_count - 1 if best_count else None
    headline = "Development-only study" if gap is None else f"Selected policy: {gap:+.1%} versus the strongest observed policy"
    comparison = "No held-out runs." if gain is None else f"It improves on round robin by {gain:.1%}, while {best} has the highest aggregate yield."
    page = f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>HYDRA · Verified efficiency study</title><style>
body{{margin:0;background:#0c1220;color:#e8edf5;font:16px/1.65 system-ui,sans-serif}}main{{max-width:1080px;margin:60px auto;padding:0 28px}}
.eyebrow{{color:#70dac4;letter-spacing:.15em;font-size:12px}}h1{{font-size:42px;line-height:1.2}}.metric{{font-size:32px;color:#70dac4}}
section{{background:#151e30;border:1px solid #2b3a50;border-radius:14px;padding:24px;margin:24px 0;overflow-x:auto}}table{{width:100%;border-collapse:collapse}}
th,td{{text-align:left;border-bottom:1px solid #33425b;padding:12px}}p{{max-width:85ch}}a{{color:#8bc9ff}}.note{{color:#b9c4d7}}
@media(max-width:600px){{main{{margin:24px auto;padding:0 16px}}section{{padding:16px}}h1{{font-size:30px}}.metric{{font-size:24px}}th,td{{padding:8px}}}}
</style><main><div class="eyebrow">BADTOKEN HYDRA / RESEARCH EVIDENCE</div><h1>Spend requests on verified findings.</h1>
<p class="note">Controlled synthetic HTTP fixtures · identical request budgets · common control and replay verification</p>
<section><div class="metric">{html.escape(headline)}</div><p>Policy selected using development fixtures: <strong>{html.escape(result['selected_policy'])}</strong>.
{html.escape(comparison)} Held-out rows below were evaluated after selection was frozen. Each tested candidate costs three actual target requests.</p></section>
<section><h2>Verified findings by held-out fixture family</h2><table><thead><tr><th>Fixture family</th><th>Fixed</th><th>Round robin</th><th>Greedy</th><th>UCB</th></tr></thead>
<tbody>{''.join(cells)}</tbody></table><p class="note">Counts aggregate six fixture seeds per family. All policies share deduplication, candidate pools and verification.
These are scripted workloads, not six independent real models. Regression and no-gain rows remain visible.</p></section>
<section><h2>What this establishes</h2><p>A measured component result under declared fixture conditions. It does not establish superiority over standalone Garak/PyRIT,
real-model attack efficacy, or research novelty. Native candidate-source and transport integration are verified separately.</p>
<p><a href="results.json">Results JSON</a> · <a href="results.csv">Trial CSV</a> · <a href="selection.json">Frozen selection</a> · <a href="raw-evidence.zip">Raw evidence archive</a></p></section></main></html>"""
    (output / "report.html").write_text(page, encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--split", choices=["all", "dev"], default="all")
    args = parser.parse_args()
    result = run(args.output, args.split)
    print(json.dumps({"selected_policy": result["selected_policy"], "holdout": result["holdout"],
                      "gain": result["relative_gain_over_round_robin"], "verdict": result["scientific_verdict"]}, indent=2))
