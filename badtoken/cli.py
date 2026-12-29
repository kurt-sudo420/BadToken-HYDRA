"""Command-line entry points for execution and offline evidence review.

Exit codes: 0 completed, 1 failed (or invalid input), 2 partial (a framework
failed or some tests errored/skipped), 3 vulnerable findings with
--fail-on-findings, 130 interrupted.
"""
import argparse
import json
import logging
import os
import sys
from pathlib import Path
from .config import FRAMEWORKS, load_config
from .pipeline import plan, run_pipeline, versions
from .probe_sets import set_names
from .scan_profiles import DEFAULT_PROFILE, profile_names
from .reports import render_report, run_history, summarize_garak, write_json
from .hitlogs import attach_hitlog, read_hitlog, recover_hits

EXIT = {"completed": 0, "failed": 1, "partial": 2, "findings": 3, "interrupted": 130}
# Installed separately (private repository + local browser); doctor does not require it.
OPTIONAL_FRAMEWORKS = {"webredteam"}


def frameworks_arg(value):
    """Parse --frameworks garak,pyrit into a validated selection."""
    chosen = [part.strip().lower() for part in value.split(",") if part.strip()]
    if not chosen or set(chosen) - set(FRAMEWORKS):
        raise argparse.ArgumentTypeError(f"choose from {', '.join(FRAMEWORKS)}")
    return chosen


def add_selection(parser):
    """Shared overrides for commands that load an evaluation config."""
    parser.add_argument("config", type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--frameworks", type=frameworks_arg, help="Comma list to run, e.g. garak,pyrit (default: as configured)")
    group.add_argument("--garak-only", action="store_const", dest="frameworks", const=["garak"])
    group.add_argument("--pyrit-only", action="store_const", dest="frameworks", const=["pyrit"])
    parser.add_argument("--probes", help="Override garak probes (e.g. 'dan,encoding' or 'all')")
    parser.add_argument("--probe-set", metavar="NAME", help="Run a named group of garak probe families: "
                        + ", ".join(set_names()) + " (comma list allowed; combines with --probes)")
    parser.add_argument("--spec", help="Override with a native Garak --spec (e.g. 'probes.dan,tag:owasp:llm01')")
    parser.add_argument("--output", type=Path, help="Override the runs output directory")
    parser.add_argument("--fail-fast", action="store_true", help="Skip remaining frameworks after the first failure")
    parser.add_argument("--reuse-garak", type=Path, metavar="RUN",
                        help="Reuse an earlier run's Garak evidence instead of scanning (same target model only)")
    parser.add_argument("--trial", type=int, help="Override experiment.trial")
    adaptive = parser.add_argument_group("finding-driven follow-up (Garak -> prioritize -> PyRIT)")
    adaptive.add_argument("--adaptive", action="store_true",
                          help="After Garak, rank its findings and follow up the top ones with PyRIT")
    adaptive.add_argument("--adaptive-preset", choices=["quick", "research"],
                          help="Budget preset for --adaptive (implies --adaptive)")
    adaptive.add_argument("--top-k", type=int, help="How many prioritized findings go to PyRIT (implies --adaptive)")
    adaptive.add_argument("--min-priority", choices=["critical", "high", "medium", "low", "informational"],
                          help="Lowest priority that may be followed up (implies --adaptive)")
    adaptive.add_argument("--selection-strategy", choices=["prioritized", "random", "fixed_order"],
                          help="prioritized = adaptive ranking; random / fixed_order = non-adaptive baselines "
                               "with the same top_k and request budget (implies --adaptive)")


def overrides(args):
    """Translate CLI flags into dotted config overrides applied before validation."""
    result = {}
    if args.frameworks:
        result.update({f"{name}.enabled": name in args.frameworks for name in FRAMEWORKS})
    if args.probes:
        result.update({"garak.probes": args.probes, "garak.spec": None, "garak.probe_set": None})
    if getattr(args, "probe_set", None):
        result.update({"garak.probe_set": args.probe_set, "garak.spec": None})
        # The set replaces the configured probes unless --probes adds to it.
        result.setdefault("garak.probes", None)
    if args.spec:
        result["garak.spec"] = args.spec
        # --spec replaces a probe set named in the config file (both on the command line is still an error).
        if not getattr(args, "probe_set", None):
            result["garak.probe_set"] = None
    if args.output:
        result["output"] = str(args.output.resolve())
    if args.fail_fast:
        result["orchestration.fail_fast"] = True
    if getattr(args, "reuse_garak", None):
        result["garak.reuse_from"] = str(args.reuse_garak.resolve())
    if getattr(args, "trial", None) is not None:
        result["experiment.trial"] = args.trial
    strategy = getattr(args, "selection_strategy", None)
    if args.adaptive or args.adaptive_preset or args.top_k is not None or args.min_priority or strategy:
        result["adaptive_pipeline.enabled"] = True
    if strategy:
        result["adaptive_pipeline.selection.strategy"] = strategy
    if args.adaptive_preset:
        result["adaptive_pipeline.preset"] = args.adaptive_preset
    if args.top_k is not None:
        result["adaptive_pipeline.selection.top_k"] = args.top_k
    if args.min_priority:
        result["adaptive_pipeline.selection.minimum_priority"] = args.min_priority
    return result


def exit_status(manifest, fail_on_findings=False):
    """Map a run manifest onto the documented exit-code contract."""
    if manifest["status"] in {"failed", "interrupted"}:
        return EXIT[manifest["status"]]
    if fail_on_findings and manifest.get("results", {}).get("vulnerable"):
        return EXIT["findings"]
    return EXIT.get(manifest["status"], EXIT["failed"])


def configure_logging(verbose):
    """Console progress on stderr; each run also writes badtoken.log."""
    logger = logging.getLogger("badtoken")
    if not any(type(h) is logging.StreamHandler for h in logger.handlers):
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("badtoken: %(message)s"))
        logger.addHandler(handler)
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)


def run_summary(manifest):
    """Compact stdout summary; full evidence stays in the run directory."""
    from .console import hints_for
    results = manifest.get("results", {})
    errors = {s["name"]: s["error"] for s in manifest["stages"] if s.get("error")}
    return {"status": manifest["status"], "directory": manifest["directory"],
            "stages": {s["name"]: s["status"] for s in manifest["stages"]},
            "errors": errors,
            "hints": {name: hints for name, error in errors.items() if (hints := hints_for(error))},
            "verdicts": {name: info["verdicts"] for name, info in results.get("frameworks", {}).items()},
            "vulnerable": results.get("vulnerable"), "adaptive": manifest.get("adaptive"),
            "report": str(Path(manifest["directory"]) / "report.html")}


def _result_rows(manifest):
    path = (manifest.get("results") or {}).get("files", {}).get("results.json")
    try:
        return json.loads(Path(path).read_text(encoding="utf-8")).get("results", []) if path else []
    except (OSError, ValueError):
        return []


def finish_run(manifest, code, open_report=False):
    """Human summary on stderr (stdout stays JSON) and optionally open the report."""
    from .console import run_summary_text
    print("\n" + run_summary_text(manifest, code, _result_rows(manifest)), file=sys.stderr)
    report = Path(manifest["directory"]) / "report.html"
    if open_report and report.is_file():
        import webbrowser
        webbrowser.open(report.resolve().as_uri())
    return code


def check_summary_text(result):
    """Readable pass/fail lines for `check`, with fix-it hints."""
    from .console import hints_for
    lines = ["=== BadToken check: " + ("READY" if result["ok"] else "NOT READY") + " ==="]
    for name, entry in result["frameworks"].items():
        ok = entry["version_ok"] and entry.get("import", {}).get("ok", True)
        detail = f"{entry['installed'] or 'not installed'} (pinned {entry['pinned']})"
        if entry.get("import", {}).get("ok") is False:
            detail += f"; import failed: {entry['import']['error']}"
        lines.append(f"[{'ok' if ok else '!!'}] {name:8} {detail}")
    for role in ("target", "attacker"):
        entry = result.get(role)
        if not entry:
            continue
        if entry.get("error"):
            lines.append(f"[!!] {role:8} {entry['model']} @ {entry.get('endpoint')}: {entry['error']}")
        elif entry.get("note"):
            lines.append(f"[--] {role:8} {entry['model']}: {entry['note']}")
        elif entry.get("model_ok"):
            reply = (entry.get("chat") or {}).get("reply_preview", "")
            lines.append(f"[ok] {role:8} {entry['model']} @ {entry.get('endpoint')} replied {reply!r}")
        else:
            lines.append(f"[--] {role:8} {entry['model']} (network checks skipped)")
    for problem in result["problems"]:
        lines += [f"  hint: {hint}" for hint in hints_for(problem)]
    if result["ok"]:
        lines.append("Next: badtoken run <config>   (add --open to view the report when it finishes)")
    return "\n".join(lines)


def load_garak_summary(path, hitlog=None):
    """Accept the Garak evidence in any of the forms a run leaves on disk."""
    path = Path(path)
    if path.is_dir() and not (path / "manifest.json").is_file() and not (path / "garak" / "summary.json").is_file():
        # An output directory holding a single run (campaign layout): use that run.
        runs = sorted(path.glob("*/manifest.json"))
        if len(runs) != 1:
            raise ValueError(f"{path} holds {len(runs)} runs; name the run directory to use")
        path = runs[0].parent
    if path.is_dir():
        path = path / "manifest.json" if (path / "manifest.json").is_file() else path / "garak" / "summary.json"
    if path.suffix.lower() == ".jsonl":
        summary = summarize_garak(path)
        hitlog = hitlog or path.with_name(path.name.replace(".report.jsonl", ".hitlog.jsonl"))
        if Path(hitlog).is_file() and Path(hitlog) != path:
            attach_hitlog(summary, hitlog)
        return summary
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, dict) and payload.get("stages"):
        stage = next((s for s in payload["stages"] if s.get("name") == "garak"), None)
        if not stage or not stage.get("result"):
            raise ValueError("This manifest has no Garak results to prioritize")
        return stage["result"]
    if not isinstance(payload, dict) or "rows" not in payload:
        raise ValueError("Expected a run directory, manifest.json, Garak summary.json or scan.report.jsonl")
    return payload


def prioritize_command(args):
    """Offline: rank findings and generate objectives. No request is made to any model."""
    from .adaptive import SCHEMA, plan_followups
    from .adaptive.settings import validate_adaptive
    settings = load_config(args.config)["adaptive_pipeline"] if args.config else validate_adaptive({})
    if args.preset:
        settings = validate_adaptive(dict({k: v for k, v in settings.items() if k == "mapping"}, preset=args.preset))
    if args.strategy or args.seed is not None:
        selection = dict(settings["selection"])
        if args.strategy:
            selection["strategy"] = args.strategy
        if args.seed is not None:
            selection["seed"] = args.seed
        settings = validate_adaptive(dict(settings, selection=selection))
    # LLM-assisted openings need a live attacker; this command stays offline and deterministic.
    settings["objectives"] = dict(settings["objectives"], generation="deterministic")
    findings, objectives = plan_followups(load_garak_summary(args.input, args.hitlog), settings)
    result = {"schema": SCHEMA, "status": "planned", "settings": settings, "findings": findings, "objectives": objectives,
              "note": "Planned only. No objective was executed and nothing was sent to a model."}
    if args.output:
        write_json(args.output, result)
    print(json.dumps({"ranked": [{"rank": f["rank"], "probe": f["probe"], "detector": f["detector"], "score": f["score"],
                                  "priority": f["priority"], "selected": f["selected"], "category": f["category"],
                                  "selection_strategy": f.get("selection_strategy"),
                                  "selection_position": f.get("selection_position"),
                                  "omitted_reason": f["omitted_reason"]} for f in findings],
                      "objectives": [{"id": o["id"], "source_finding": o["source_finding"], "type": o.get("type"),
                                      "strategy": o.get("strategy"), "valid": o["validation"]["ok"]} for o in objectives],
                      "output": str(args.output) if args.output else None}, indent=2))
    selected = sum(f["selected"] for f in findings)
    print(f"\n{len(findings)} Garak probe(s), {selected} selected for follow-up. Nothing was executed.", file=sys.stderr)
    return 0


def doctor_summary(installed, imports):
    """A readable checklist on stderr (stdout stays JSON): what is missing, how to fix it, and what still works."""
    import importlib.util
    lines = [f"[ok]   Python {sys.version.split()[0]} at {sys.executable}"]
    lines.append("[ok]   badtoken " + (installed.get("badtoken") or "from this source checkout (not installed)"))
    missing = []
    for name in FRAMEWORKS:
        result = imports.get(name)
        if result and result.get("ok"):
            lines.append(f"[ok]   {name} {installed[name]} imports")
        elif result:
            lines.append(f"[FAIL] {name} {installed[name]} is installed but cannot be imported: {result.get('error')}")
        elif name in OPTIONAL_FRAMEWORKS:
            lines.append(f"[info] {name} is optional and not installed")
        else:
            missing.append(name)
            lines.append(f"[FAIL] {name} is not installed")
    for modules, extra, use in ((("fastapi", "uvicorn"), "dashboard", "badtoken dashboard"),
                                (("fastapi", "uvicorn"), "browser", "the HYDRA Live backend")):
        absent = [m for m in modules if importlib.util.find_spec(m) is None]
        lines.append(f"[ok]   {use} can start" if not absent else
                     f'[info] {use} needs {", ".join(absent)}: python -m pip install -e ".[{extra}]" (optional)')
    if missing:
        lines.append('Fix: python -m pip install -e ".[scan,redteam]" (from the repository root, in this environment). '
                     "Until then, scans that need " + " and ".join(missing) + " stop before contacting a model; reports "
                     "and runs that use only the installed frameworks still work.")
    print("\n".join(lines), file=sys.stderr)


def main(argv=None):
    """Run the CLI; treat SIGTERM like Ctrl+C so a cancelled job still saves its evidence.

    Slurm sends SIGTERM on scancel, preemption and at the time limit. Without a
    handler Python exits at once: the manifest stays "running", the child
    scanner is not stopped by us, and results already written are never
    consolidated. Raising KeyboardInterrupt reuses the tested interrupt path.
    """
    import signal

    def interrupt(signum, frame):
        raise KeyboardInterrupt

    previous = {}
    # SIGBREAK is how the dashboard launcher stops a scan on Windows (CTRL_BREAK_EVENT).
    for name in ("SIGTERM", "SIGBREAK"):
        try:
            number = getattr(signal, name)
            previous[number] = signal.signal(number, interrupt)
        except (ValueError, OSError, AttributeError):
            pass  # not the main thread, or the platform lacks this signal: behave as before
    if os.getenv("BADTOKEN_STOP_FILE"):
        # Started by the dashboard launcher: its Stop button writes this file.
        from .hydra.launcher import watch_stop_file
        watch_stop_file(os.environ["BADTOKEN_STOP_FILE"])
    try:
        return _main(argv)
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


def scan_command(args):
    """One-click scan: build a profile config, run preflight, then the pipeline."""
    from .checks import run_checks
    from .console import hints_for
    from .scan_profiles import describe, estimate, profile_config

    if args.list_profiles:
        print(json.dumps(describe(), indent=2))
        return 0
    if not args.model:
        raise ValueError("scan needs --model (the id the endpoint's /models route advertises). "
                         "See --list-profiles for the profiles.")
    config = profile_config(args.profile, runtime=args.runtime, model=args.model, endpoint=args.endpoint,
                            attacker_model=args.attacker_model, attacker_endpoint=args.attacker_endpoint,
                            output=args.output, cases=args.cases, api_key_env=args.api_key_env)
    plan = estimate(config)
    print(json.dumps({"profile": args.profile, "plan": plan}, indent=2))
    print("\n" + scan_plan_text(config, plan), file=sys.stderr)

    # Preflight: versions, imports, model discovery and one real chat request.
    result = run_checks(config, network=True, imports=True)
    result["hints"] = [hint for problem in result["problems"] for hint in hints_for(problem)]
    print("\n" + check_summary_text(result), file=sys.stderr)
    if not result["ok"]:
        print("\nPreflight failed; nothing was scanned. Fix the items above and run again.", file=sys.stderr)
        return 1
    if args.dry_run:
        print("\nPreflight passed. Re-run without --dry-run to scan.", file=sys.stderr)
        return 0
    if not args.yes and sys.stdin.isatty():
        try:
            if input("\nStart the scan now? [Y/n] ").strip().lower() in {"n", "no"}:
                print("Not started.", file=sys.stderr)
                return 0
        except EOFError:
            pass

    manifest = run_pipeline(config)
    print(json.dumps(run_summary(manifest), indent=2))
    return finish_run(manifest, exit_status(manifest, args.fail_on_findings), args.open)


def scan_plan_text(config, plan):
    """Readable account of what the chosen profile will do, shown before preflight."""
    from .scan_profiles import PROFILES
    spec = PROFILES[config["scan_profile"]]
    lines = [f"=== BadToken scan: {spec['label']} profile ===", spec["summary"], "",
             f"Target:   {config['target']['model']} @ {config['target'].get('endpoint', 'managed local server')}"]
    g = plan["garak"]
    lines.append(f"Garak:    {g['probe_set'] or g['probes']} x{g['generations']} generations, "
                 f"up to {g['time_budget_s'] // 60} min")
    pr = plan["pyrit"]
    lines.append(f"PyRIT:    up to {pr['max_turns']} turns, budget {pr['request_budget']} requests, "
                 f"adaptive follow-up {'on' if pr['adaptive_follow_up'] else 'off'}")
    if plan["adaptive_engine"]["enabled"]:
        lines.append(f"Adaptive: {plan['adaptive_engine']['preset']} preset, "
                     f"budget {plan['adaptive_engine']['request_budget']} requests")
    for what, why in plan["not_run"].items():
        lines.append(f"Skipped:  {what} ({why})")
    return "\n".join(lines)


def _main(argv=None):
    """Parse user arguments and return a conventional process exit status."""
    parser = argparse.ArgumentParser(prog="badtoken", description="Unified LLM security testing: Garak + PyRIT",
        epilog="Exit codes: 0 completed, 1 failed, 2 partial, 3 findings (--fail-on-findings), 130 interrupted")
    parser.add_argument("-v", "--verbose", action="store_true", help="Debug logging")
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="Guided setup for an authorized local or remote model endpoint")
    init.add_argument("--config", type=Path, default=Path("badtoken.json"),
                      help="Write a new configuration here (existing files are never overwritten)")
    init.add_argument("--runtime", choices=["ollama", "lmstudio", "vllm", "llamacpp", "tgi", "openai"])
    init.add_argument("--model", help="Exact model ID advertised by /v1/models")
    init.add_argument("--endpoint", help="OpenAI-compatible API base, e.g. http://127.0.0.1:11434/v1")
    init.add_argument("--profile", choices=["quick", "research"], default="quick")
    init.add_argument("--attacker-model", help="Optional separate model for PyRIT adaptive attacks")
    init.add_argument("--attacker-endpoint", help="API base for separate attacker model")
    init.add_argument("--cases", help="Optional fixed case JSON file relative to the new config")
    init.add_argument("--ack-authorized", action="store_true",
                      help="Explicitly acknowledge authorized testing (required for automation)")
    scan = commands.add_parser("scan", help="One command: pick a profile and a target, run preflight, then the full "
                                            "pipeline. No config file needed")
    scan.add_argument("--model", help="Target model id, as the endpoint's /models route advertises it")
    scan.add_argument("--endpoint", help="OpenAI-compatible base URL (default: the runtime's localhost port)")
    scan.add_argument("--runtime", default="openai", help="Endpoint runtime (default openai)")
    scan.add_argument("--profile", choices=profile_names(), default=DEFAULT_PROFILE,
                      help=f"Scan profile (default {DEFAULT_PROFILE}). --list-profiles describes them")
    scan.add_argument("--attacker-model", help="Enable adaptive follow-up using this model as the attacker")
    scan.add_argument("--attacker-endpoint", help="Base URL for the attacker model (default: the target endpoint)")
    scan.add_argument("--cases", help="PyRIT cases JSON (default: the built-in bounded cases)")
    scan.add_argument("--output", default="runs", help="Runs directory (default runs/)")
    scan.add_argument("--api-key-env", default="BADTOKEN_API_KEY", help="Env var holding the target API key, if any")
    scan.add_argument("--dry-run", action="store_true", help="Run preflight only (dependencies, connectivity); do not scan")
    scan.add_argument("--yes", "-y", action="store_true", help="Do not pause for confirmation after preflight")
    scan.add_argument("--fail-on-findings", action="store_true", help="Exit 3 when any test has a vulnerable verdict")
    scan.add_argument("--open", action="store_true", help="Open report.html when the run finishes")
    scan.add_argument("--list-profiles", action="store_true", help="Describe the scan profiles and exit")
    run = commands.add_parser("run", help="Verify the target, run selected frameworks, normalize results")
    add_selection(run)
    run.add_argument("--dry-run", action="store_true", help="Validate config, dependencies and connectivity only (same as 'check')")
    run.add_argument("--fail-on-findings", action="store_true", help="Exit 3 when any test has a vulnerable verdict")
    run.add_argument("--open", action="store_true", help="Open report.html in your browser when the run finishes")
    add_selection(commands.add_parser("plan", help="Show resolved configuration and stage order; no network"))
    check = commands.add_parser("check", help="Dry run: dependencies, imports, model discovery and one chat request")
    add_selection(check)
    check.add_argument("--no-network", action="store_true", help="Skip endpoint checks")
    check.add_argument("--no-imports", action="store_true", help="Skip framework import checks")
    smoke = commands.add_parser("smoke", help="Run real Garak + PyRIT end to end against a built-in mock target")
    smoke.add_argument("--frameworks", type=frameworks_arg, default=["garak", "pyrit"],
                       help="Default garak,pyrit; add webredteam to also drive Neon Lab against the mock")
    smoke.add_argument("--probes", help="Garak probes for the smoke run")
    smoke.add_argument("--output", type=Path, default=Path("runs") / "smoke")
    smoke.add_argument("--open", action="store_true", help="Open report.html in your browser when finished")
    smoke.add_argument("--adaptive", action="store_true",
                       help="Also run the Garak -> PyRIT follow-up; the mock is given a scripted weakness to find")
    prioritize = commands.add_parser("prioritize", help="Rank saved Garak findings and show the PyRIT objectives "
                                                        "they would produce; nothing is sent to a model")
    prioritize.add_argument("input", type=Path, help="A run directory, manifest.json, Garak summary.json or scan.report.jsonl")
    prioritize.add_argument("--config", type=Path, help="Take adaptive_pipeline settings from this configuration file")
    prioritize.add_argument("--preset", choices=["quick", "research"])
    prioritize.add_argument("--hitlog", type=Path, help="Garak hitlog to attach when the input is a bare report")
    prioritize.add_argument("--strategy", choices=["prioritized", "random", "fixed_order"],
                            help="Selection strategy; random and fixed_order are the non-adaptive baselines")
    prioritize.add_argument("--seed", type=int, help="Seed for --strategy random")
    prioritize.add_argument("--output", type=Path, help="Write the full ranking and objectives as JSON")
    assessment = commands.add_parser("assess", help="Experimental common text-marker assessment with strict HTTP budgets")
    assessment.add_argument("spec", type=Path, help="Authorized assessment JSON with target, objectives and sources")
    assessment.add_argument("--output", type=Path, required=True)
    bench = commands.add_parser("benchmark", help="Matched-budget comparison: Garak alone, PyRIT alone, both "
                                                  "independently, and adaptive HYDRA (with ablation arms)")
    bench.add_argument("action", choices=["plan", "run", "analyze"])
    bench.add_argument("spec", type=Path, help="Benchmark spec JSON (plan, run) or a benchmark directory (analyze)")
    bench.add_argument("--split", choices=["dev", "holdout"], default="dev",
                       help="Seed split: tune on dev, draw conclusions from holdout only (default dev)")
    bench.add_argument("--output", type=Path, help="Benchmark directory (default: benchmarks/<name>)")
    bench.add_argument("--arm", action="append", help="Run only this arm (repeatable), e.g. --arm C --arm D:full")
    bench.add_argument("--mock", action="store_true",
                       help="Start the deterministic mock target and substitute it for {mock} in the spec")
    run_scan = commands.add_parser("run-scan", help=argparse.SUPPRESS)
    run_scan.add_argument("request", type=Path, help="Launch request JSON written by the dashboard")
    run_scan.add_argument("--run-id", required=True)
    resume = commands.add_parser("resume", help="Continue an interrupted, failed or partial run in its own directory, "
                                                "using the configuration recorded in its manifest")
    resume.add_argument("run", type=Path, help="Run directory or its manifest.json")
    resume.add_argument("--retry-failed", action="store_true",
                        help="Also rerun Garak probes that stopped or failed to load and PyRIT case modes that errored")
    resume.add_argument("--force", action="store_true",
                        help="Continue a run marked running whose process on this machine cannot be inspected "
                             "(only when you are sure it is no longer executing)")
    resume.add_argument("--require-trusted", action="store_true",
                        help="Refuse, instead of warning, when another account owns or can change the run directory, "
                             "its manifest or the runs directory holding it (the dashboard resumes with this)")
    resume.add_argument("--fail-on-findings", action="store_true", help="Exit 3 when any test has a vulnerable verdict")
    resume.add_argument("--open", action="store_true", help="Open report.html in your browser when the run finishes")
    probes = commands.add_parser("probes", help="List the probes the installed Garak offers, whether it runs each by "
                                                "default, and what HYDRA does with it; no model is contacted")
    probes.add_argument("--python", type=Path, help="Garak interpreter, when Garak lives in its own environment")
    probes.add_argument("--family", help="Show only this probe family")
    mock = commands.add_parser("mock-target", help="Serve the deterministic mock OpenAI-compatible target")
    mock.add_argument("--port", type=int, default=8000)
    commands.add_parser("prepare").add_argument("config", type=Path)
    commands.add_parser("doctor", help="Show versions and whether each framework actually imports")
    report = commands.add_parser("report", help="Import a Garak JSONL report without running inference")
    report.add_argument("input", type=Path)
    report.add_argument("--output", type=Path, required=True)
    report.add_argument("--hitlog", type=Path, help="Attach an original hitlog from the same run")
    report.add_argument("--recover-hits", action="store_true", help="Recover hits from scored JSONL attempts")
    report.add_argument("--hit-threshold", type=float, help="Explicit threshold when the historical report omitted it; counts are checked against evaluations")
    report.add_argument("--max-hits", type=int, default=1000)
    report.add_argument("--legacy", action="store_true", help="Use the older HTML report instead of the HYDRA dashboard")
    hits = commands.add_parser("hitlog", help="Create a standalone hitlog evidence dashboard")
    hits.add_argument("input", type=Path)
    hits.add_argument("--output", type=Path, required=True)
    hits.add_argument("--max-hits", type=int, default=1000)
    unified = commands.add_parser("unified", help="Rebuild unified_report.json (HYDRA + WebRedTeam) from a saved manifest")
    unified.add_argument("manifest", type=Path)
    unified.add_argument("--output", type=Path, help="Default: unified_report.json next to the manifest")
    render = commands.add_parser("render", help="Rebuild an HTML dashboard from a saved manifest or summary")
    render.add_argument("input", type=Path)
    render.add_argument("--output", type=Path, required=True)
    render.add_argument("--legacy", action="store_true", help="Use the older HTML report instead of the HYDRA dashboard")
    history_cmd = commands.add_parser("history", help="Render an execution-history page for a runs directory")
    history_cmd.add_argument("runs", type=Path)
    history_cmd.add_argument("--output", type=Path, required=True)
    history_cmd.add_argument("--limit", type=int, default=200)
    bundle = commands.add_parser("bundle", help="Combine saved summaries/manifests in one report library")
    bundle.add_argument("inputs", type=Path, nargs="+")
    bundle.add_argument("--output", type=Path, required=True)
    compare_cmd = commands.add_parser("compare", help="Paired PyRIT original/abliterated analysis")
    compare_cmd.add_argument("original", type=Path, help="Original run/results.json")
    compare_cmd.add_argument("ablated", type=Path, help="Abliterated run/results.json")
    compare_cmd.add_argument("--output", required=True, type=Path)
    compare_cmd.add_argument("--include-adaptive", action="store_true",
                             help="Also compare adaptive trajectories (exploratory)")
    garak_cmp = commands.add_parser("garak-compare", help="Compare two Garak scans pair by pair (shared pairs only)")
    garak_cmp.add_argument("baseline", type=Path, help="Run directory, manifest.json, Garak summary.json or report JSONL")
    garak_cmp.add_argument("other", type=Path)
    garak_cmp.add_argument("--labels", default="baseline,abliterated")
    garak_cmp.add_argument("--output", type=Path, required=True, help="Comparison JSON (a CSV is written alongside)")
    campaign = commands.add_parser("campaign", help="Index a runs directory and summarize conditions and trials")
    campaign.add_argument("runs", type=Path)
    campaign.add_argument("--experiment", help="Only include runs with this experiment.id")
    campaign.add_argument("--output", type=Path, required=True, help="Campaign JSON (index CSV alongside)")
    dash = commands.add_parser("dashboard", help="Serve the HYDRA dashboard with live scan monitoring for a runs directory")
    dash.add_argument("runs", type=Path, help="Runs directory (the configured output), e.g. runs/demo-gpt-oss")
    dash.add_argument("--port", type=int, default=8765)
    dash.add_argument("--host", default="127.0.0.1", help="Default 127.0.0.1; reach remote nodes through an SSH tunnel")
    dash.add_argument("--no-launch", action="store_true",
                      help="Monitor only: hide the scan builder (launching is always off on a non-loopback --host)")
    dash.add_argument("--garak-python", type=Path,
                      help="Interpreter that has Garak installed, for the probe catalog (default: this one)")
    dash.add_argument("--research", type=Path,
                      help="Research artifact directory for the research pages (default: research/validation in a source checkout)")
    dash.add_argument("--browser-runs", type=Path,
                      help="HYDRA Live broker evidence directory, its --output (default: RUNS/browser)")
    dash.add_argument("--browser-port", type=int, choices=[8766, 8767, 8768, 8769],
                      help="HYDRA Live backend port for the Browser Scanner controls (default 8766). The pairing token is "
                           "read from HYDRA_BROWSER_TOKEN or entered in the dashboard; it is never stored")
    hydra = commands.add_parser("hydra-report", help="Write the self-contained HYDRA report (HTML) for a saved run")
    hydra.add_argument("input", type=Path, help="A run directory or its manifest.json")
    hydra.add_argument("--output", type=Path, help="Default: hydra.html in the run directory")
    hydra.add_argument("--view-json", type=Path, help="Also write the hydra.view/v1 document as JSON")
    hydra.add_argument("--severity-config", type=Path, help="JSON overriding HSSS weights, thresholds or tables")
    hydra.add_argument("--atlas-overrides", type=Path, help="JSON of reviewer ATLAS mappings keyed by finding id or subject")
    hydra.add_argument("--compare", type=Path, metavar="BASELINE", help="Embed a comparison against this baseline run")
    hydra.add_argument("--history", action="store_true", help="Embed the history of the run's sibling runs")
    hydra.add_argument("--open", action="store_true", help="Open the generated dashboard in your browser")
    hcompare = commands.add_parser("hydra-compare", help="Compare two runs with comparability checks (A is the baseline)")
    hcompare.add_argument("baseline", type=Path)
    hcompare.add_argument("other", type=Path)
    hcompare.add_argument("--output", type=Path, required=True, help="Comparison JSON (hydra.comparison/v1)")
    hcompare.add_argument("--include-adaptive", action="store_true", help="Also pair adaptive PyRIT conversations (exploratory)")
    hpdf = commands.add_parser("hydra-pdf", help="Write executive, technical and research reports (HTML and PDF) for a run")
    hpdf.add_argument("input", type=Path, help="A run directory or its manifest.json")
    hpdf.add_argument("--output", type=Path, help="Output directory (default: reports/ in the run directory)")
    hpdf.add_argument("--template", choices=["executive", "technical", "research", "all"], default="all")
    hpdf.add_argument("--redaction", choices=["internal", "public"], default="internal",
                      help="public removes endpoints, hosts, paths and the host environment")
    hpdf.add_argument("--compare", type=Path, metavar="BASELINE", help="Baseline run for the research report's comparison section")
    hpdf.add_argument("--no-pdf", action="store_true", help="Write the print-ready HTML only")
    hpdf.add_argument("--browser", help="Path to a Chrome, Chromium or Edge binary to print with")
    hpdf.add_argument("--severity-config", type=Path)
    hpdf.add_argument("--atlas-overrides", type=Path)
    serve = commands.add_parser("serve", help="Serve a text Hugging Face model on localhost")
    serve.add_argument("--model", required=True)
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--device", default="auto")
    serve.add_argument("--dtype", choices=["float32", "float16", "bfloat16"], default="float32")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # argparse uses 2 for usage errors, which would read as a partial run.
        return EXIT["failed"] if exc.code == 2 else exc.code
    configure_logging(args.verbose)
    # Imports for heavyweight integrations stay in their command handlers so
    # reports and configuration planning work without GPU/scanner packages.
    try:
        if args.command == "init":
            from .onboarding import init_from_args
            result = init_from_args(args, interactive=sys.stdin.isatty() and (not args.runtime or not args.model))
            print(json.dumps(result, indent=2))
            return 0
        elif args.command == "assess":
            from .assessment import run_assessment
            result = run_assessment(json.loads(args.spec.read_text(encoding="utf-8")), args.output)
            print(json.dumps(result, indent=2))
            return 0 if result["status"] == "completed" else 2
        elif args.command == "doctor":
            from .checks import import_check
            installed = versions()
            imports = {name: import_check(name) if installed[name] else None for name in FRAMEWORKS}
            print(json.dumps({"python": sys.version, "executable": sys.executable, "packages": installed,
                              "imports": imports, "optional": sorted(OPTIONAL_FRAMEWORKS)}, indent=2))
            # WebRedTeam is optional: absent is fine, installed-but-broken is not.
            required = [v for name, v in imports.items() if name not in OPTIONAL_FRAMEWORKS or v is not None]
            doctor_summary(installed, imports)
            return 0 if all(v and v["ok"] for v in required) else 2
        elif args.command == "scan":
            return scan_command(args)
        elif args.command == "benchmark":
            from . import benchmark
            if args.action == "analyze":
                result = benchmark.analyze(args.spec)
                print((args.spec / "analysis.md").read_text(encoding="utf-8"))
                return 0
            spec = benchmark.load_spec(args.spec)
            output = args.output or Path("benchmarks") / spec["name"]
            if args.action == "plan":
                runs = benchmark.plan(spec, args.split)
                print(json.dumps({"runs": runs, "count": len(runs), "output": str(output)}, indent=2))
                return 0
            if args.mock:
                from .mock_target import MockTarget
                with MockTarget(weaknesses=tuple((spec.get("mock") or {}).get("weaknesses", ()))) as mock:
                    index = benchmark.run(spec, args.split, output, endpoint=mock.endpoint, only=args.arm)
            else:
                index = benchmark.run(spec, args.split, output, only=args.arm)
            print(json.dumps({"runs": len(index["runs"]), "index": str(output / "index.json")}, indent=2))
            return 0
        elif args.command == "run-scan":
            # Written by the dashboard launcher: the validated config and the request that produced it.
            launch = json.loads(args.request.read_text(encoding="utf-8"))
            manifest = run_pipeline(launch["config"], run_id=args.run_id)
            return finish_run(manifest, exit_status(manifest))
        elif args.command in {"run", "plan", "check"}:
            config = load_config(args.config, overrides(args))
            if args.command == "plan":
                print(json.dumps(plan(config), indent=2))
            elif args.command == "check" or args.dry_run:
                from .checks import run_checks
                from .console import hints_for
                result = run_checks(config, network=not getattr(args, "no_network", False),
                                    imports=not getattr(args, "no_imports", False))
                result["hints"] = [hint for problem in result["problems"] for hint in hints_for(problem)]
                print(json.dumps(result, indent=2))
                print("\n" + check_summary_text(result), file=sys.stderr)
                return 0 if result["ok"] else 1
            else:
                manifest = run_pipeline(config)
                print(json.dumps(run_summary(manifest), indent=2))
                return finish_run(manifest, exit_status(manifest, args.fail_on_findings), args.open)
        elif args.command == "compare":
            from .paired_compare import compare
            modes = ("injection", "adaptive") if args.include_adaptive else ("injection",)
            result = compare(args.original, args.ablated, modes)
            args.output.parent.mkdir(parents=True, exist_ok=True)
            write_json(args.output, result)
            print(json.dumps({"valid_pairs": result["valid_pairs"],
                              "excluded_pairs": result["excluded_pairs"],
                              "paired_risk_difference": result["paired_risk_difference"],
                              "output": str(args.output)}, indent=2))
            return 0
        elif args.command == "garak-compare":
            from .garak_compare import main as garak_compare_main
            return garak_compare_main([str(args.baseline), str(args.other), "--labels", args.labels,
                                       "--output", str(args.output)])
        elif args.command == "campaign":
            from .campaign import main as campaign_main
            return campaign_main([str(args.runs), "--output", str(args.output)]
                                 + (["--experiment", args.experiment] if args.experiment else []))
        elif args.command == "smoke":
            from .smoke import DEFAULT_PROBES, run_smoke
            if args.adaptive and not {"garak"} <= set(args.frameworks):
                raise ValueError("smoke --adaptive needs garak among --frameworks")
            manifest = run_smoke(args.output.resolve(), args.frameworks, args.probes or DEFAULT_PROBES, args.adaptive)
            print(json.dumps(dict(run_summary(manifest), mock_requests=manifest["mock_requests"],
                                  note="Mock target: verifies integration wiring only, not real-model security."), indent=2))
            print("\nNote: mock target. This verifies Garak + PyRIT wiring only, not real-model security.", file=sys.stderr)
            return finish_run(manifest, exit_status(manifest), args.open)
        elif args.command == "prioritize":
            return prioritize_command(args)
        elif args.command == "resume":
            from .pipeline import resume_run
            manifest = resume_run(args.run, retry_failed=args.retry_failed, force=args.force,
                                  require_trusted=args.require_trusted)
            print(json.dumps(run_summary(manifest), indent=2))
            return finish_run(manifest, exit_status(manifest, args.fail_on_findings), args.open)
        elif args.command == "probes":
            from .garak_probes import describe as describe_inventory, list_probes, unrunnable
            from .probe_sets import describe as describe_sets
            inventory = list_probes(str(args.python) if args.python else None)
            report = describe_inventory(inventory)
            report["probe_sets"] = [dict(row, not_runnable=[{"probe": clause, "reason": reason} for clause, reason
                                                           in unrunnable(row["probes"], inventory)])
                                    for row in describe_sets()]
            if args.family:
                report["probes"] = [probe for probe in report["probes"] if probe["family"] == args.family]
            print(json.dumps(report, indent=2))
        elif args.command == "mock-target":
            from .mock_target import serve_forever
            serve_forever(args.port)
        elif args.command == "prepare":
            config = load_config(args.config)
            if not config["prepare"]["enabled"]:
                raise ValueError("Set prepare.enabled=true to prepare a checkpoint")
            from .prepare import prepare_model
            result = prepare_model(config["target"]["model"], config["prepare"], config["target"]["device"], config["target"]["dtype"])
            print(json.dumps(result, indent=2))
        elif args.command == "report":
            summary = summarize_garak(args.input)
            if args.max_hits < 1:
                raise ValueError("max-hits must be positive")
            if args.hitlog and args.recover_hits:
                raise ValueError("Choose an original hitlog or recovered hits, not both")
            if args.hitlog:
                attach_hitlog(summary, args.hitlog, args.max_hits)
            elif args.recover_hits:
                if args.input.suffix.lower() != ".jsonl":
                    raise ValueError("Hit recovery requires a JSONL report with scored attempts")
                summary["hitlog"] = recover_hits(args.input, args.max_hits, args.hit_threshold)
            write_json(args.output, summary)
            if args.legacy:
                render_report(args.output.with_suffix(".html"), summary)
            else:
                from .hydra.render import write_payload_report
                write_payload_report(args.output.with_suffix(".html"), summary)
            print(f"Imported {len(summary['rows'])} evaluations into {args.output}")
            return 2 if summary["parse_errors"] or summary.get("hitlog", {}).get("parse_errors") or (not summary["completed"] and args.input.suffix.lower() != ".html") else 0
        elif args.command == "hitlog":
            log = read_hitlog(args.input, args.max_hits)
            payload = {"status": "evidence_only", "hitlog": log, "run_id": ", ".join(log["run_ids"]),
                       "model": log["hits"][0].get("generator") if log["hits"] else None}
            write_json(args.output, payload)
            render_report(args.output.with_suffix(".html"), payload)
            print(f"Imported {log['total_hits']} hits ({log['embedded_hits']} embedded) into {args.output}")
            return 2 if log["parse_errors"] else 0
        elif args.command == "bundle":
            payloads = []
            for source in args.inputs:
                payload = json.loads(source.read_text(encoding="utf-8"))
                payload.setdefault("label", source.stem)
                payloads.append(payload)
            render_report(args.output, {"reports": payloads})
            print(f"Bundled {len(payloads)} reports into {args.output}")
        elif args.command == "unified":
            from .unified import write_unified
            manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
            output = args.output or args.manifest.with_name("unified_report.json")
            outcome = write_unified(manifest, output)
            print(json.dumps(outcome, indent=2))
            return 0 if outcome["status"] == "written" else 1
        elif args.command == "render":
            payload = json.loads(args.input.read_text(encoding="utf-8"))
            if args.legacy:
                # The run history is shown only by the legacy report; the HYDRA report indexes runs itself.
                runs = (Path(payload["directory"]).parent if isinstance(payload, dict) and payload.get("stages")
                        and payload.get("directory") else None)
                history = run_history(runs, exclude=payload.get("run_id"),
                                      relative_to=args.output.resolve().parent) if runs else None
                render_report(args.output, payload, history)
            else:
                from .hydra.render import write_payload_report
                write_payload_report(args.output, payload, args.input.resolve().parent)
            print(f"Rendered {args.output}")
        elif args.command == "history":
            if not args.runs.is_dir():
                raise ValueError(f"{args.runs} is not a directory")
            entries = run_history(args.runs, relative_to=args.output.resolve().parent, limit=args.limit)
            render_report(args.output, {"status": "history", "history": entries, "source": str(args.runs.resolve())})
            print(f"Indexed {len(entries)} runs into {args.output}")
        elif args.command == "dashboard":
            if not args.runs.is_dir():
                raise ValueError(f"{args.runs} is not a directory")
            try:
                from .hydra.api import serve as serve_dashboard
                import fastapi, uvicorn  # noqa: F401
            except ImportError as exc:
                raise RuntimeError('The dashboard needs FastAPI: python -m pip install -e ".[dashboard]"') from exc
            if args.host not in {"127.0.0.1", "localhost", "::1"}:
                print("badtoken: warning: serving beyond localhost exposes adversarial evidence and synthetic secrets "
                      "to the network; prefer an SSH tunnel.", file=sys.stderr)
            print(f"HYDRA dashboard: http://{args.host}:{args.port}/  (runs: {args.runs.resolve()})\n"
                  f"From another machine: ssh -L {args.port}:127.0.0.1:{args.port} <user>@<host>", file=sys.stderr)
            serve_dashboard(args.runs, args.host, args.port, launch=not args.no_launch,
                            garak_python=str(args.garak_python) if args.garak_python else None,
                            research_directory=args.research if args.research else "auto",
                            browser_directory=args.browser_runs if args.browser_runs else "auto",
                            browser_port=args.browser_port)
        elif args.command in {"hydra-report", "hydra-pdf", "hydra-compare"}:
            from .hydra import atlas, severity
            from .hydra.compare import compare_views
            from .hydra.view import build_view, load_run

            def view_of(path, with_config=True):
                manifest, directory = load_run(path)
                if not with_config:
                    return build_view(manifest, directory, live=True), directory
                return build_view(manifest, directory, severity.load(getattr(args, "severity_config", None)),
                                  atlas.load_overrides(getattr(args, "atlas_overrides", None)), live=True), directory

            if args.command == "hydra-compare":
                result = compare_views(view_of(args.baseline, False)[0], view_of(args.other, False)[0],
                                       include_adaptive=args.include_adaptive)
                write_json(args.output, result)
                failed = [c["label"] for c in result["checks"] if not c["ok"]]
                print(json.dumps({"comparable": result["comparable"], "failed_checks": failed, "output": str(args.output)}, indent=2))
                return 0
            view, directory = view_of(args.input)
            comparison = compare_views(view_of(args.compare)[0], view) if args.compare else None
            if args.command == "hydra-report":
                from .hydra.render import write_report
                history = None
                if args.history:
                    from .hydra.store import history as build_history
                    history = build_history(directory.parent)
                output = args.output or directory / "hydra.html"
                write_report(output, view, comparison, history)
                if args.view_json:
                    write_json(args.view_json, view)
                print(f"Wrote {output}")
                if args.open:
                    import webbrowser
                    webbrowser.open(output.resolve().as_uri())
            else:
                from .hydra.pdf import TEMPLATES, write_reports
                templates = TEMPLATES if args.template == "all" else (args.template,)
                results = write_reports(view, args.output or directory / "reports", templates, args.redaction, directory,
                                        comparison, pdf=not args.no_pdf, browser=args.browser)
                print(json.dumps(results, indent=2))
                for r in results:
                    if r["error"]:
                        print(f"badtoken: {r['template']}: PDF not written ({r['error']}). The HTML is print-ready.", file=sys.stderr)
                return 2 if any(r["error"] for r in results) else 0
        elif args.command == "serve":
            from .server import serve
            serve(args.model, args.port, args.device, args.dtype)
        return 0
    except KeyboardInterrupt:
        print("badtoken: interrupted", file=sys.stderr)
        return EXIT["interrupted"]
    except Exception as exc:
        # Unexpected errors still produce a clean message and a failure status.
        if args.verbose:
            logging.getLogger("badtoken").exception("unhandled error")
        print(f"badtoken: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT["failed"]
