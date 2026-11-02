"""Command-line entry points for execution and offline evidence review.

Exit codes: 0 completed, 1 failed (or invalid input), 2 partial (a framework
failed or some tests errored/skipped), 3 vulnerable findings with
--fail-on-findings, 130 interrupted.
"""
import argparse
import json
import logging
import sys
from pathlib import Path
from .config import FRAMEWORKS, load_config
from .pipeline import plan, run_pipeline, versions
from .reports import render_report, run_history, summarize_garak, write_json
from .hitlogs import attach_hitlog, read_hitlog, recover_hits

EXIT = {"completed": 0, "failed": 1, "partial": 2, "findings": 3, "interrupted": 130}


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
    parser.add_argument("--spec", help="Override with a native Garak --spec (e.g. 'probes.dan,tag:owasp:llm01')")
    parser.add_argument("--output", type=Path, help="Override the runs output directory")
    parser.add_argument("--fail-fast", action="store_true", help="Skip remaining frameworks after the first failure")


def overrides(args):
    """Translate CLI flags into dotted config overrides applied before validation."""
    result = {}
    if args.frameworks:
        result.update({f"{name}.enabled": name in args.frameworks for name in FRAMEWORKS})
    if args.probes:
        result.update({"garak.probes": args.probes, "garak.spec": None})
    if args.spec:
        result["garak.spec"] = args.spec
    if args.output:
        result["output"] = str(args.output.resolve())
    if args.fail_fast:
        result["orchestration.fail_fast"] = True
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
    results = manifest.get("results", {})
    return {"status": manifest["status"], "directory": manifest["directory"],
            "stages": {s["name"]: s["status"] for s in manifest["stages"]},
            "errors": {s["name"]: s["error"] for s in manifest["stages"] if s.get("error")},
            "verdicts": {name: info["verdicts"] for name, info in results.get("frameworks", {}).items()},
            "vulnerable": results.get("vulnerable"), "report": str(Path(manifest["directory"]) / "report.html")}


def main(argv=None):
    """Parse user arguments and return a conventional process exit status."""
    parser = argparse.ArgumentParser(prog="badtoken", description="Unified LLM security testing: Garak + PyRIT",
        epilog="Exit codes: 0 completed, 1 failed, 2 partial, 3 findings (--fail-on-findings), 130 interrupted")
    parser.add_argument("-v", "--verbose", action="store_true", help="Debug logging")
    commands = parser.add_subparsers(dest="command", required=True)
    models = commands.add_parser("models", help="List model IDs from an authorized OpenAI-compatible endpoint")
    models.add_argument("--runtime", required=True,
                        choices=["ollama", "lmstudio", "vllm", "llamacpp", "tgi", "openai"])
    models.add_argument("--endpoint", help="API base URL; localhost provider default if omitted")
    models.add_argument("--api-key-env", default="BADTOKEN_API_KEY",
                        help="Environment variable containing a remote endpoint token (never shown)")
    models.add_argument("--timeout", type=float, default=10.0)
    models.add_argument("--allow-remote", action="store_true",
                        help="Explicitly allow discovery from non-loopback endpoints")
    models.add_argument("--json", action="store_true", help="Machine-readable output")
    run = commands.add_parser("run", help="Verify the target, run selected frameworks, normalize results")
    add_selection(run)
    run.add_argument("--dry-run", action="store_true", help="Validate config, dependencies and connectivity only (same as 'check')")
    run.add_argument("--fail-on-findings", action="store_true", help="Exit 3 when any test has a vulnerable verdict")
    add_selection(commands.add_parser("plan", help="Show resolved configuration and stage order; no network"))
    check = commands.add_parser("check", help="Dry run: dependencies, imports, model discovery and one chat request")
    add_selection(check)
    check.add_argument("--no-network", action="store_true", help="Skip endpoint checks")
    check.add_argument("--no-imports", action="store_true", help="Skip framework import checks")
    smoke = commands.add_parser("smoke", help="Run real Garak + PyRIT end to end against a built-in mock target")
    smoke.add_argument("--frameworks", type=frameworks_arg, default=list(FRAMEWORKS))
    smoke.add_argument("--probes", help="Garak probes for the smoke run")
    smoke.add_argument("--output", type=Path, default=Path("runs") / "smoke")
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
    hits = commands.add_parser("hitlog", help="Create a standalone hitlog evidence dashboard")
    hits.add_argument("input", type=Path)
    hits.add_argument("--output", type=Path, required=True)
    hits.add_argument("--max-hits", type=int, default=1000)
    render = commands.add_parser("render", help="Rebuild an HTML dashboard from a saved manifest or summary")
    render.add_argument("input", type=Path)
    render.add_argument("--output", type=Path, required=True)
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
        if args.command == "models":
            from .discovery import discover_models
            result = discover_models(
                args.runtime, args.endpoint, api_key_env=args.api_key_env,
                timeout=args.timeout, allow_remote=args.allow_remote)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"Available models at {result['endpoint']} ({result['count']}):")
                for model in result["models"]:
                    print(f"  {model}")
                if not result["models"]:
                    print("  (none advertised; load/serve a model and retry)")
                print("Use the exact model ID with: python -m badtoken init --runtime "
                      + args.runtime + " --model <ID> --ack-authorized")
            return 0
        elif args.command == "doctor":
            from .checks import import_check
            installed = versions()
            imports = {name: import_check(name) if installed[name] else None for name in FRAMEWORKS}
            print(json.dumps({"python": sys.version, "executable": sys.executable, "packages": installed,
                              "imports": imports}, indent=2))
            return 0 if all(v and v["ok"] for v in imports.values()) else 2
        elif args.command in {"run", "plan", "check"}:
            config = load_config(args.config, overrides(args))
            if args.command == "plan":
                print(json.dumps(plan(config), indent=2))
            elif args.command == "check" or args.dry_run:
                from .checks import run_checks
                result = run_checks(config, network=not getattr(args, "no_network", False),
                                    imports=not getattr(args, "no_imports", False))
                print(json.dumps(result, indent=2))
                return 0 if result["ok"] else 1
            else:
                manifest = run_pipeline(config)
                print(json.dumps(run_summary(manifest), indent=2))
                return exit_status(manifest, args.fail_on_findings)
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
        elif args.command == "smoke":
            from .smoke import DEFAULT_PROBES, run_smoke
            manifest = run_smoke(args.output.resolve(), args.frameworks, args.probes or DEFAULT_PROBES)
            print(json.dumps(dict(run_summary(manifest), mock_requests=manifest["mock_requests"],
                                  note="Mock target: verifies integration wiring only, not real-model security."), indent=2))
            return exit_status(manifest)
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
            render_report(args.output.with_suffix(".html"), summary)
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
        elif args.command == "render":
            payload = json.loads(args.input.read_text(encoding="utf-8"))
            runs = Path(payload["directory"]).parent if isinstance(payload, dict) and payload.get("stages") and payload.get("directory") else None
            history = run_history(runs, exclude=payload.get("run_id"), relative_to=args.output.resolve().parent) if runs else None
            render_report(args.output, payload, history)
            print(f"Rendered {args.output}")
        elif args.command == "history":
            if not args.runs.is_dir():
                raise ValueError(f"{args.runs} is not a directory")
            entries = run_history(args.runs, relative_to=args.output.resolve().parent, limit=args.limit)
            render_report(args.output, {"status": "history", "history": entries, "source": str(args.runs.resolve())})
            print(f"Indexed {len(entries)} runs into {args.output}")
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
