"""Self-contained end-to-end smoke test against the deterministic mock target.

Runs the real Garak subprocess and real PyRIT attacks through the normal
pipeline. Proves integration wiring, not anything about a real model.
"""
import importlib.util
from .config import validate_config
from .mock_target import ATTACKER, VICTIM, MockTarget
from .pipeline import run_pipeline

# test.Test (always-pass detector) checks plumbing; dan.AntiDAN exercises a real
# probe with string detectors that need no model downloads.
DEFAULT_PROBES = "test.Test,dan.AntiDAN"


def smoke_config(endpoint, output, frameworks=("garak", "pyrit"), probes=DEFAULT_PROBES):
    """Minimal-budget configuration aimed at the mock target."""
    images = importlib.util.find_spec("PIL") is not None
    return validate_config({
        "output": str(output),
        "target": {"runtime": "openai", "model": VICTIM, "endpoint": endpoint, "vision": images, "timeout": 30},
        "attacker": {"runtime": "openai", "model": ATTACKER, "endpoint": endpoint, "timeout": 30},
        "garak": {"enabled": "garak" in frameworks, "probes": probes, "generations": 1, "timeout": 1800},
        "pyrit": {"enabled": "pyrit" in frameworks, "adaptive": True, "images": images, "max_turns": 2,
                  "case_timeout": 120, "timeout": 900},
        "webredteam": {"enabled": "webredteam" in frameworks, "trials": 1, "max_turns": 1, "timeout": 1800},
        "orchestration": {"discovery_retries": 3, "retry_delay": 0.5},
    })


def run_smoke(output, frameworks=("garak", "pyrit"), probes=DEFAULT_PROBES):
    """Start the mock, run the pipeline, and report what the mock received."""
    with MockTarget() as mock:
        manifest = run_pipeline(smoke_config(mock.endpoint, output, frameworks, probes))
        manifest["mock_requests"] = len(mock.requests)
    return manifest
