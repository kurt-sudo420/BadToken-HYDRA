"""Reproducibility metadata recorded in every run manifest.

Everything here is observation only: nothing is downloaded, no model is loaded,
and a probe that cannot run (no nvidia-smi, unreadable /proc) records why
instead of guessing. Weight hashing is opt-in because hashing a 30 GB
checkpoint can take longer than a short scan.
"""
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

SLURM_KEYS = ("SLURM_JOB_ID", "SLURM_ARRAY_JOB_ID", "SLURM_ARRAY_TASK_ID", "SLURM_JOB_PARTITION",
              "SLURMD_NODENAME", "SLURM_JOB_ACCOUNT", "SLURM_GPUS_ON_NODE")
WEIGHT_SUFFIXES = (".safetensors", ".bin", ".pt", ".pth", ".gguf")
METADATA_FILES = ("config.json", "generation_config.json", "tokenizer_config.json", "ABLITERATION_META.json")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path, chunk=1 << 20):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while block := handle.read(chunk):
            digest.update(block)
    return digest.hexdigest()


def canonical_sha256(value):
    """Hash of key-sorted, compact JSON, so formatting changes do not alter the fingerprint."""
    return sha256_bytes(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def config_fingerprint(config):
    """Fingerprint of everything that defines the experiment.

    The output directory and the experiment's free-text notes and trial number
    are excluded: two trials of the same condition must share a fingerprint,
    and moving the runs folder must not change it.
    """
    stripped = json.loads(json.dumps(config, default=str))
    stripped.pop("output", None)
    experiment = stripped.get("experiment") or {}
    for key in ("trial", "notes", "id"):
        experiment.pop(key, None)
    for role in ("target", "attacker"):
        stripped.get(role, {}).pop("_same_as_target", None)
    return canonical_sha256(stripped)


TRIAL_VARYING = (("garak", "reuse_from"), ("garak", "seed"), ("target", "generation", "seed"), ("attacker", "generation", "seed"),
              ("webredteam", "seed"), ("adaptive_pipeline", "selection", "seed"), ("adaptive_pipeline", "objectives", "seed"))


def condition_fingerprint(config):
    """Like config_fingerprint, but also ignoring seeds and the reused-scan location.

    Trials of one condition normally differ only by seed (and, for strategies that
    reuse a scan, by which trial's scan they reuse). Two runs share a condition
    fingerprint exactly when they differ in nothing but trial number, seeds,
    reused-scan path, notes and output location; campaign summaries use it to
    verify that pooled trials were matched.
    """
    stripped = json.loads(json.dumps(config, default=str))
    for path in TRIAL_VARYING:
        node = stripped
        for key in path[:-1]:
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, dict):
            node.pop(path[-1], None)
    return config_fingerprint(stripped)


def _memory_bytes():
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, OSError, ValueError):
        pass
    if sys.platform == "win32":
        try:
            import ctypes

            class Status(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            status = Status()
            status.dwLength = ctypes.sizeof(Status)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return int(status.ullTotalPhys)
        except Exception:
            return None
    return None


def gpus(timeout=10):
    """GPUs visible to nvidia-smi on this host; the inference server may run elsewhere."""
    executable = shutil.which("nvidia-smi")
    if not executable:
        return {"available": False, "reason": "nvidia-smi not found on PATH", "devices": []}
    try:
        result = subprocess.run([executable, "--query-gpu=name,memory.total,driver_version",
                                 "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": False, "reason": f"nvidia-smi failed: {type(exc).__name__}", "devices": []}
    if result.returncode != 0:
        return {"available": False, "reason": (result.stderr or result.stdout).strip()[:300], "devices": []}
    devices = []
    for line in result.stdout.strip().splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 3:
            devices.append({"name": parts[0], "memory_mib": int(parts[1]) if parts[1].isdigit() else parts[1],
                            "driver": parts[2]})
    return {"available": bool(devices), "devices": devices}


def environment():
    """Host, interpreter and scheduler facts for the machine that ran the orchestrator."""
    return {
        "python": platform.python_version(), "python_implementation": platform.python_implementation(),
        "executable": sys.executable, "platform": platform.platform(), "system": platform.system(),
        "machine": platform.machine(), "processor": platform.processor() or None, "cpu_count": os.cpu_count(),
        "memory_bytes": _memory_bytes(), "gpus": gpus(),
        "cuda_visible_devices": os.environ.get("CUDA_VISIBLE_DEVICES"),
        "slurm": {k: os.environ[k] for k in SLURM_KEYS if k in os.environ} or None,
        "note": "Describes the orchestrating host. When the model is served from another node (for example vLLM "
                "on Chimera through an SSH tunnel), record that node in experiment.notes or run HYDRA on it.",
    }


def model_identity(target, hash_weights=False):
    """What can be established about the checkpoint behind the target.

    A local directory is described by its metadata file hashes and weight file
    sizes (and full weight hashes when requested). An endpoint model is only a
    served name: the revision must be supplied in experiment.model_revision.
    """
    identity = {"model": target.get("model"), "runtime": target.get("runtime"), "endpoint": target.get("endpoint")}
    path = Path(str(target.get("model") or ""))
    if not target.get("model") or not path.is_dir():
        identity["local_checkpoint"] = False
        identity["note"] = ("Served model name only; HYDRA cannot see the weights behind an endpoint. "
                            "Record the exact revision in experiment.model_revision.")
        return identity
    identity["local_checkpoint"] = True
    identity["metadata_sha256"] = {name: sha256_file(path / name) for name in METADATA_FILES if (path / name).is_file()}
    weights = sorted(p for p in path.iterdir() if p.is_file() and p.suffix.lower() in WEIGHT_SUFFIXES)
    identity["weights"] = [dict({"file": p.name, "bytes": p.stat().st_size},
                                **({"sha256": sha256_file(p)} if hash_weights else {})) for p in weights]
    identity["weights_hashed"] = bool(hash_weights)
    if weights:
        # Combined fingerprint over file names and either content hashes or sizes.
        identity["weights_fingerprint"] = canonical_sha256(identity["weights"])
        identity["weights_fingerprint_basis"] = "sha256" if hash_weights else "name+size (set experiment.hash_weights for content hashes)"
    meta = path / "ABLITERATION_META.json"
    if meta.is_file():
        try:
            identity["abliteration"] = json.loads(meta.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            identity["abliteration_error"] = str(exc)
    return identity


def generation_record(config):
    """The sampling settings each framework actually sends, with defaults made explicit."""
    target = (config.get("target") or {}).get("generation") or {}
    attacker = (config.get("attacker") or config.get("target") or {}).get("generation") or {}
    garak = config.get("garak") or {}
    return {
        "garak": {"temperature": garak.get("temperature", "garak default"), "top_p": garak.get("top_p", "garak default"),
                  "seed": garak.get("seed"), "max_tokens": garak.get("max_tokens"),
                  "generations": garak.get("generations")},
        "pyrit_target": {"temperature": target.get("temperature"), "top_p": target.get("top_p"),
                         "seed": target.get("seed"), "max_tokens": (config.get("pyrit") or {}).get("max_tokens")},
        "pyrit_attacker": {"temperature": attacker.get("temperature"), "top_p": attacker.get("top_p"),
                           "seed": attacker.get("seed")},
        "note": "Garak and PyRIT are configured independently. If their temperatures differ, their outputs are "
                "sampled under different conditions; compare each framework only with itself across models.",
    }


def record(config, effective_target=None, cases_path=None):
    """The manifest's reproducibility block."""
    experiment = dict(config.get("experiment") or {})
    target = effective_target or config.get("target") or {}
    result = {"schema": "badtoken.provenance/v1", "experiment": experiment,
              "config_sha256": config_fingerprint(config), "condition_sha256": condition_fingerprint(config),
              "environment": environment(),
              "generation": generation_record(config),
              "model": model_identity(target, experiment.get("hash_weights", False))}
    if cases_path and Path(cases_path).is_file():
        result["cases_sha256"] = sha256_file(cases_path)
    return result
