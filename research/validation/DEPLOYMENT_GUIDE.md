# Deployment guide

## Local fixture validation

From a full Git checkout, Python 3.10–3.13 is supported by the package. The recorded study used 3.12.14. A CPU-only, dependency-minimal environment is enough:

```bash
python -m venv .venv-validation
# Linux/macOS:
source .venv-validation/bin/activate
# PowerShell alternative: .venv-validation\Scripts\Activate.ps1
python -m pip install -e .
python scripts/validate_research.py --output research/validation/artifacts/local-new-run
python -m unittest discover -s tests -v
```

The output directory must be empty. The script uses Git to load the exact baseline classes; a downloaded ZIP without history is insufficient. It makes no network calls and starts no model server. Do not install native extras merely to run this study.

## Native framework fixtures

Use a Linux environment permitted to load the pinned dependencies. Install CPU PyTorch followed by `.[scan,redteam,images,dashboard]` as in `.github/workflows/offline-tests.yml`. Run `python -m badtoken doctor`, then the native fixture tests with `BADTOKEN_TEST_INTEGRATIONS=1`. This installs packages but targets only local fixtures. Windows Application Control failures need an approved environment, not a policy bypass.

## Chimera

The user's project/environment is `badtoken`; usual hosts are chimera12/13 with an A100. These are context, not a verified allocation. Fixture validation needs no GPU or vLLM. From a scheduler allocation, activate `badtoken`, enter the full repository checkout, and run the fixture script. The new [SLURM template](../../scripts/slurm/validate_research.sbatch) requests CPU resources only and accepts site-specific account/partition flags at submission time.

Existing model-serving examples and `scripts/slurm/benchmark_qwen25.sbatch` remain available, but no real-model command was executed in this task. Before using them, independently verify scheduler policy, CUDA/driver compatibility, model revision, GPU memory and explicit target budget. The legacy benchmark is descriptive, not a fair confirmatory A–G study.

## Reports and browser deployment

The standard scanner still generates the HYDRA HTML dashboard by default. Use `python -m badtoken render RUN/manifest.json --output RUN/report.html` to rebuild an existing report. Serve saved runs locally with `python -m badtoken dashboard RUNS_DIRECTORY` (inspect `--help` for bind/port flags), then use an SSH tunnel from your laptop for cluster viewing. Do not expose the evidence service publicly. Download a self-contained HTML report to view locally if preferred.

For the extension, follow [browser-extension.md](../../docs/browser-extension.md). The extension and Python bridge must use compatible versions, authorized origins and a usable target profile. Enterprise multi-tenant hosting is outside current supported scope.
