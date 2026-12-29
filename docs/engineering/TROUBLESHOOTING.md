# Troubleshooting

Start with the two built-in diagnostics. Both print a fix-it hint for each problem and never send
attack prompts:

```sh
python -m badtoken doctor               # Python, packages, and whether each framework actually imports
python -m badtoken check config.json    # the above plus the live endpoint: /models and one chat call
```

Problems with running scans and endpoints are covered where they are documented in depth:

- first-run problems (server not running, model ID mismatch, API keys): [quickstart, Troubleshooting](../quickstart.md#troubleshooting);
- Garak → PyRIT follow-up and adaptive engine: [guide, chapter 9](../AUTOMATED_GARAK_PYRIT_GUIDE.md#chapter-9--troubleshooting);
- HYDRA Live pairing, native host and target adapters: [HYDRA_LIVE.md](../HYDRA_LIVE.md).

This page covers installation, platform and development problems.

| Symptom | Cause | What to do |
| --- | --- | --- |
| `doctor` reports a framework import blocked on Windows, naming a `.dll` or `.pyd` file | Smart App Control or App Control blocked an unsigned native library (`pyarrow`, `torch`, SciPy) by reputation; the verdict can change over time | Keep the protection on. On the development machine `torch==2.13.0` (Garak's minimum) loaded when 2.15.0 was blocked. Or run Garak from a separate environment with `garak.python`. |
| `pip install ".[scan,redteam]"` fails resolving `datasets` on Python 3.14 | Old pip or a pinned constraint forcing the 3.10–3.13 pair | Upgrade pip; the extras select Garak 0.17.1 + PyRIT 0.14.0 on 3.14 automatically. See [COMPATIBILITY.md](COMPATIBILITY.md). |
| Huge CUDA downloads when installing `scan` or `redteam` | PyTorch defaults to CUDA wheels on Linux | Install CPU PyTorch first: `pip install torch --index-url https://download.pytorch.org/whl/cpu`. |
| `FileNotFoundError` for `atlas_data.json` after installing a wheel | Wheels built from `main` up to commit 93ca659 left the ATLAS taxonomy out of the package data | Reinstall from a current checkout or wheel. `tests/test_package_data.py` now fails if any data file is undeclared. |
| PowerShell: `Activate.ps1 cannot be loaded because running scripts is disabled` | Execution policy blocks the virtual environment's activation script | Activate from cmd with `.venv\Scripts\activate.bat`, or skip activation and run `.venv\Scripts\python.exe -m pip ...` and `.venv\Scripts\python.exe -m badtoken ...`. Do not change the execution policy. |
| PowerShell: `npm.ps1 cannot be loaded because running scripts is disabled` | Execution policy blocks `.ps1` shims | Use `npm.cmd ci` and `npm.cmd run build`, or `scripts\windows\hydra-live.cmd`. Do not change the execution policy. |
| `check_generated_assets.py` reports a mismatch only on Windows | A dashboard build input was checked out with CRLF line endings | See [TESTING.md, Generated assets](TESTING.md#generated-assets). |
| `check_generated_assets.py` reports a mismatch everywhere | The committed bundle is stale or was built from a different lockfile | Run `npm ci && npm run build` in `frontend/` and commit `badtoken/assets/hydra/index.html` with the change that caused it. |
| Report rendering tests skip with "Chrome/Edge not found" | No Chromium-family browser on `PATH` | Install Chrome or Edge, or set `BADTOKEN_BROWSER` to the browser binary. |
| A browser test fails with "browser could not start" | The binary exists but cannot start (sandbox, missing libraries, wrong architecture) | Run the binary with `--headless=new --dump-dom about:blank` by hand to see its error; on Linux containers, install its shared libraries. |
| A browser test fails with "browser timed out" | The renderer hung, often from too little shared memory in containers | Rerun; in containers, raise `/dev/shm` or set `BADTOKEN_BROWSER` to a different Chromium build. The test kills the whole browser process group and removes its profile. |
| `run_tests.py` exits 1 with "skips exceeds the budget" | More tests skipped for that cause than expected, usually a dependency that is no longer installed | Read the "skip reasons" in the output or job summary and install what is missing (`pip install -e ".[test]"`). |
| `build_release.py`: "version mismatch" | `pyproject.toml` and `badtoken/__init__.py`, or the extension's `package.json` and `manifest.json`, disagree | Make them match; see [COMPATIBILITY.md, Versioning](COMPATIBILITY.md#versioning). |
| `build_release.py`: "is missing required entries" | A file listed as required in `scripts/release_manifest.json` is not in the revision being packaged | Commit the file, or update the manifest if the file was intentionally removed. |
| `badtoken resume` refuses to continue | The installed Garak/PyRIT versions differ from those recorded in the run | Resume in the environment that started the run. |
| A run is marked `running` and its process cannot be inspected (`resume` asks for `--force`; the dashboard will not resume or force-stop it) | The run's process was killed, and its PID now belongs to a process of another account (or, on Windows, a protected one), so its start time cannot be compared with the one recorded | Check that the run is no longer executing (Task Manager, `ps`), then continue it with `python -m badtoken resume --force runs/<run id>`. Never use `--force` while the run may still be running: two scans would write into one directory. |
| The dashboard says it "does not resume this run" (or a dashboard resume exits with "Not resuming ... --require-trusted") | Another account owns or can write the run folder or its `manifest.json`, owns the runs directory holding it (an owner other than you or root), or can write that runs directory (group- or world-writable and not sticky), so the run folder could have been replaced; resuming runs the configuration in that manifest | Check `manifest.json`. If the runs directory is writable by others, make it sticky (`chmod +t`) or private; if another account owns it, no mode helps: use a runs directory you own or have it chowned to you. Or continue the run yourself with `python -m badtoken resume runs/<run id>` (it warns and continues). See [HYDRA_DASHBOARD.md](../HYDRA_DASHBOARD.md). |
| A run directory has absolute paths from another machine | Campaign configs and manifests record the paths of the machine that ran them | Expected for run outputs. They are ignored by Git and excluded from release archives. |
