# Changelog

User-visible changes to BadToken are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions: Python package `badtoken`,
HYDRA dashboard bundle and HYDRA Live extension are versioned separately; see
[docs/engineering/COMPATIBILITY.md](docs/engineering/COMPATIBILITY.md#versioning).

Earlier history is in the Git log and in the dated rounds of [VALIDATION.md](VALIDATION.md); this file
starts with the repository stabilization work.

## Unreleased

### Fixed

- Wheels now include the MITRE ATLAS taxonomy (`badtoken/hydra/atlas_data.json`); before, an installed
  wheel failed with `FileNotFoundError` when mapping findings to ATLAS.
- Release archives are built from the files committed at one Git revision. Before, the source archive
  included untracked local files and left out the frontend, extension, research evidence, campaigns and
  CI configuration, and rebuilding it gave identical bytes only by accident.
- The committed dashboard bundle now rebuilds byte for byte on Windows checkouts with
  `core.autocrlf=true`.
- A process-liveness test that failed intermittently under load now waits for its child to start.
- A broken link to v0.5 real-application evidence that was never committed now says that the evidence is
  unavailable.

### Added

- `test` and `dev` extras (`pip install -e ".[test]"`, `".[dev]"`).
- `scripts/run_tests.py`, which reports every test outcome and groups skips by cause.
- `scripts/check_generated_assets.py`, `scripts/check_doc_links.py` and a manifest-driven
  `scripts/build_release.py` with `RELEASE_INFO.json`, `SHA256SUMS` and `release-manifest.json`.
- Portability tests for non-ASCII paths, standard input, process-tree cleanup and `doctor`.
- CI on Python 3.10–3.14, Windows on three Python versions, packaging, documentation links and a Windows
  dashboard rebuild.
- Engineering documentation under `docs/engineering/`, a user guide, contribution and security policies,
  and issue and pull request templates.

### Changed

- The README is shorter; the detailed usage reference moved to `docs/USER_GUIDE.md` unchanged.
- Report rendering tests report why a browser failed (could not start, timed out, failed, no document)
  and always clean up their profile and processes.
