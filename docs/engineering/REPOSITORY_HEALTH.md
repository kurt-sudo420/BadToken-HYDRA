# Repository health

The current, measured state of the repository. Update this page when a measurement changes; keep
older measurements in the dated audits rather than here.

Last measured: 2026-12-15, on the `claude/repository-stabilization` branch, in a clean clone, Linux
x86_64. Windows figures come from CI. How each number was produced is in
[FINAL_REPOSITORY_AUDIT.md](FINAL_REPOSITORY_AUDIT.md).

## Checks

| Check | How | Current result |
| --- | --- | --- |
| Python offline suite, test extra | `python scripts/run_tests.py`, Python 3.10–3.14 | See the audit's before/after table |
| Python offline suite, no extras | same, Python 3.10 and 3.14 | See the audit's before/after table |
| Lint | `ruff check badtoken tests scripts badtoken.py` (ruff 0.17.7) | 0 findings |
| Type check | `mypy badtoken` (mypy 2.4.1) | 0 errors in 89 files |
| Dashboard tests and build | `npm run test:research && npm run build` | 21 of 21 pass; build succeeds |
| Committed dashboard bundle | `python scripts/check_generated_assets.py` | Identical bytes (718,026) on Linux |
| Extension tests and build | `npm test && npm run build` | 39 of 39 pass; build succeeds |
| Documentation links | `python scripts/check_doc_links.py` | 0 broken |
| Wheel | built twice with `SOURCE_DATE_EPOCH` | Byte-identical; includes the ATLAS taxonomy; installs and loads its data in a clean environment |
| Release archives | `python scripts/build_release.py --with-python --with-extension`, twice | All archives identical except the sdist (documented in [RELEASING.md](RELEASING.md)) |

## Known open items

Items that need the owner, or that wait on other work, are tracked in the
[findings register](FINAL_REPOSITORY_AUDIT.md#findings-register) and the
[roadmap](FINAL_REPOSITORY_AUDIT.md#roadmap). The most important:

- The repository has no license (owner decision).
- Dashboard and extension UI and accessibility work waits for the open redesign pull request.
- Large modules (`badtoken/assets/report.js`, `badtoken/browser/api.py`, `badtoken/hydra/view.py`,
  `badtoken/cli.py`) are documented but not yet split.
- macOS is not tested.
