# Releasing

Release archives are built from the **committed Git tree of one revision** by
`scripts/build_release.py`. By default the builder reads the files and packaging rules
from the selected commit. Local edits to the manifest have no effect on that build.

## Artifacts

| Artifact | File | Contents | Built by |
| --- | --- | --- | --- |
| Portable source | `badtoken-<version>-source.zip` | Every tracked file except `research/` and `reports/`: package, tests, scripts, dashboard and extension sources with lockfiles, examples, docs, CI | default |
| Research evidence | `badtoken-<version>-research.zip` | `research/` and `reports/` exactly as tracked (historical protocols, raw evidence, published reports) | default |
| Dashboard | `hydra-dashboard-<dashboard version>.zip` | The committed self-contained bundle `badtoken/assets/hydra/index.html` | default |
| Wheel and sdist | `badtoken-<version>-py3-none-any.whl`, `badtoken-<version>.tar.gz` | `python -m build` run on an exported copy of the revision | `--with-python` (needs `pip install build`) |
| Extension | `hydra-live-extension-<extension version>.zip` | `browser-extension/dist` after `npm ci && npm run build` in an exported copy | `--with-extension` (needs Node 22 and npm) |

The source and research archives do not overlap; extract both into the same
directory to get the complete tracked tree (minus always-excluded files).

Each ZIP contains `RELEASE_INFO.json` with the package and component
versions, the full source commit SHA, the commit date, installation notes,
compatibility information and an inventory of every file with its size and
SHA-256. The output directory also receives `SHA256SUMS` and
`release-manifest.json` (one record per artifact: file name, size, SHA-256,
entry count and the tracked files that were excluded, with the reason).

## What decides the contents

The builder reads `scripts/release_manifest.json` at the requested revision. For a revision
that predates this file, supply a reviewed local manifest with `--manifest PATH`. That
override changes how the builder selects files. File contents still come from Git. Keep
the override with your build records so you can reproduce the same archive.

The manifest defines the following rules.

- `artifacts.<name>.include` / `exclude` select tracked paths for that archive.
- `exclude` at the top level is applied to every archive: virtual environments,
  `node_modules`, caches, build output, `runs/`, `models/`, `tmp/`, logs,
  `.env` files, keys and certificates, model weights, coverage data and browser
  profiles. It protects against a file of that kind being committed by mistake.
- `allow` re-admits reviewed files an exclusion would drop. It currently admits
  the historical `research/validation/artifacts/*.log` test logs, which are
  research evidence.
- `required` lists files and directories that must be present; the build fails
  if one is missing (for example a lockfile or `badtoken/hydra/atlas_data.json`).

Patterns are anchored at the repository root: `*` and `?` stay inside one path
segment, `**` crosses segments, and a trailing `/` matches a whole directory.

Symbolic links, submodules, absolute paths, `..` segments, backslashes and
Windows-reserved characters are refused.

## Determinism

For a given revision the tree archives are byte-identical between builds:
entries are sorted, each entry's timestamp is the commit time, permissions are
normalised to `0644` (or `0755` for files committed as executable), the creating
system is recorded as Unix on every host, and paths use `/`. Two different
machines produce identical archives when their Python `zlib` produces identical
deflate output, which is the case for the same zlib version; the inventory in
`RELEASE_INFO.json` (SHA-256 per file) is identical regardless.

Wheel and sdist builds receive `SOURCE_DATE_EPOCH` set to the commit time. Measured on
2026-12-15 with setuptools from `build`'s isolated environment: the **wheel** is byte-identical
across builds (CI checks this on every pull request), and the extension archive was identical
across two local builds. The **sdist** is not: its file contents are identical, but directory
entries and the gzip header carry the build time, so its SHA-256 differs between builds. Publish
the checksum of the sdist you actually upload.
The extension archive depends on the npm toolchain resolved from
`browser-extension/package-lock.json`.

## Commands

```bash
python scripts/build_release.py                          # HEAD → dist/release/
python scripts/build_release.py --revision v0.2.0 --output dist/release-0.2.0
python scripts/build_release.py --artifact source        # one archive
python -m pip install build && python scripts/build_release.py --with-python
python scripts/build_release.py --with-extension         # needs npm on PATH
(cd dist/release && sha256sum -c SHA256SUMS)              # verify the default output
```

The script prints a note when the working tree differs from the revision being
packaged; the note is informational because only the committed tree is used.

## Release checklist

1. Start from a clean checkout of the commit to release; confirm CI on that
   commit is green (offline tests on every Python version, Windows, lint,
   frontend, package and docs jobs).
2. Confirm versions: `pyproject.toml` and `badtoken/__init__.py` must agree (the
   build refuses a mismatch), and `browser-extension/package.json` must equal
   `browser-extension/manifest.json`. The dashboard (`frontend/package.json`)
   versions independently. See [COMPATIBILITY.md](COMPATIBILITY.md#versioning).
3. Update `CHANGELOG.md`.
4. Build: `python scripts/build_release.py --with-python --with-extension`.
5. Inspect `release-manifest.json`: expected artifacts, entry counts, and an
   `excluded` list containing nothing surprising.
6. Verify the wheel in a fresh virtual environment:
   `python -m pip install dist/release/badtoken-*.whl && badtoken --help`.
7. Tag the commit and attach the archives, `SHA256SUMS` and
   `release-manifest.json` to the GitHub release. Publishing is a maintainer
   action; no workflow publishes automatically.
