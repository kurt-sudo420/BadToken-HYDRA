"""Build release archives from the Git tree of one revision.

    python scripts/build_release.py                   # source, research and dashboard archives for HEAD
    python scripts/build_release.py --revision v0.2.0 --output dist/release
    python scripts/build_release.py --artifact source --artifact dashboard
    python scripts/build_release.py --with-python     # also wheel + sdist (needs the 'build' package)
    python scripts/build_release.py --with-extension  # also the built extension (needs Node and npm)

Every file comes from `git ls-tree` of the selected revision, never from the
working directory, so untracked and ignored files cannot enter an archive and
a local edit cannot leak into a release. scripts/release_manifest.json decides
which tracked files each artifact contains, which must be present, and which
are always excluded (virtual environments, caches, logs, credentials, model
weights, browser profiles, private run output).

Archives are deterministic for a given revision: entries are sorted, every
timestamp is the commit time, permissions are normalised to 0644/0755, and
paths are validated as portable relative POSIX paths. Each archive contains
RELEASE_INFO.json (version, source commit, inventory with SHA-256 per file,
installation and compatibility notes). The output directory also receives
SHA256SUMS and release-manifest.json describing every artifact built.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = "scripts/release_manifest.json"
DEFAULT_ARTIFACTS = ("source", "research", "dashboard")
ZIP_EPOCH = 315532800  # 1980-01-01T00:00:00Z, the earliest time a ZIP entry can record
MODE_FILE, MODE_EXEC, MODE_LINK, MODE_SUBMODULE = "100644", "100755", "120000", "160000"


class ReleaseError(Exception):
    """A release cannot be built as specified; the message says why."""


# ---------------------------------------------------------------- Git access

def git(root, *args, input_bytes=None):
    """Run git in root and return stdout bytes; raise ReleaseError with git's message on failure."""
    try:
        # On Windows, restoring an empty variable in os.environ can drop it from the
        # native environment. Git needs every configured key to have a value, even "".
        result = subprocess.run(["git", "-C", str(root), *args], input=input_bytes,
                                capture_output=True, check=False, env=os.environ.copy())
    except OSError as exc:
        raise ReleaseError(f"git is not available: {exc}") from None
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ReleaseError(f"git {args[0]} failed: {message[-1] if message else 'exit ' + str(result.returncode)}")
    return result.stdout


def resolve_revision(root, revision):
    """Full commit SHA for revision."""
    return git(root, "rev-parse", "--verify", f"{revision}^{{commit}}").decode().strip()


def commit_time(root, sha):
    """Committer timestamp (seconds since the epoch) of sha."""
    return int(git(root, "show", "-s", "--format=%ct", sha).decode().strip())


def tree_entries(root, sha):
    """[(mode, path)] for every entry in the tree of sha, paths as stored by Git (POSIX)."""
    out = git(root, "ls-tree", "-r", "-z", "--full-tree", sha)
    entries = []
    for record in out.split(b"\0"):
        if not record:
            continue
        meta, path = record.split(b"\t", 1)
        mode, _kind, _object = meta.decode().split(" ")
        entries.append((mode, path.decode("utf-8")))
    return entries


def read_blobs(root, sha, paths):
    """{path: bytes} for paths in the tree of sha, read in one `git cat-file --batch` call."""
    if not paths:
        return {}
    request = "".join(f"{sha}:{path}\n" for path in paths).encode("utf-8")
    out = git(root, "cat-file", "--batch", input_bytes=request)
    blobs, offset = {}, 0
    for path in paths:
        header_end = out.index(b"\n", offset)
        header = out[offset:header_end].decode()
        if header.endswith(" missing"):
            raise ReleaseError(f"{path} is missing from {sha[:12]}")
        size = int(header.rsplit(" ", 1)[1])
        start = header_end + 1
        blobs[path] = out[start:start + size]
        offset = start + size + 1
    return blobs


def read_manifest(root, sha, override=None):
    """Use the revision's packaging rules unless a caller explicitly supplies a local file."""
    source = f"{sha[:12]}:{MANIFEST_PATH}" if override is None else str(override)
    try:
        if override is None:
            data = read_blobs(root, sha, [MANIFEST_PATH])[MANIFEST_PATH]
        else:
            data = Path(override).read_bytes()
        manifest = json.loads(data.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReleaseError(f"cannot read release manifest {source}: {exc}") from None
    if not isinstance(manifest, dict) or not isinstance(manifest.get("artifacts"), dict):
        raise ReleaseError(f"invalid release manifest {source}: expected an artifacts mapping")
    return manifest


# ------------------------------------------------------------ path matching

def pattern_regex(pattern):
    """Compile a manifest pattern. Patterns are anchored at the repository root; use '**/' to match anywhere."""
    directory = pattern.endswith("/")
    body = pattern.rstrip("/")
    regex, i = "", 0
    while i < len(body):
        if body.startswith("**/", i):
            regex += "(?:.*/)?"
            i += 3
        elif body.startswith("**", i):
            regex += ".*"
            i += 2
        elif body[i] == "*":
            regex += "[^/]*"
            i += 1
        elif body[i] == "?":
            regex += "[^/]"
            i += 1
        else:
            regex += re.escape(body[i])
            i += 1
    return re.compile("^" + regex + ("/.*" if directory else "") + "$")


def matcher(patterns):
    """Return a function giving the first pattern that matches a path, or None."""
    compiled = [(pattern, pattern_regex(pattern)) for pattern in patterns]

    def first_match(path):
        for pattern, regex in compiled:
            if regex.match(path):
                return pattern
        return None
    return first_match


def check_portable(path):
    """Raise ReleaseError unless path is a safe, portable, relative POSIX path."""
    if not path or path.startswith("/") or "\\" in path or re.match(r"^[A-Za-z]:", path):
        raise ReleaseError(f"unsafe archive path: {path!r}")
    if any(part in ("", ".", "..") for part in path.split("/")):
        raise ReleaseError(f"unsafe archive path: {path!r}")
    if any(ord(ch) < 32 or ch in '<>:"|?*' for ch in path):
        raise ReleaseError(f"non-portable archive path: {path!r}")


# ---------------------------------------------------------------- selection

def select(entries, spec, manifest):
    """Split tree entries into (included [(mode, path)], excluded [(path, reason)]) for one artifact."""
    include = matcher(spec.get("include", []))
    artifact_exclude = matcher(spec.get("exclude", []))
    global_exclude = matcher(manifest.get("exclude", []))
    allow = matcher(manifest.get("allow", []) + spec.get("allow", []))
    included, excluded = [], []
    for mode, path in entries:
        if not include(path):
            continue
        reason = None
        if mode == MODE_LINK:
            reason = "symbolic link"
        elif mode == MODE_SUBMODULE:
            reason = "submodule"
        elif mode not in (MODE_FILE, MODE_EXEC):
            reason = f"unsupported mode {mode}"
        elif artifact_exclude(path):
            reason = f"artifact excludes {artifact_exclude(path)}"
        elif global_exclude(path) and not allow(path):
            reason = f"always excluded: {global_exclude(path)}"
        if reason:
            excluded.append((path, reason))
        else:
            check_portable(path)
            included.append((mode, path))
    return included, excluded


def check_required(names, required, label):
    """Raise ReleaseError naming every required file or directory missing from names."""
    present = set(names)
    missing = []
    for item in required:
        if item.endswith("/"):
            if not any(name.startswith(item) for name in present):
                missing.append(item)
        elif item not in present:
            missing.append(item)
    if missing:
        raise ReleaseError(f"{label} is missing required entries: {', '.join(missing)}")


# ------------------------------------------------------------------ archive

def zip_timestamp(epoch):
    return time.gmtime(max(int(epoch), ZIP_EPOCH))[:6]


def write_zip(path, prefix, files, epoch):
    """Write a deterministic ZIP: files is [(relative path, bytes, executable)], stored under prefix/."""
    stamp = zip_timestamp(epoch)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data, executable in sorted(files, key=lambda item: item[0]):
            check_portable(name)
            info = zipfile.ZipInfo(f"{prefix}/{name}", date_time=stamp)
            info.create_system = 3  # Unix, on every host, so external_attr carries the same meaning
            info.external_attr = ((0o100755 if executable else 0o100644) & 0xFFFF) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------ versions

def read_versions(blobs):
    """Component versions from the tracked files; the Python package version must agree in both places."""
    pyproject = blobs["pyproject.toml"].decode("utf-8")
    match = re.search(r'^\[project\][^\[]*?^version\s*=\s*"([^"]+)"', pyproject, re.M | re.S)
    init = re.search(r'^__version__\s*=\s*"([^"]+)"', blobs["badtoken/__init__.py"].decode("utf-8"), re.M)
    if not match or not init:
        raise ReleaseError("could not read the package version from pyproject.toml and badtoken/__init__.py")
    if match.group(1) != init.group(1):
        raise ReleaseError(f"version mismatch: pyproject.toml {match.group(1)} != badtoken/__init__.py {init.group(1)}")
    versions = {"version": match.group(1)}
    for key, name in (("dashboard_version", "frontend/package.json"), ("extension_version", "browser-extension/manifest.json")):
        if name in blobs:
            versions[key] = json.loads(blobs[name].decode("utf-8"))["version"]
    if "browser-extension/package.json" in blobs and "extension_version" in versions:
        package = json.loads(blobs["browser-extension/package.json"].decode("utf-8"))["version"]
        if package != versions["extension_version"]:
            raise ReleaseError(f"version mismatch: browser-extension/package.json {package} != manifest.json "
                               f"{versions['extension_version']}")
    return versions


def python_requirement(blobs):
    match = re.search(r'^requires-python\s*=\s*"([^"]+)"', blobs["pyproject.toml"].decode("utf-8"), re.M)
    return match.group(1) if match else "unspecified"


# -------------------------------------------------------------------- build

class Release:
    """One build: a revision, a manifest, and an output directory."""

    def __init__(self, root=ROOT, revision="HEAD", output=None, manifest=None):
        self.root = Path(root).resolve()
        self.sha = resolve_revision(self.root, revision)
        self.manifest = read_manifest(self.root, self.sha, manifest)
        self.epoch = commit_time(self.root, self.sha)
        self.entries = tree_entries(self.root, self.sha)
        self.modes = {path: mode for mode, path in self.entries}
        self.output = Path(output) if output else self.root / "dist" / "release"
        meta = [p for p in ("pyproject.toml", "badtoken/__init__.py", "frontend/package.json",
                            "browser-extension/manifest.json", "browser-extension/package.json") if p in self.modes]
        if "pyproject.toml" not in meta or "badtoken/__init__.py" not in meta:
            raise ReleaseError(f"{self.sha[:12]} has no pyproject.toml or badtoken/__init__.py")
        self.meta = read_blobs(self.root, self.sha, meta)
        self.versions = read_versions(self.meta)
        self.context = dict(self.versions, python=python_requirement(self.meta),
                            node=self.manifest.get("compatibility", {}).get("node", "22"))
        self.context.setdefault("dashboard_version", "unversioned")
        self.context.setdefault("extension_version", "unversioned")
        self.built = []

    def info(self, kind, spec, files):
        """RELEASE_INFO.json content for an archive holding files [(name, bytes, executable)]."""
        return {
            "schema": "badtoken.release-info/v1",
            "artifact": kind,
            "description": spec.get("description", ""),
            "package_version": self.versions["version"],
            "component_versions": {k: v for k, v in self.versions.items() if k != "version"},
            "source_commit": self.sha,
            "source_date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.epoch)),
            "install": [line.format(**self.context) for line in spec.get("install", [])],
            "compatibility": self.manifest.get("compatibility", {}),
            "files": [{"path": name, "size": len(data), "sha256": sha256(data)}
                      for name, data, _ in sorted(files, key=lambda item: item[0])],
        }

    def package(self, kind, spec, files, excluded=()):
        """Write one archive with RELEASE_INFO.json and record it."""
        prefix = spec["prefix"].format(**self.context)
        filename = spec["filename"].format(**self.context)
        names = [name for name, _, _ in files]
        check_required(names, spec.get("required", []), f"{kind} archive")
        if "RELEASE_INFO.json" in names:
            raise ReleaseError(f"{kind} archive already contains RELEASE_INFO.json")
        info = json.dumps(self.info(kind, spec, files), indent=2, sort_keys=True).encode("utf-8") + b"\n"
        self.output.mkdir(parents=True, exist_ok=True)
        target = self.output / filename
        write_zip(target, prefix, list(files) + [("RELEASE_INFO.json", info, False)], self.epoch)
        data = target.read_bytes()
        record = {"artifact": kind, "filename": filename, "size": len(data), "sha256": sha256(data),
                  "entries": len(files) + 1, "excluded": [{"path": p, "reason": r} for p, r in excluded]}
        self.built.append(record)
        return target

    def tree_artifact(self, kind):
        """Build an artifact whose files come straight from the Git tree."""
        spec = self.manifest["artifacts"][kind]
        included, excluded = select(self.entries, spec, self.manifest)
        blobs = read_blobs(self.root, self.sha, [path for _, path in included])
        strip = spec.get("strip_prefix", "")
        files = []
        for mode, path in included:
            name = path[len(strip):] if strip and path.startswith(strip) else path
            files.append((name, blobs[path], mode == MODE_EXEC))
        return self.package(kind, spec, files, excluded)

    def export(self, destination):
        """Write the files of the source and research artifacts from the Git tree into destination."""
        paths = []
        for kind in ("source", "research"):
            included, _ = select(self.entries, self.manifest["artifacts"][kind], self.manifest)
            paths.extend(included)
        blobs = read_blobs(self.root, self.sha, [path for _, path in paths])
        destination = Path(destination)
        for mode, path in paths:
            target = destination.joinpath(*PurePosixPath(path).parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blobs[path])
            if mode == MODE_EXEC:
                target.chmod(0o755)
        return destination

    def extension_artifact(self, npm="npm"):
        """npm ci + npm run build in an exported tree, then archive browser-extension/dist."""
        spec = self.manifest["built_artifacts"]["extension"]
        npm_path = shutil.which(npm)
        if not npm_path:
            raise ReleaseError("npm was not found; the extension archive needs Node and npm")
        with tempfile.TemporaryDirectory(prefix="badtoken-release-") as work:
            tree = self.export(Path(work) / "src")
            project = tree / "browser-extension"
            for command in (["ci", "--no-audit", "--no-fund"], ["run", "build"]):
                run_checked([npm_path, *command], project, f"npm {' '.join(command)}")
            dist = project / "dist"
            files = []
            for path in sorted(dist.rglob("*")):
                if path.is_symlink():
                    raise ReleaseError(f"extension build produced a symbolic link: {path.relative_to(dist)}")
                if path.is_file():
                    files.append((path.relative_to(dist).as_posix(), path.read_bytes(), False))
            return self.package("extension", spec, files)

    def python_artifacts(self, python=sys.executable):
        """python -m build in an exported tree; copies the wheel and sdist and records them."""
        with tempfile.TemporaryDirectory(prefix="badtoken-release-") as work:
            tree = self.export(Path(work) / "src")
            out = Path(work) / "out"
            env = dict(os.environ, SOURCE_DATE_EPOCH=str(max(self.epoch, ZIP_EPOCH)))
            run_checked([python, "-m", "build", "--outdir", str(out), str(tree)], tree, "python -m build", env=env)
            self.output.mkdir(parents=True, exist_ok=True)
            paths = []
            for built in sorted(out.iterdir()):
                target = self.output / built.name
                shutil.copyfile(built, target)
                data = target.read_bytes()
                kind = "wheel" if built.suffix == ".whl" else "sdist"
                self.built.append({"artifact": kind, "filename": built.name, "size": len(data), "sha256": sha256(data),
                                   "entries": count_entries(target), "excluded": []})
                paths.append(target)
            if not any(p.suffix == ".whl" for p in paths) or not any(p.name.endswith(".tar.gz") for p in paths):
                raise ReleaseError("python -m build did not produce both a wheel and a source distribution")
            return paths

    def write_summary(self):
        """SHA256SUMS and release-manifest.json for everything built in this run."""
        self.output.mkdir(parents=True, exist_ok=True)
        records = sorted(self.built, key=lambda r: r["filename"])
        with open(self.output / "SHA256SUMS", "w", encoding="utf-8", newline="\n") as handle:
            handle.write("".join(f"{r['sha256']}  {r['filename']}\n" for r in records))
        summary = {"schema": "badtoken.release/v1", "source_commit": self.sha,
                   "source_date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.epoch)),
                   "versions": self.versions, "artifacts": records}
        with open(self.output / "release-manifest.json", "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")


def count_entries(path):
    """Number of members in a ZIP/wheel or tar archive."""
    if path.suffix in (".whl", ".zip"):
        with zipfile.ZipFile(path) as archive:
            return len(archive.namelist())
    import tarfile
    with tarfile.open(path) as archive:
        return len(archive.getmembers())


def run_checked(command, cwd, label, env=None):
    """Run a build command; on failure raise ReleaseError with the tail of its output."""
    try:
        result = subprocess.run(command, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8",
                                errors="replace", env=env, check=False)
    except OSError as exc:
        raise ReleaseError(f"{label} could not start: {exc}") from None
    if result.returncode != 0:
        tail = "\n".join((result.stdout + result.stderr).strip().splitlines()[-15:])
        raise ReleaseError(f"{label} failed with exit code {result.returncode}:\n{tail}")
    return result


def warn_if_dirty(root, sha):
    """Note when the working tree differs from the revision being released (the release ignores it)."""
    try:
        head = resolve_revision(root, "HEAD")
        status = git(root, "status", "--porcelain", "--untracked-files=normal").decode("utf-8", "replace")
    except ReleaseError:
        return
    if head != sha or status.strip():
        print("note: the working tree differs from the release revision; only the committed tree of "
              f"{sha[:12]} is packaged.", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build release archives from one Git revision.")
    parser.add_argument("--revision", default="HEAD", help="commit, tag or branch to package (default: HEAD)")
    parser.add_argument("--output", type=Path, help="output directory (default: dist/release)")
    parser.add_argument("--artifact", action="append", help="tree artifact to build; repeat for several "
                        "(default: source, research, dashboard)")
    parser.add_argument("--with-python", action="store_true", help="also build the wheel and sdist (needs 'build')")
    parser.add_argument("--with-extension", action="store_true", help="also build the extension (needs Node/npm)")
    parser.add_argument("--manifest", type=Path, help="override the committed manifest with a local file")
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        release = Release(args.root, args.revision, args.output, args.manifest)
        kinds = args.artifact or list(DEFAULT_ARTIFACTS)
        unknown = sorted(set(kinds) - set(release.manifest["artifacts"]))
        if unknown:
            raise ReleaseError(f"unknown artifact(s): {', '.join(unknown)}; choose from "
                               f"{', '.join(sorted(release.manifest['artifacts']))}")
        warn_if_dirty(release.root, release.sha)
        for kind in kinds:
            release.tree_artifact(kind)
        if args.with_python:
            release.python_artifacts()
        if args.with_extension:
            release.extension_artifact()
        release.write_summary()
    except ReleaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"Release of {release.sha[:12]} ({release.versions['version']}) in {release.output}")
    for record in sorted(release.built, key=lambda r: r["filename"]):
        print(f"  {record['filename']}  {record['size']:,} bytes  {record['entries']} entries  "
              f"sha256 {record['sha256'][:16]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
