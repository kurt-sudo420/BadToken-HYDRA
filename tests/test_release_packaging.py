"""Release packaging: archives come only from the committed Git tree and are reproducible.

Fixture tests build small throwaway Git repositories, so they need only the
`git` command. Tests against this repository need a Git checkout and skip in an
extracted source distribution, which has no history to package.
"""
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build_release.py"
LINKS = ROOT / "scripts" / "check_doc_links.py"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


release = load("build_release", SCRIPT)
doc_links = load("check_doc_links", LINKS)
GIT = shutil.which("git")


def rmtree(path):
    """Remove a tree that may contain read-only Git object files (Windows)."""
    def make_writable(func, target, _info):
        os.chmod(target, stat.S_IWRITE)
        func(target)
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=make_writable)
    else:
        shutil.rmtree(path, onerror=make_writable)


def run_git(repo, *args, env=None, input_bytes=None):
    base = dict(os.environ, GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.invalid",
                GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.invalid",
                GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    base.update(env or {})
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                          input=input_bytes, env=base).stdout


def names(archive):
    with zipfile.ZipFile(archive) as handle:
        return handle.namelist()


def strip(entries):
    """Archive entry names without the top-level prefix directory."""
    return {name.split("/", 1)[1] for name in entries}


@unittest.skipUnless(GIT, "the git command is required to build releases")
class FixtureRepositoryTests(unittest.TestCase):
    """Small throwaway repositories with a manifest shaped like the real one."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="bt-release-"))
        self.addCleanup(rmtree, self.base)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        run_git(self.repo, "init", "-q")
        run_git(self.repo, "config", "core.autocrlf", "false")
        real = json.loads((ROOT / "scripts" / "release_manifest.json").read_text(encoding="utf-8"))
        self.manifest_data = {
            "exclude": real["exclude"],
            "allow": ["examples/reviewed/*.log"],
            "artifacts": {
                "source": {"filename": "pkg-{version}-source.zip", "prefix": "pkg-{version}", "include": ["**"],
                           "exclude": ["research/"], "required": ["pyproject.toml", "badtoken/__init__.py", "docs/"],
                           "install": ["pip install . (Python {python})"]},
                "research": {"filename": "pkg-{version}-research.zip", "prefix": "pkg-{version}-research",
                             "include": ["research/"], "required": ["research/"]},
            },
            "compatibility": {"python": "3.x"},
        }
        self.write_manifest()
        self.files = {
            "pyproject.toml": '[project]\nname = "pkg"\nversion = "1.2.3"\nrequires-python = ">=3.10"\n',
            "badtoken/__init__.py": '__version__ = "1.2.3"\n',
            "badtoken/data.json": "{}\n",
            "docs/guide.md": "# Guide\n\nSee [the data](../badtoken/data.json).\n",
            "research/study.md": "# Study\n",
            "examples/reviewed/sample.log": "reviewed example log\n",
            ".gitignore": "*.tmp\n",
        }
        self.commit(self.files)

    def write_manifest(self):
        self.manifest = self.base / "manifest.json"
        self.manifest.write_text(json.dumps(self.manifest_data), encoding="utf-8")

    def commit(self, files, message="commit", date="2026-01-02T03:04:05+00:00"):
        for name, text in files.items():
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode("utf-8"))
        run_git(self.repo, "add", "-A")
        run_git(self.repo, "commit", "-q", "-m", message, env={"GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date})
        return run_git(self.repo, "rev-parse", "HEAD").decode().strip()

    def build(self, output=None, revision="HEAD", kinds=("source", "research"), root=None):
        output = output or self.base / "out"
        builder = release.Release(root or self.repo, revision, output, self.manifest)
        for kind in kinds:
            builder.tree_artifact(kind)
        builder.write_summary()
        return builder, output

    def test_untracked_and_ignored_files_are_excluded(self):
        (self.repo / "docs" / "untracked-placeholder.md").write_text("not committed", encoding="utf-8")
        (self.repo / "scratch.tmp").write_text("ignored", encoding="utf-8")
        _, out = self.build()
        entries = strip(names(out / "pkg-1.2.3-source.zip"))
        self.assertNotIn("docs/untracked-placeholder.md", entries)
        self.assertNotIn("scratch.tmp", entries)
        self.assertIn("docs/guide.md", entries)

    def test_uncommitted_edits_do_not_leak_into_the_release(self):
        (self.repo / "docs" / "guide.md").write_text("LOCAL EDIT", encoding="utf-8")
        _, out = self.build()
        with zipfile.ZipFile(out / "pkg-1.2.3-source.zip") as archive:
            self.assertEqual(archive.read("pkg-1.2.3/docs/guide.md").decode(), self.files["docs/guide.md"])

    def test_committed_private_and_temporary_files_are_excluded_and_reported(self):
        self.commit({".env": "API_KEY=synthetic-not-a-secret\n", "runs/r1/report.html": "<p>run</p>",
                     "tmp/preview-report.html": "<p>preview</p>", "models/weights.safetensors": "x",
                     "frontend/node_modules/pkg/index.js": "x", "badtoken/__pycache__/m.cpython-312.pyc": "x",
                     "debug.log": "x", "profiles/chrome-profile/Default/Cookies": "x"})
        builder, out = self.build()
        entries = strip(names(out / "pkg-1.2.3-source.zip"))
        for private in (".env", "runs/r1/report.html", "tmp/preview-report.html", "models/weights.safetensors",
                        "frontend/node_modules/pkg/index.js", "badtoken/__pycache__/m.cpython-312.pyc", "debug.log",
                        "profiles/chrome-profile/Default/Cookies"):
            with self.subTest(private=private):
                self.assertNotIn(private, entries)
        excluded = {item["path"] for record in builder.built for item in record["excluded"]}
        self.assertIn(".env", excluded)
        self.assertIn("tmp/preview-report.html", excluded)

    def test_reviewed_example_is_included_only_where_explicitly_allowed(self):
        self.commit({"examples/unreviewed/other.log": "not allowed\n"})
        _, out = self.build()
        entries = strip(names(out / "pkg-1.2.3-source.zip"))
        self.assertIn("examples/reviewed/sample.log", entries)
        self.assertNotIn("examples/unreviewed/other.log", entries)

    def test_artifacts_do_not_overlap_and_only_expected_files_appear(self):
        _, out = self.build()
        source = strip(names(out / "pkg-1.2.3-source.zip"))
        research = strip(names(out / "pkg-1.2.3-research.zip"))
        expected = set(self.files) - {"research/study.md"}
        self.assertEqual(source, expected | {"RELEASE_INFO.json"})
        self.assertEqual(research, {"research/study.md", "RELEASE_INFO.json"})

    def test_missing_required_entry_fails_the_build(self):
        self.manifest_data["artifacts"]["source"]["required"].append("frontend/package-lock.json")
        self.write_manifest()
        with self.assertRaisesRegex(release.ReleaseError, "frontend/package-lock.json"):
            self.build()

    def test_archive_paths_are_portable_and_relative(self):
        _, out = self.build()
        with zipfile.ZipFile(out / "pkg-1.2.3-source.zip") as archive:
            for info in archive.infolist():
                with self.subTest(name=info.filename):
                    self.assertTrue(info.filename.startswith("pkg-1.2.3/"))
                    self.assertNotIn("\\", info.filename)
                    self.assertFalse(PurePosixPath(info.filename).is_absolute())
                    self.assertNotIn("..", PurePosixPath(info.filename).parts)
                    self.assertEqual(info.create_system, 3)
                    self.assertEqual(info.date_time, (2026, 1, 2, 3, 4, 4))  # ZIP stores even seconds

    def test_unsafe_paths_are_refused(self):
        for bad in ("/etc/passwd", "../outside", "a/../../b", "C:/windows", "a\\b", "a/./b", "dir/", "x\ny", "a:b"):
            with self.subTest(path=bad), self.assertRaises(release.ReleaseError):
                release.check_portable(bad)
        release.check_portable("docs/guide.md")

    def test_symlinks_are_excluded(self):
        blob = run_git(self.repo, "hash-object", "-w", "--stdin", input_bytes=b"/etc/passwd").decode().strip()
        run_git(self.repo, "update-index", "--add", "--cacheinfo", f"120000,{blob},docs/link")
        run_git(self.repo, "commit", "-q", "-m", "link")
        builder, out = self.build()
        self.assertNotIn("docs/link", strip(names(out / "pkg-1.2.3-source.zip")))
        reasons = {item["path"]: item["reason"] for record in builder.built for item in record["excluded"]}
        self.assertEqual(reasons.get("docs/link"), "symbolic link")

    def test_executable_bit_is_kept_and_other_permissions_normalised(self):
        (self.repo / "tool.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        run_git(self.repo, "add", "tool.sh")
        run_git(self.repo, "update-index", "--chmod=+x", "tool.sh")
        run_git(self.repo, "commit", "-q", "-m", "tool")
        _, out = self.build()
        with zipfile.ZipFile(out / "pkg-1.2.3-source.zip") as archive:
            self.assertEqual(archive.getinfo("pkg-1.2.3/tool.sh").external_attr >> 16, 0o100755)
            self.assertEqual(archive.getinfo("pkg-1.2.3/docs/guide.md").external_attr >> 16, 0o100644)

    def test_repeated_builds_and_fresh_clones_are_byte_identical(self):
        _, first = self.build(self.base / "one")
        _, second = self.build(self.base / "two")
        clone = self.base / "clone"
        run_git(self.base, "clone", "-q", str(self.repo), str(clone))
        _, third = self.build(self.base / "three", root=clone)
        for name in ("pkg-1.2.3-source.zip", "pkg-1.2.3-research.zip", "SHA256SUMS", "release-manifest.json"):
            with self.subTest(name=name):
                self.assertEqual((first / name).read_bytes(), (second / name).read_bytes())
                self.assertEqual((first / name).read_bytes(), (third / name).read_bytes())

    def test_default_manifest_is_read_from_the_requested_commit(self):
        path = "scripts/release_manifest.json"
        original = self.commit({path: json.dumps(self.manifest_data)})
        self.manifest_data["artifacts"]["source"]["exclude"].append("docs/")
        self.commit({path: json.dumps(self.manifest_data)})
        (self.repo / path).write_text("uncommitted change", encoding="utf-8")

        output = self.base / "release"
        builder = release.Release(self.repo, original, output)
        self.assertIn("docs/guide.md", strip(names(builder.tree_artifact("source"))))
        with self.assertRaisesRegex(release.ReleaseError, "missing required entries: docs/"):
            release.Release(self.repo, "HEAD", output).tree_artifact("source")

    def test_missing_revision_manifest_needs_an_explicit_override(self):
        with self.assertRaisesRegex(release.ReleaseError, "scripts/release_manifest.json"):
            release.Release(self.repo)

    def test_invalid_manifest_reports_the_source(self):
        self.commit({"scripts/release_manifest.json": "invalid JSON"})
        with self.assertRaisesRegex(release.ReleaseError, "scripts/release_manifest.json"):
            release.Release(self.repo)

    def test_a_specific_revision_is_packaged(self):
        old = run_git(self.repo, "rev-parse", "HEAD").decode().strip()
        self.commit({"docs/guide.md": "# Guide v2\n", "docs/new.md": "new\n"}, date="2026-02-01T00:00:00+00:00")
        builder, out = self.build(revision=old)
        self.assertEqual(builder.sha, old)
        with zipfile.ZipFile(out / "pkg-1.2.3-source.zip") as archive:
            self.assertEqual(archive.read("pkg-1.2.3/docs/guide.md").decode(), self.files["docs/guide.md"])
            self.assertNotIn("pkg-1.2.3/docs/new.md", archive.namelist())

    def test_release_info_records_version_commit_inventory_and_install(self):
        builder, out = self.build()
        with zipfile.ZipFile(out / "pkg-1.2.3-source.zip") as archive:
            info = json.loads(archive.read("pkg-1.2.3/RELEASE_INFO.json"))
            self.assertEqual(info["package_version"], "1.2.3")
            self.assertEqual(info["source_commit"], builder.sha)
            self.assertEqual(info["install"], ["pip install . (Python >=3.10)"])
            inventory = {item["path"]: item for item in info["files"]}
            self.assertEqual(set(inventory), strip(archive.namelist()) - {"RELEASE_INFO.json"})
            data = archive.read("pkg-1.2.3/docs/guide.md")
            self.assertEqual(inventory["docs/guide.md"]["sha256"], release.sha256(data))
        sums = (out / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
        digest = release.sha256((out / "pkg-1.2.3-source.zip").read_bytes())
        self.assertIn(f"{digest}  pkg-1.2.3-source.zip", sums)
        summary = json.loads((out / "release-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["source_commit"], builder.sha)

    def test_version_mismatch_is_refused(self):
        self.commit({"badtoken/__init__.py": '__version__ = "9.9.9"\n'})
        with self.assertRaisesRegex(release.ReleaseError, "version mismatch"):
            self.build()

    def test_cli_reports_errors_without_a_traceback(self):
        result = subprocess.run([sys.executable, str(SCRIPT), "--root", str(self.repo), "--manifest", str(self.manifest),
                                 "--revision", "no-such-revision", "--output", str(self.base / "cli")],
                                capture_output=True, text=True, env=os.environ.copy())
        self.assertEqual(result.returncode, 1)
        self.assertIn("error: git rev-parse failed", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


def is_checkout():
    if not GIT:
        return False
    result = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    return result.returncode == 0 and Path(result.stdout.strip()).resolve() == ROOT.resolve()


@unittest.skipUnless(is_checkout(), "needs a Git checkout of this repository (not an extracted archive)")
class RepositoryReleaseTests(unittest.TestCase):
    """The real manifest against this repository's committed tree."""

    @classmethod
    def setUpClass(cls):
        cls.base = Path(tempfile.mkdtemp(prefix="bt-release-repo-"))
        cls.builder = release.Release(ROOT, "HEAD", cls.base / "out")
        for kind in release.DEFAULT_ARTIFACTS:
            cls.builder.tree_artifact(kind)
        cls.builder.write_summary()
        cls.out = cls.base / "out"
        cls.archives = {record["artifact"]: cls.out / record["filename"] for record in cls.builder.built}
        cls.tracked = {path for _, path in cls.builder.entries}

    @classmethod
    def tearDownClass(cls):
        rmtree(cls.base)

    def test_required_sources_lockfiles_docs_and_package_data_are_present(self):
        source = strip(names(self.archives["source"]))
        for required in ("frontend/package-lock.json", "browser-extension/package-lock.json", "pyproject.toml",
                         "badtoken/hydra/atlas_data.json", "badtoken/assets/hydra/index.html", "README.md",
                         "docs/engineering/RELEASING.md", "browser-extension/manifest.json", "frontend/src/main.tsx"):
            with self.subTest(required=required):
                self.assertIn(required, source)

    def test_source_and_research_cover_every_tracked_file_exactly_once(self):
        source = strip(names(self.archives["source"])) - {"RELEASE_INFO.json"}
        research = strip(names(self.archives["research"])) - {"RELEASE_INFO.json"}
        self.assertFalse(source & research, "the two archives overlap")
        excluded = {item["path"] for record in self.builder.built if record["artifact"] in ("source", "research")
                    for item in record["excluded"] if not item["reason"].startswith("artifact excludes")}
        self.assertEqual(excluded, set(), "a tracked file matches an always-excluded pattern; review it or allow it")
        self.assertEqual(source | research, self.tracked)

    def test_dashboard_archive_is_the_committed_bundle(self):
        blob = release.read_blobs(ROOT, self.builder.sha, ["badtoken/assets/hydra/index.html"])
        with zipfile.ZipFile(self.archives["dashboard"]) as archive:
            (index,) = [name for name in archive.namelist() if name.endswith("/index.html")]
            self.assertEqual(archive.read(index), blob["badtoken/assets/hydra/index.html"])

    def test_source_archive_is_reproducible(self):
        again = release.Release(ROOT, self.builder.sha, self.base / "again")
        again.tree_artifact("source")
        self.assertEqual(self.archives["source"].read_bytes(),
                         (self.base / "again" / self.archives["source"].name).read_bytes())

    def test_extracted_source_imports_without_the_original_checkout(self):
        target = self.base / "extract-import"
        with zipfile.ZipFile(self.archives["source"]) as archive:
            archive.extractall(target)
        (project,) = list(target.iterdir())
        code = ("import sys; sys.path.insert(0, '.'); import badtoken, badtoken.cli; "
                "from badtoken.hydra import atlas; atlas.taxonomy(); print(badtoken.__file__)")
        result = subprocess.run([sys.executable, "-I", "-S", "-c", code], cwd=project, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(Path(result.stdout.strip()).resolve().parent, (project / "badtoken").resolve())
        # Keep the extracted script directory on sys.path while excluding PYTHONPATH
        # and site packages (including an editable install of the original checkout).
        help_run = subprocess.run([sys.executable, "-E", "-S", "badtoken.py", "--help"],
                                  cwd=project, capture_output=True, text=True)
        self.assertEqual(help_run.returncode, 0, help_run.stderr)

    def test_documentation_links_resolve_in_the_extracted_release(self):
        target = self.base / "extract-docs"
        for kind in ("source", "research"):
            with zipfile.ZipFile(self.archives[kind]) as archive:
                for info in archive.infolist():
                    # Both archives share one tree once their prefixes are removed.
                    relative = info.filename.split("/", 1)[1]
                    if relative == "RELEASE_INFO.json":
                        continue
                    path = target.joinpath(*PurePosixPath(relative).parts)
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(archive.read(info))
        broken = doc_links.check(target)
        self.assertEqual(broken, [], "broken relative links in the extracted release")


if __name__ == "__main__":
    unittest.main()
