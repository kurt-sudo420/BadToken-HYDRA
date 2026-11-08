"""Package source, documentation, examples, tests, and reports into a portable ZIP.

Run from any directory with `python scripts/build_release.py`. This deliberately
excludes virtual environments, model weights, third-party inspection files,
Git metadata, and private generated run directories.
"""
import re
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


def main():
    """Build an archive from an explicit project allowlist, never the whole cwd."""
    root = Path(__file__).resolve().parents[1]
    version = re.search(r'^__version__ = "([^"]+)"', (root / "badtoken" / "__init__.py").read_text(encoding="utf-8"), re.M).group(1)
    output = root / "dist" / f"badtoken-{version}-source.zip"
    output.parent.mkdir(exist_ok=True)
    files = [root / name for name in (
        "README.md", "VALIDATION.md", "pyproject.toml", "badtoken.py",
        "environment.yml", "environment-models.yml", ".gitignore",
    )]
    for folder in ("badtoken", "examples", "docs", "tests", "scripts", "reports"):
        files.extend(path for path in (root / folder).rglob("*")
                     if path.is_file() and "__pycache__" not in path.parts)
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        for path in sorted(files):
            # Do not follow a symlink outside the explicitly selected project tree.
            if path.is_symlink() or not path.is_file():
                continue
            archive.write(path, Path(f"badtoken-{version}") / path.relative_to(root))
    print(f"Wrote {output} ({output.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
