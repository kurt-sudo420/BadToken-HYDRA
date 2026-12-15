"""Check that the committed dashboard bundle is exactly what its source builds.

    cd frontend && npm ci && npm run build && cd ..
    python scripts/check_generated_assets.py            # compare with HEAD's committed blob
    python scripts/check_generated_assets.py --revision origin/main

`npm run build` writes badtoken/assets/hydra/index.html in place. This script
compares those bytes with the blob Git has committed for the same path, read
with `git cat-file` rather than `git diff`, because line-ending normalisation
can make `git diff` report no change when the bytes differ (or the reverse).
It also checks that the bundle does not embed the absolute path of the build
directory or of a typical CI/home directory.

Exit status: 0 when identical and clean, 1 otherwise. A difference usually
means the bundle was not rebuilt after a frontend change (rebuild and commit
it), or that the build depends on the platform (see
docs/engineering/TESTING.md, "Generated assets").
"""
import argparse
import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUNDLE = "badtoken/assets/hydra/index.html"
# Absolute paths that would show a build leaked its environment into the output.
LEAK_PATTERNS = [r"/home/runner/", r"/Users/[^/\s\"']+/", r"[A-Za-z]:\\\\Users\\\\", r"[A-Za-z]:\\\\a\\\\",
                 r"/home/[a-z_][a-z0-9_-]*/", r"/tmp/badtoken-release-"]


def committed_blob(revision, path):
    result = subprocess.run(["git", "-C", str(ROOT), "cat-file", "blob", f"{revision}:{path}"], capture_output=True)
    if result.returncode != 0:
        raise SystemExit(f"error: cannot read {path} at {revision}: "
                         f"{result.stderr.decode('utf-8', 'replace').strip()}")
    return result.stdout


def first_difference(a, b):
    for index, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return index
    return min(len(a), len(b)) if len(a) != len(b) else None


def leaks(data):
    """Absolute build paths found in data (decoded leniently), deduplicated."""
    text = data.decode("utf-8", "replace")
    found = set()
    root_forms = {str(ROOT), str(ROOT).replace("\\", "/"), str(ROOT).replace("\\", "\\\\")}
    for form in root_forms:
        if len(form) > 3 and form in text:
            found.add(form)
    for pattern in LEAK_PATTERNS:
        for match in re.finditer(pattern, text):
            found.add(match.group(0))
    return sorted(found)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Compare the built dashboard bundle with the committed blob.")
    parser.add_argument("--revision", default="HEAD", help="revision whose committed bundle is the reference")
    parser.add_argument("--built", type=Path, default=ROOT / BUNDLE, help="path of the freshly built bundle")
    args = parser.parse_args(argv)
    if not args.built.is_file():
        print(f"error: {args.built} does not exist; run 'npm ci && npm run build' in frontend/ first", file=sys.stderr)
        return 1
    built = args.built.read_bytes()
    committed = committed_blob(args.revision, BUNDLE)
    status = 0
    print(f"committed {BUNDLE} at {args.revision}: {len(committed):,} bytes, "
          f"sha256 {hashlib.sha256(committed).hexdigest()}")
    print(f"built     {args.built}: {len(built):,} bytes, sha256 {hashlib.sha256(built).hexdigest()}")
    if built != committed:
        offset = first_difference(built, committed)
        print(f"MISMATCH: the built bundle differs from the committed one (first difference at byte {offset}).")
        crlf = b"\r\n"
        print(f"  CRLF line endings: built {built.count(crlf)}, committed {committed.count(crlf)}")
        print("  Rebuild with 'npm ci && npm run build' in frontend/ and commit the bundle, or see "
              "docs/engineering/TESTING.md (Generated assets) if the difference is platform-dependent.")
        status = 1
    else:
        print("OK: identical bytes.")
    found = leaks(built)
    if found:
        print(f"LEAK: the bundle contains absolute build paths: {', '.join(found)}")
        status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
