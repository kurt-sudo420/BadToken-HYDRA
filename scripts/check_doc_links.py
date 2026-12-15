"""Check that relative links and images in tracked Markdown files resolve.

Usage: python scripts/check_doc_links.py [--root DIR] [--json]

Only repository-relative targets are checked: a link to a file or directory
that is not in the Git index (or, outside a Git checkout, not on disk) is
reported. External URLs (http, https, mailto) are not fetched, so the check
is offline and deterministic. Anchors (#section) are accepted without
validation; only the path part is checked.

Exit status: 0 when every relative link resolves, 1 otherwise.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

# [text](target "title") and ![alt](target); reference definitions: [id]: target
INLINE = re.compile(r"!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
REFERENCE = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+\"[^\"]*\")?\s*$", re.M)
HTML_ATTR = re.compile(r"<(?:img|a)\b[^>]*\b(?:src|href)=\"([^\"]+)\"", re.I)
FENCE = re.compile(r"^(```|~~~).*?^\1", re.M | re.S)
SKIP_SCHEMES = ("http://", "https://", "mailto:", "data:", "#", "javascript:", "chrome://", "about:", "ftp://")


def tracked_files(root):
    """Paths in the Git index (POSIX form), or every file on disk outside a checkout."""
    try:
        top = subprocess.run(["git", "-C", str(root), "rev-parse", "--show-toplevel"], capture_output=True, check=True)
        if Path(top.stdout.decode("utf-8").strip()).resolve() == root:
            out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout
            return {name for name in out.decode("utf-8").split("\0") if name}
    except (OSError, subprocess.CalledProcessError):
        pass
    return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and ".git" not in p.parts}


def links(text):
    """Yield (line number, target) for every link-like reference outside fenced code."""
    masked = FENCE.sub(lambda m: "\n" * m.group(0).count("\n"), text)
    masked = re.sub(r"`[^`\n]*`", lambda m: " " * len(m.group(0)), masked)
    for pattern in (INLINE, REFERENCE, HTML_ATTR):
        for match in pattern.finditer(masked):
            yield masked.count("\n", 0, match.start()) + 1, match.group(1)


def check(root):
    """Return a list of broken-link records for every tracked Markdown file under root."""
    root = Path(root).resolve()
    files = tracked_files(root)
    directories = {str(PurePosixPath(f).parent) for f in files}
    for name in list(directories):
        parts = PurePosixPath(name).parts
        directories.update(str(PurePosixPath(*parts[:i])) for i in range(1, len(parts)))
    broken = []
    for name in sorted(f for f in files if f.lower().endswith(".md")):
        if "/node_modules/" in f"/{name}":
            continue
        try:
            text = (root / name).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            broken.append({"file": name, "line": 0, "target": "", "reason": f"unreadable: {exc.__class__.__name__}"})
            continue
        for line, target in links(text):
            if target.lower().startswith(SKIP_SCHEMES) or "://" in target:
                continue
            path = unquote(target.split("#", 1)[0].split("?", 1)[0])
            if not path:
                continue
            if path.startswith("/"):
                resolved = PurePosixPath(path.lstrip("/"))
            else:
                resolved = PurePosixPath(name).parent / path
            parts = []
            for part in resolved.parts:
                if part == "..":
                    if not parts:
                        parts = None
                        break
                    parts.pop()
                elif part != ".":
                    parts.append(part)
            if parts is None:
                broken.append({"file": name, "line": line, "target": target, "reason": "points outside the repository"})
                continue
            candidate = "/".join(parts)
            if candidate in files or candidate.rstrip("/") in directories or candidate == "":
                continue
            broken.append({"file": name, "line": line, "target": target, "reason": "not in the repository"})
    return broken


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=Path(__file__).resolve().parents[1], type=Path)
    parser.add_argument("--json", action="store_true", help="print the broken links as JSON")
    args = parser.parse_args(argv)
    broken = check(args.root)
    if args.json:
        print(json.dumps(broken, indent=2))
    else:
        for item in broken:
            print(f"{item['file']}:{item['line']}: {item['target']} ({item['reason']})")
        print(f"{len(broken)} broken relative link(s)")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
