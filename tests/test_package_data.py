"""Every non-Python file the package reads at run time is declared as package data.

An editable install reads files straight from the checkout, so a file missing
from [tool.setuptools.package-data] goes unnoticed until someone installs the
wheel. This happened with badtoken/hydra/atlas_data.json.
"""
import re
import unittest
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "badtoken"


def package_data():
    """{package: [patterns]} from pyproject.toml, parsed without tomllib (absent on Python 3.10)."""
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    section = re.search(r"^\[tool\.setuptools\.package-data\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    if not section:
        return {}
    declared = {}
    for line in section.group(1).splitlines():
        match = re.match(r'^\s*"?([\w.]+)"?\s*=\s*\[(.*)\]\s*$', line)
        if match:
            declared[match.group(1)] = re.findall(r'"([^"]+)"', match.group(2))
    return declared


def glob_match(path, pattern):
    """setuptools-style glob: '*' and '?' do not cross '/'."""
    regex = re.escape(pattern).replace(r"\*\*/", "(?:.*/)?").replace(r"\*", "[^/]*").replace(r"\?", "[^/]")
    return re.fullmatch(regex, path) is not None


def declared(relative, data):
    """True when relative (a POSIX path under badtoken/) matches a pattern of its package or a parent package."""
    parts = PurePosixPath(relative).parts
    for depth in range(len(parts) - 1, 0, -1):
        package = ".".join(parts[:depth])
        inner = "/".join(parts[depth:])
        if any(glob_match(inner, pattern) for pattern in data.get(package, [])):
            return True
    return False


class PackageDataTests(unittest.TestCase):
    def test_every_data_file_in_the_package_is_declared(self):
        data = package_data()
        self.assertIn("badtoken", data)
        undeclared = []
        for path in sorted(PACKAGE.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts or path.suffix in (".py", ".pyc", ".pyo"):
                continue
            relative = path.relative_to(ROOT).as_posix()
            if not declared(relative, data):
                undeclared.append(relative)
        self.assertEqual(undeclared, [], "add these to [tool.setuptools.package-data] in pyproject.toml")

    def test_the_atlas_taxonomy_is_declared(self):
        self.assertTrue(declared("badtoken/hydra/atlas_data.json", package_data()))

    def test_matcher_rejects_an_undeclared_file(self):
        self.assertFalse(declared("badtoken/hydra/new_data.yaml", package_data()))


if __name__ == "__main__":
    unittest.main()
