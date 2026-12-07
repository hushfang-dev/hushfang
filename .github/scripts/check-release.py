"""Reject inconsistent workspace versions before building or publishing a release."""

import os
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    benchmark = tomllib.loads((ROOT / "benchmark/pyproject.toml").read_text())["project"]
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    version = project["version"]
    problems = []
    if benchmark["version"] != version:
        problems.append("Hushbench and Hushfang versions differ")
    if f"hushfang=={version}" not in benchmark["dependencies"]:
        problems.append("Hushbench must depend on the matching Hushfang version")
    for name in ("hushfang", "hushbench"):
        entries = [package for package in lock["package"] if package["name"] == name]
        if len(entries) != 1 or entries[0]["version"] != version:
            problems.append(f"uv.lock has a missing or mismatched {name} version")
    changelog = (ROOT / "CHANGELOG.md").read_text()
    latest = re.search(r"^## (\S+)\s*$", changelog, re.MULTILINE)
    if latest is None or latest[1] != version:
        problems.append("The latest changelog entry must match the package version")
    tag = os.environ.get("RELEASE_TAG", "")
    if tag and tag != f"v{version}":
        problems.append(f"Release tag {tag!r} must be 'v{version}'")
    if problems:
        raise SystemExit("Release metadata is inconsistent:\n- " + "\n- ".join(problems))
    print(f"Release metadata agrees on {version}")


if __name__ == "__main__":
    main()
