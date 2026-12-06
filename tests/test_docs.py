"""Run the Python examples in the documentation and compare what they print.

A ```python block runs as a complete program. A ```output block right after it holds the
expected combined stdout and stderr; ``...`` matches any text, as in doctest. Put
``<!-- continue -->`` on the line before a block to run it after the previous block of the same
page, and ``<!-- fragment -->`` to skip a block that is not a complete program. A block that
imports a library this environment lacks is skipped.
"""

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGES = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]
FENCE = re.compile(
    r"^(?:<!-- (?P<marker>fragment|continue) -->\n)?```(?P<lang>[a-z]*)\n(?P<body>.*?)^```[ \t]*$",
    re.M | re.S,
)
MISSING = re.compile(r"ModuleNotFoundError: No module named '([\w.]+)'")


def blocks(text: str):
    """Yield (marker, code, expected output or None, line) for each Python block."""
    found = list(FENCE.finditer(text))
    for index, match in enumerate(found):
        if match["lang"] != "python":
            continue
        expected = None
        if index + 1 < len(found):
            following = found[index + 1]
            between = text[match.end() : following.start()]
            if following["lang"] == "output" and not between.strip():
                expected = following["body"]
        yield match["marker"], match["body"], expected, text.count("\n", 0, match.start()) + 1


def matches(expected: str, actual: str) -> bool:
    def norm(value: str) -> str:
        return "\n".join(line.rstrip() for line in value.strip("\n").splitlines())

    pattern = ".*?".join(re.escape(part) for part in norm(expected).split("..."))
    return re.fullmatch(pattern, norm(actual), re.S) is not None


def run(code: str, cwd: str) -> subprocess.CompletedProcess:
    # A file, unlike -c, lets tracebacks and loguru's diagnose show the source lines.
    Path(cwd, "example.py").write_text(code, encoding="utf-8")
    return subprocess.run(
        [sys.executable, "example.py"],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, "PYTHONIOENCODING": "utf-8", "COLUMNS": "100"},
    )


class DocumentationExamples(unittest.TestCase):
    def test_python_blocks_run_and_print_the_documented_output(self):
        for page in PAGES:
            program, printed = "", ""
            for marker, code, expected, line in blocks(page.read_text(encoding="utf-8")):
                name = f"{page.relative_to(ROOT)}:{line}"
                if marker == "fragment":
                    continue
                if marker != "continue":
                    program, printed = "", ""
                program += code
                with self.subTest(name), tempfile.TemporaryDirectory() as cwd:
                    result = run(program, cwd)
                    output = result.stdout + result.stderr
                    missing = MISSING.search(output)
                    if missing and not missing[1].startswith("hushfang"):
                        self.skipTest(f"{missing[1]} is not installed")
                    self.assertEqual(result.returncode, 0, f"{name} failed:\n{output}")
                    self.assertTrue(output.startswith(printed), f"{name}: earlier output changed")
                    if expected is not None:
                        new = output[len(printed) :]
                        self.assertTrue(
                            matches(expected, new), f"{name} printed:\n{new}\nexpected:\n{expected}"
                        )
                    printed = output


if __name__ == "__main__":
    unittest.main()
