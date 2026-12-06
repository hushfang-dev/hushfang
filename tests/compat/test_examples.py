"""Run each library example and prove two things about its output.

1. The library really exposes a credential: some text the formatter received contained a
   registered value before masking.
2. Hushfang masked all of it: the final output contains nothing the registry still matches.

A small bootstrap records every text the registry masks and every registry the example uses,
then runs the example as ``__main__``. Examples whose library is not installed are skipped.
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = sorted((ROOT / "examples/libraries").glob("*_demo.py"))

BOOTSTRAP = r"""
import io, json, runpy, sys
from hushfang import registry as module

seen, registries = [], []
original = module.SecretRegistry._redact_text

def spy(self, text, *args, **kwargs):
    if self not in registries:
        registries.append(self)
    result = original(self, text, *args, **kwargs)
    seen.append(result != text)
    return result

module.SecretRegistry._redact_text = spy

class Tee(io.TextIOBase):
    def __init__(self, stream):
        self.stream, self.buffer_text = stream, io.StringIO()
    def write(self, text):
        self.buffer_text.write(text)
        return self.stream.write(text)
    def flush(self):
        self.stream.flush()

sys.stdout = Tee(sys.stdout)
sys.stderr = Tee(sys.stderr)
example, report = sys.argv[1], sys.argv[2]
sys.argv = [example]
try:
    runpy.run_path(example, run_name="__main__")
finally:
    output = sys.stdout.buffer_text.getvalue() + sys.stderr.buffer_text.getvalue()
    with open(report, "w") as handle:
        json.dump({
            "masked_something": any(seen),
            "left_in_output": [original(r, output) != output for r in registries],
            "registries": len(registries),
        }, handle)
"""


class LibraryExamples(unittest.TestCase):
    def test_every_example_masks_what_its_library_exposes(self):
        self.assertEqual(len(EXAMPLES), 24)
        for example in EXAMPLES:
            with self.subTest(example.name), tempfile.TemporaryDirectory() as tmp:
                report = Path(tmp) / "report.json"
                result = subprocess.run(
                    [sys.executable, "-c", BOOTSTRAP, str(example), str(report)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                output = result.stdout + result.stderr
                if (
                    "ModuleNotFoundError" in output
                    and "hushfang" not in output.split("ModuleNotFoundError", 1)[1].splitlines()[0]
                ):
                    self.skipTest(f"{example.name}: library not installed")
                self.assertEqual(result.returncode, 0, output[-3000:])
                self.assertEqual(result.stderr, "", "examples should print only to stdout")
                facts = json.loads(report.read_text())
                self.assertGreater(facts["registries"], 0)
                self.assertTrue(facts["masked_something"], f"{example.name} exposed nothing")
                self.assertFalse(any(facts["left_in_output"]), output[-3000:])
                self.assertIn("***", result.stdout)


if __name__ == "__main__":
    unittest.main()
