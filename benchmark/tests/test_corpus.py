import json
import tempfile
import unittest
from pathlib import Path

from hushbench.report import html_report, matrix_report
from hushbench.run import evaluate
from hushbench.scenarios import load_corpus


class CorpusTests(unittest.TestCase):
    def test_validation_and_duplicate_ids(self):
        case = dict(
            id="custom-sample",
            purpose="Distinguish an exact mask from an exposed value.",
            name="Sample",
            scope="supported",
            msg="<test>secret",
            expected="<test>***",
            forbidden=["secret"],
            secrets=["secret"],
        )
        data = dict(schema_version=1, category="custom", cases=[case])
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "case.json"
            path.write_text(json.dumps(data))
            corpus = load_corpus(path)
            report = evaluate(1, 1, corpus, ["hushfang"])
            self.assertEqual(report["results"]["hushfang"]["totals"]["exact"], 1)
            html = html_report(report)
            self.assertIn("&lt;test&gt;***", html)
            self.assertNotIn("<test>", html)
            data["cases"] = [case, case]
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "duplicate"):
                load_corpus(path)
            case["expected"] = "<test>secret"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "Forbidden markers"):
                load_corpus(path)

    def test_matrix_links_and_assets(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = root / "python-3.14"
            folder.mkdir()
            result = evaluate(1, 1, load_corpus()[:1], ["hushfang"])
            (folder / "results.json").write_text(json.dumps(result))
            with self.assertRaisesRegex(ValueError, "Incomplete"):
                matrix_report(root)
            (folder / "results.html").write_text(html_report(result))
            (folder / "results.md").write_text("fixture")
            matrix_report(root)
            self.assertIn('href="python-3.14/results.html"', (root / "index.html").read_text())
