import json
import tempfile
import unittest
from collections import Counter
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

    def test_default_corpus_is_balanced(self):
        corpus = load_corpus()
        mix = Counter(case.category for case in corpus)
        # Domain suites, such as the wallet fixtures, run separately with --corpus.
        self.assertNotIn("wallet", mix)
        self.assertGreaterEqual(len(mix), 8)
        category, count = mix.most_common(1)[0]
        self.assertLessEqual(count / len(corpus), 0.3, f"{category} dominates the corpus")
        controls = sum(not case.forbidden for case in corpus)
        self.assertGreaterEqual(controls / len(corpus), 0.15)
        outside = [case for case in corpus if case.scope == "exploratory"]
        self.assertGreaterEqual(len(outside), 5, "keep cases that Hushfang does not claim to pass")

    def test_wallet_suite_still_loads(self):
        suite = Path(__file__).resolve().parents[1] / "supplemental-wallet"
        self.assertEqual({case.category for case in load_corpus(suite)}, {"wallet"})

    def test_library_suite_loads_and_hushfang_matches_it(self):
        suite = Path(__file__).resolve().parents[1] / "supplemental-libraries"
        cases = load_corpus(suite)
        self.assertEqual({case.category for case in cases}, {"libraries"})
        self.assertTrue(any(not case.forbidden for case in cases), "keep a public control")
        report = evaluate(1, 1, cases, ["hushfang"])
        self.assertEqual(report["results"]["hushfang"]["totals"]["exact"], len(cases))

    def test_balanced_score_weights_categories_equally(self):
        corpus = load_corpus()
        report = evaluate(1, 1, corpus, ["stdlib"])
        totals = report["results"]["stdlib"]["totals"]
        exact = {case.category: [] for case in corpus}
        for case in corpus:
            exact[case.category].append(
                report["results"]["stdlib"]["cases"][case.id]["status"] == "exact"
            )
        expected = 100 * sum(sum(v) / len(v) for v in exact.values()) / len(exact)
        self.assertAlmostEqual(totals["balanced_exact_percent"], expected, places=1)
        self.assertEqual(totals["categories"], len(exact))

    def test_password_matrix_preserves_the_event(self):
        cases = {c.id: c for c in load_corpus() if c.category == "password-field"}
        payload = {"request_id": "r-17", "attempt": 2, "password": "canary-password-84"}
        masked = {**payload, "password": "***"}
        self.assertEqual(len(cases), 4)
        for kind, arg, expected in (
            ("dict", payload, str(masked)),
            ("json", json.dumps(payload), json.dumps(masked)),
        ):
            for mode, secrets in (("unregistered", []), ("registered", [payload["password"]])):
                case = cases[f"password-field-{kind}-{mode}"]
                self.assertEqual(case.args, [arg])
                self.assertEqual(case.msg, "retry %s")
                self.assertEqual(case.expected, "retry " + expected)
                self.assertEqual(case.forbidden, [payload["password"]])
                self.assertEqual(case.secrets, secrets)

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
