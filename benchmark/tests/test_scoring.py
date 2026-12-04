import unittest

from hushbench.run import score
from hushbench.scenarios import Case


class ScoringTests(unittest.TestCase):
    def test_same_case_distinguishes_leak_context_loss_drop_and_success(self):
        case = Case(
            id="custom-sample",
            purpose="Distinguish an exact mask from an exposed value.",
            name="Sample",
            scope="supported",
            secrets=["canary"],
            msg="west canary",
            expected="west ***",
            forbidden=["canary"],
        )
        for output, expected in [
            ("west canary", "leaked"),
            ("***", "changed"),
            ("", "dropped"),
            ("west ***", "exact"),
        ]:
            with self.subTest(output=output):
                self.assertEqual(
                    score(lambda secrets, fmt, value=output: lambda record: value, case)["status"],
                    expected,
                )

    def test_errors_count_as_failures(self):
        def fail(*args):
            raise ValueError("synthetic setup or formatting failure")

        case = Case(
            id="custom-sample",
            purpose="Distinguish an exact mask from an exposed value.",
            name="Sample",
            scope="supported",
            secrets=[],
            msg="ok",
            expected="ok",
            forbidden=[],
        )
        self.assertEqual(score(fail, case)["status"], "setup error")
        self.assertEqual(score(lambda secrets, fmt: fail, case)["status"], "render error")
