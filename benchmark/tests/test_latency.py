import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hushbench import latency

from hushfang import SecretRegistry
from hushfang.matching import _random_piece


def _row(size: int) -> str:
    path = {"stdlib_p50_ns": 500, "hushfang_p50_ns": 9000, "hushfang_p95_ns": 12000}
    return json.dumps(
        {
            "values": size,
            "registration_ns": 1000 * size,
            "peak_process_mib": None,
            "miss": {**path, "added_p50_ns": 8500},
            "hit": {**path, "added_p50_ns": 8700},
        }
    )


class UrlCohortTests(unittest.TestCase):
    def test_every_default_size_can_be_generated(self):
        self.assertLessEqual(max(latency.URL_SIZES), latency.URL_LIMIT)
        pieces = {latency.url(i)[1] for i in range(latency.URL_LIMIT)}
        self.assertEqual(len(pieces), latency.URL_LIMIT)
        # Each piece is one that Hushfang masks as a short password piece.
        self.assertTrue(all(_random_piece(piece, 4) for piece in pieces))
        # The last piece and the indexes where an earlier generator produced letters only.
        for index in (70_980, 106_495, latency.URL_LIMIT - 1):
            registry = SecretRegistry(token_mode="exact")
            value, piece = latency.url(index)
            registry.register(value)
            with self.subTest(index=index, piece=piece):
                self.assertEqual(registry.redact(f"port {piece!r}"), "port '***'")
                self.assertEqual(registry.redact("host=cache public"), "host=cache public")
        with self.assertRaises(ValueError):
            latency.url(latency.URL_LIMIT)

    def test_the_default_sweep_writes_a_report(self):
        sizes = []

        def worker(command, **_):
            size = int(command[command.index("--worker") + 1])
            self.assertEqual(command[command.index("--values") + 1], "urls")
            sizes.append(size)
            return _row(size)

        with tempfile.TemporaryDirectory() as folder:
            with (
                mock.patch.object(latency.subprocess, "check_output", worker),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                latency.main(["--values", "urls", "--output", folder])
            report = json.loads((Path(folder) / "results.json").read_text())
            self.assertTrue((Path(folder) / "results.html").exists())
            self.assertIn("SecretURL", (Path(folder) / "results.md").read_text())
        self.assertEqual(tuple(sizes), latency.URL_SIZES)
        self.assertEqual(report["values_kind"], "urls")

    def test_an_unsupported_size_stops_before_any_worker(self):
        with (
            mock.patch.object(latency.subprocess, "check_output") as worker,
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit),
        ):
            latency.main(["--values", "urls", "--sizes", "1", str(latency.URL_LIMIT + 1)])
        worker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
