import hashlib
import io
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hushbench import runtime_comparison
from hushbench.platforms import accepts_text

from hushfang import SecretKey, SecretMnemonic


class PlatformTests(unittest.TestCase):
    def test_common_cohort_preserves_typed_text(self):
        self.assertTrue(accepts_text([SecretKey("fake-text"), SecretMnemonic("demo phrase")]))
        self.assertTrue(accepts_text([]))
        self.assertFalse(accepts_text([SecretKey(b"fake-bytes")]))
        self.assertFalse(accepts_text([b"fake-bytes"]))

    def test_extract_only_runner_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            archive = root / "runner.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                for name in ("./bin/Sdk.dll", "bin/sub/strings.dll", "externals/node"):
                    item = tarfile.TarInfo(name)
                    item.size = 4
                    tar.addfile(item, io.BytesIO(b"demo"))
                item = tarfile.TarInfo("bin/symlink")
                item.type = tarfile.SYMTYPE
                item.linkname = "../elsewhere"
                tar.addfile(item)
            output = root / "extracted"
            binaries = runtime_comparison.extract_bin(archive, output)
            files = {p.relative_to(output).as_posix() for p in output.rglob("*") if p.is_file()}
            self.assertEqual(files, {"bin/Sdk.dll", "bin/sub/strings.dll"})
            self.assertEqual((binaries / "Sdk.dll").read_bytes(), b"demo")
            self.assertFalse((binaries / "symlink").is_symlink())

    def test_cached_archive_is_verified_and_download_is_atomic(self):
        expected = hashlib.sha256(b"verified").hexdigest()
        target = {("Test", "cpu"): ("test", expected)}
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(runtime_comparison.platform, "system", return_value="Test"),
            patch.object(runtime_comparison.platform, "machine", return_value="cpu"),
            patch.object(runtime_comparison, "ARCHIVES", target),
            patch.object(runtime_comparison.urllib.request, "urlopen") as fetch,
        ):
            cache = Path(folder)
            fetch.return_value = io.BytesIO(b"verified")
            archive = runtime_comparison.runner_archive(cache)
            self.assertEqual(runtime_comparison.runner_archive(cache), archive)
            self.assertEqual(fetch.call_count, 1)
            archive.write_bytes(b"corrupted cache")
            fetch.return_value = io.BytesIO(b"wrong download")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                runtime_comparison.runner_archive(cache)
            self.assertEqual(archive.read_bytes(), b"corrupted cache")
