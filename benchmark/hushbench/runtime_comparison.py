"""Run Hushbench with the pinned GitHub runner engine and Airflow Task SDK."""

import argparse
import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path, PurePosixPath

from . import cli
from .platforms import RUNNER_VERSION

# Official archive digests from github.com/actions/runner/releases/tag/v2.338.2.
ARCHIVES = {
    ("Darwin", "arm64"): (
        "osx-arm64",
        "25a065af409ffa317ab4d5a3b614dd15fc9c40f2172bc1b35a1b1258e919a388",
    ),
    ("Darwin", "x86_64"): (
        "osx-x64",
        "109fff505a34014a7e8d1acb850c33d404811102f572b8fb9788e2fff013cc49",
    ),
    ("Linux", "aarch64"): (
        "linux-arm64",
        "670adb2f268fe21dcbb58b3db0e0aa9d5b3bddfe2c651481336e561ff86de945",
    ),
    ("Linux", "x86_64"): (
        "linux-x64",
        "baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40",
    ),
}


def digest(file: Path) -> str:
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def runner_archive(cache: Path) -> Path:
    target = platform.system(), platform.machine()
    if target not in ARCHIVES:
        raise ValueError(f"No pinned runner archive for {target}. Supply HUSHBENCH_RUNNER_BIN.")
    architecture, expected = ARCHIVES[target]
    name = f"actions-runner-{architecture}-{RUNNER_VERSION}.tar.gz"
    archive = cache / name
    if archive.is_file() and digest(archive) == expected:
        return archive
    cache.mkdir(parents=True, exist_ok=True)
    url = f"https://github.com/actions/runner/releases/download/v{RUNNER_VERSION}/{name}"
    print(f"Downloading {name} from the Actions runner release", file=sys.stderr)
    with tempfile.TemporaryDirectory(dir=cache) as staging:
        downloaded = Path(staging) / name
        with urllib.request.urlopen(url, timeout=120) as response, downloaded.open("wb") as out:
            shutil.copyfileobj(response, out)
        if digest(downloaded) != expected:
            raise ValueError(f"SHA-256 mismatch for {name}")
        downloaded.replace(archive)
    return archive


def extract_bin(archive: Path, destination: Path) -> Path:
    with tarfile.open(archive, "r|gz") as tar:
        for member in tar:
            path = PurePosixPath(member.name)
            if not member.isfile() or path.parts[:1] != ("bin",) or ".." in path.parts:
                continue
            target = destination / path
            target.parent.mkdir(parents=True, exist_ok=True)
            stream = tar.extractfile(member)
            if stream is None:
                raise ValueError(f"Missing content for {path}")
            with stream, target.open("wb") as out:
                shutil.copyfileobj(stream, out)
    return destination / "bin"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--cache", type=Path, default=Path("hushbench-report/cache"))
    args, remaining = parser.parse_known_args(argv)
    compare = ["--runtimes", *remaining]
    if {"-h", "--help", "--list"}.intersection(remaining):
        return cli.main(compare)
    try:
        with tempfile.TemporaryDirectory(prefix="hushbench-runtimes-") as checkout:
            root = Path(checkout)
            folder = os.environ.get("HUSHBENCH_RUNNER_BIN")
            if not folder:
                folder = str(extract_bin(runner_archive(args.cache), root))
            # Isolate Airflow's log directory and let CoreCLR exit before cleaning up its files.
            env = {
                **os.environ,
                "AIRFLOW_HOME": str(root / "airflow"),
                "HUSHBENCH_RUNNER_BIN": folder,
            }
            return subprocess.run([sys.executable, "-m", "hushbench", *compare], env=env).returncode
    except (OSError, ValueError, tarfile.TarError) as exc:
        parser.exit(1, f"Cannot prepare Actions runner: {exc}\n")


if __name__ == "__main__":
    sys.exit(main())
