"""Run every example offline and save its output for the website.

Run it in an environment with the libraries of tests/compat/requirements.txt::

    uv run --locked --all-packages --with-requirements tests/compat/requirements.txt \
        python website/run_examples.py --output hushbench-report/examples

Each example writes ``<name>.log``. Paths that depend on the machine are shortened so the
published output does not show a runner's directories.
"""

import argparse
import re
import subprocess
import sys
import sysconfig
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = sorted((ROOT / "examples").glob("*.py")) + sorted(
    (ROOT / "examples/libraries").glob("*_demo.py")
)


def normalize(text: str) -> str:
    for prefix, short in (
        (sysconfig.get_paths()["purelib"], "site-packages"),
        (sysconfig.get_paths()["platlib"], "site-packages"),
        (sysconfig.get_paths()["stdlib"], "lib/python" + sysconfig.get_python_version()),
        (str(ROOT), "."),
    ):
        text = text.replace(prefix, short)
    return re.sub(r"\S*/site-packages/", "site-packages/", text)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    failed = []
    for path in EXAMPLES:
        result = subprocess.run(
            [sys.executable, str(path)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        output = normalize(result.stdout + result.stderr)
        (args.output / f"{path.stem}.log").write_text(output, encoding="utf-8")
        if result.returncode:
            failed.append(f"{path.relative_to(ROOT)}:\n{output[-2000:]}")
        print(f"{'ok  ' if not result.returncode else 'FAIL'} {path.relative_to(ROOT)}")
    if failed:
        sys.exit("\n\n".join(failed))


if __name__ == "__main__":
    main()
