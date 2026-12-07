#!/usr/bin/env bash
set -euo pipefail
root=$(git rev-parse --show-toplevel)
uv run --no-project --python 3.14 python "$root/.github/scripts/check-release.py"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
uv build --no-sources --package hushfang --out-dir "$stage/dist"
for artifact in "$stage"/dist/*.whl "$stage"/dist/*.tar.gz; do
  uv venv --clear --python 3.14 "$stage/smoke"
  uv pip install --python "$stage/smoke/bin/python" "$artifact"
  (cd "$stage" && "$stage/smoke/bin/python" -I "$root/.github/scripts/smoke.py")
done
