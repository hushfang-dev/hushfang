"""Verify the consumer profile in an independent temporary project."""

import json
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

with TemporaryDirectory() as folder:
    root = Path(folder)
    base = Path(__file__).resolve().parent
    shutil.copy(base / "sgconfig.yml", root)
    shutil.copytree(base / "rules", root / "rules")
    adapter = root / "src/myapp/integrations/http_auth.py"
    adapter.parent.mkdir(parents=True)
    adapter.write_text("client.send(config.token.get_secret_value())\n")
    route = root / "src/myapp/route.py"
    route.write_text('send(config.token)\nlabel = "get_secret_value"\n')
    command = [*sys.argv[1:], "scan", "--config", "sgconfig.yml", "--json=compact", "."]
    subprocess.run(command, cwd=root, check=True, stdout=subprocess.DEVNULL)
    route.write_text(
        "reveal = config.token.get_secret_value\nclient.send(\n config.token.get_secret_value()\n)\n"
    )
    result = subprocess.run(command, cwd=root, capture_output=True, text=True)
    findings = json.loads(result.stdout)
    observed = [(Path(f["file"]), f["range"]["start"]["line"]) for f in findings]
    if result.returncode != 1 or sorted(observed) != [
        (route.relative_to(root), 0),
        (route.relative_to(root), 2),
    ]:
        sys.exit(f"Unexpected consumer rule result: {result.returncode}, {observed}")
