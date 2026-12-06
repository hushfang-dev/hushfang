"""Optional in-process adapters for the Airflow and Actions runner masking engines."""

import json
import logging
import os
import re
from functools import cache
from importlib import import_module
from importlib.metadata import version
from pathlib import Path

from .adapters import Input, _raw

RUNNER_VERSION = "2.338.2"
PLATFORMS = ("airflow", "actions-runner")


def accepts_text(values) -> bool:
    return all(isinstance(_raw(value), str) for value in values)


def airflow_adapter():
    module = import_module("airflow.sdk._shared.secrets_masker")

    def build(values: list[Input], fmt: str):
        masker = module.SecretsMasker()
        masker.sensitive_variables_fields = list(module.DEFAULT_SENSITIVE_FIELDS)
        masker.enable_log_masking()
        for value in values:
            masker.add_mask(_raw(value))
        formatter = logging.Formatter(fmt)

        def render(record: logging.LogRecord):
            masker.filter(record)
            return formatter.format(record)

        return render

    return build, version("apache-airflow-task-sdk")


@cache
def actions_adapter():
    directory = os.environ.get("HUSHBENCH_RUNNER_BIN")
    if not directory:
        raise ValueError(
            "Use 'task bench:runtimes' or set HUSHBENCH_RUNNER_BIN to the pinned runner bin directory"
        )
    folder = Path(directory).resolve(strict=True)
    assembly = folder / "Runner.Listener.dll"
    manifest = json.loads(assembly.with_suffix(".deps.json").read_text(encoding="utf-8"))
    release = next(
        (
            k.partition("/")[2]
            for k in manifest.get("libraries", {})
            if k.startswith("Runner.Listener/")
        ),
        "unknown",
    )
    if release != RUNNER_VERSION:
        raise ValueError(
            f"The benchmark encoder profile targets runner {RUNNER_VERSION}, found {release}"
        )
    bridge = import_module("clr_loader")
    import_module("pythonnet").load(bridge.get_coreclr(dotnet_root=folder, entry_dll=assembly))
    clr = import_module("clr")
    clr.AddReference(str(folder / "Sdk.dll"))
    native = import_module("GitHub.DistributedTask.Logging")
    system = import_module("System")
    # Same delegates as HostContext in this runner release, without starting a runner.
    methods = (
        "Base64StringEscape",
        "Base64StringEscapeShift1",
        "Base64StringEscapeShift2",
        "CommandLineArgumentEscape",
        "ExpressionStringEscape",
        "JsonStringEscape",
        "UriDataEscape",
        "XmlDataEscape",
        "TrimDoubleQuotes",
        "PowerShellPreAmpersandEscape",
        "PowerShellPostAmpersandEscape",
    )
    encoders = [
        system.Delegate.CreateDelegate(
            clr.GetClrType(native.ValueEncoder),
            clr.GetClrType(native.ValueEncoders).GetMethod(name),
        )
        for name in methods
    ]

    def build(values, fmt):
        masker = native.SecretMasker()
        for encoder in encoders:
            masker.AddValueEncoder(encoder)
        for wrapped in values:
            value = _raw(wrapped)
            if isinstance(value, str) and value.strip():
                masker.AddValue(value)
                for line in re.split(r"[\r\n]", value):
                    if line.strip() and line.strip() != value:
                        masker.AddValue(line.strip())
        formatter = logging.Formatter(fmt)
        return lambda record: masker.MaskSecrets(formatter.format(record))

    return build, release


def load_platform(name):
    if name == "airflow":
        return airflow_adapter()
    if name == "actions-runner":
        return actions_adapter()
    raise ValueError(f"Unknown platform adapter: {name}")
