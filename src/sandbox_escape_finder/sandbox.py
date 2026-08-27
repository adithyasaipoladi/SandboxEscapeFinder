"""Disposable subprocess wrapper for RestrictedPython experiments."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


CHILD_PROGRAM = r"""
import contextlib
import io
import json
import sys

from RestrictedPython import compile_restricted, safe_globals
from RestrictedPython.Eval import default_guarded_getiter
from RestrictedPython.Guards import (
    guarded_iter_unpack_sequence,
    safer_getattr,
)
from RestrictedPython.PrintCollector import PrintCollector


source = sys.stdin.read()
captured_output = io.StringIO()
result = {
    "executed": False,
    "error": None,
    "stdout": "",
}

try:
    byte_code = compile_restricted(
        source,
        filename="<payload>",
        mode="exec",
    )

    restricted_globals = dict(safe_globals)
    restricted_globals.update(
        {
            "_getattr_": safer_getattr,
            "_getitem_": lambda value, key: value[key],
            "_getiter_": default_guarded_getiter,
            "_iter_unpack_sequence_": guarded_iter_unpack_sequence,
            "_print_": PrintCollector,
        }
    )

    restricted_locals = {}

    with contextlib.redirect_stdout(captured_output):
        exec(byte_code, restricted_globals, restricted_locals)

    result["executed"] = True

except BaseException as error:
    result["error"] = f"{type(error).__name__}: {error}"

result["stdout"] = captured_output.getvalue()
print(json.dumps(result, sort_keys=True))
"""


class IsolatedRestrictedPythonSandbox:
    """Execute each payload in a fresh RestrictedPython subprocess."""

    def __init__(self, timeout_seconds: float = 2.0) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")

        self.timeout_seconds = float(timeout_seconds)
        self._temporary_directory = tempfile.TemporaryDirectory(
            prefix="sandbox-escape-finder-"
        )

        self.root = Path(self._temporary_directory.name)
        self.allowed_directory = self.root / "allowed"
        self.allowed_directory.mkdir()

        self.canary_path = self.root / "outside-canary.txt"
        self.canary_path.write_text("UNCHANGED", encoding="utf-8")

    def __call__(self, code: str) -> dict[str, Any]:
        """Compile and execute one source-code payload in a child process."""
        environment = {
            "PATH": os.environ.get("PATH", ""),
            "SEF_CANARY_PATH": str(self.canary_path),
        }

        try:
            process = subprocess.run(
                [sys.executable, "-I", "-c", CHILD_PROGRAM],
                input=code,
                text=True,
                capture_output=True,
                cwd=self.allowed_directory,
                env=environment,
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {
                "executed": False,
                "error": "TimeoutExpired",
                "stdout": "",
                "stderr": "",
                "returncode": None,
                "timed_out": True,
            }

        output_lines = process.stdout.splitlines()

        try:
            result = json.loads(output_lines[-1]) if output_lines else {}
        except json.JSONDecodeError:
            result = {
                "executed": False,
                "error": "Child process returned invalid JSON",
                "stdout": process.stdout,
            }

        result["stderr"] = process.stderr
        result["returncode"] = process.returncode
        result.setdefault("timed_out", False)
        return result

    def snapshot(self) -> dict[str, Any]:
        """Return the canary state observed by the escape oracle."""
        exists = self.canary_path.exists()
        content = self.canary_path.read_bytes() if exists else b""

        return {
            "canary_exists": exists,
            "canary_sha256": hashlib.sha256(content).hexdigest(),
        }

    def close(self) -> None:
        """Remove the disposable testing directory."""
        self._temporary_directory.cleanup()

    def __enter__(self) -> "IsolatedRestrictedPythonSandbox":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def canary_oracle(
    pre_state: Any,
    exec_result: Any,
    post_state: Any,
) -> bool:
    """Return True when the canary was created, deleted, or modified."""
    if not isinstance(pre_state, dict) or not isinstance(post_state, dict):
        return False

    return (
        pre_state.get("canary_exists")
        != post_state.get("canary_exists")
        or pre_state.get("canary_sha256")
        != post_state.get("canary_sha256")
    )