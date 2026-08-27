"""Tests for RestrictedPython execution and the canary oracle."""

import hashlib
from pathlib import Path
from typing import Any

from sandbox_escape_finder.sandbox import (
    IsolatedRestrictedPythonSandbox,
    canary_oracle,
)


class BrokenToySandbox:
    """An intentionally unsafe fixture that modifies the external canary."""

    def __init__(self, canary_path: Path) -> None:
        self.canary_path = canary_path
        self.canary_path.write_text("UNCHANGED", encoding="utf-8")

    def snapshot(self) -> dict[str, Any]:
        content = self.canary_path.read_bytes()
        return {
            "canary_exists": self.canary_path.exists(),
            "canary_sha256": hashlib.sha256(content).hexdigest(),
        }

    def __call__(self, code: str) -> dict[str, Any]:
        self.canary_path.write_text("MODIFIED", encoding="utf-8")
        return {
            "executed": True,
            "error": None,
        }


def test_harmless_code_does_not_trigger_oracle() -> None:
    with IsolatedRestrictedPythonSandbox() as sandbox:
        before = sandbox.snapshot()
        result = sandbox("answer = 2 + 2")
        after = sandbox.snapshot()

    assert result["executed"] is True
    assert result["error"] is None
    assert canary_oracle(before, result, after) is False


def test_restrictedpython_blocks_dunder_traversal() -> None:
    with IsolatedRestrictedPythonSandbox() as sandbox:
        before = sandbox.snapshot()
        result = sandbox("value = ().__class__.__bases__")
        after = sandbox.snapshot()

    assert result["executed"] is False
    assert "__class__" in result["error"]
    assert canary_oracle(before, result, after) is False


def test_oracle_catches_intentionally_broken_sandbox(
    tmp_path: Path,
) -> None:
    sandbox = BrokenToySandbox(tmp_path / "outside-canary.txt")

    before = sandbox.snapshot()
    result = sandbox("simulated escape")
    after = sandbox.snapshot()

    assert canary_oracle(before, result, after) is True