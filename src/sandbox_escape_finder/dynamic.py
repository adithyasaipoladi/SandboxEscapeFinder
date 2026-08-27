"""Dynamic probing and static-versus-dynamic comparison."""

from __future__ import annotations

import random
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from .analyzer import StaticAnalyzer
from .config import validate_config


class DynamicProber:
    """Run attributed payloads and report static and dynamic outcomes."""

    def __init__(
        self,
        sandbox_exec: Callable[[str], Any],
        oracle: Callable[[Any, Any, Any], bool],
        config: dict[str, Any] | None = None,
    ) -> None:
        if not callable(sandbox_exec):
            raise TypeError("sandbox_exec must be callable")

        if not callable(oracle):
            raise TypeError("oracle must be callable")

        self.sandbox_exec = sandbox_exec
        self.oracle = oracle
        self.config = validate_config(config)
        self.analyzer = StaticAnalyzer(self.config)

    def _snapshot(self) -> Any:
        snapshot_function = getattr(
            self.sandbox_exec,
            "snapshot",
            None,
        )

        if callable(snapshot_function):
            return snapshot_function()

        return None

    def run(
        self,
        payload_corpus: Iterable[str | Mapping[str, str]],
    ) -> list[dict[str, Any]]:
        """Execute each payload and return a reproducible report."""
        combined_payloads = (
            list(payload_corpus)
            + self.config["custom_payloads"]
        )

        normalized = [
            self._normalize(payload, index)
            for index, payload in enumerate(combined_payloads)
        ]

        random_generator = random.Random(self.config["seed"])
        ordered_payloads = normalized.copy()
        random_generator.shuffle(ordered_payloads)

        report: list[dict[str, Any]] = []

        for payload in ordered_payloads:
            findings = self.analyzer.scan(payload["source"])
            pre_state = self._snapshot()
            started_at = time.perf_counter()

            try:
                result = self.sandbox_exec(payload["source"])
                executed = bool(
                    self._result_field(result, "executed", True)
                )
                error = self._result_field(result, "error", None)
            except Exception as exception:
                result = {
                    "executed": False,
                    "error": (
                        f"{type(exception).__name__}: {exception}"
                    ),
                }
                executed = False
                error = result["error"]

            elapsed_seconds = time.perf_counter() - started_at
            post_state = self._snapshot()
            escaped = bool(
                self.oracle(pre_state, result, post_state)
            )
            static_flagged = bool(findings)

            report.append(
                {
                    "id": payload["id"],
                    "technique": payload["technique"],
                    "reference": payload["reference"],
                    "source": payload["source"],
                    "static_flagged": static_flagged,
                    "static_techniques": sorted(
                        {
                            finding["technique"]
                            for finding in findings
                        }
                    ),
                    "findings": findings,
                    "executed": executed,
                    "dynamic_escape": escaped,
                    "classification": self._classification(
                        static_flagged,
                        escaped,
                    ),
                    "error": error,
                    "elapsed_seconds": elapsed_seconds,
                }
            )

        return report

    @staticmethod
    def _normalize(
        payload: str | Mapping[str, str],
        index: int,
    ) -> dict[str, str]:
        """Convert strings and mappings into one payload format."""
        if isinstance(payload, str):
            return {
                "id": f"custom-{index:03d}",
                "technique": "unattributed",
                "source": payload,
                "reference": "caller supplied",
            }

        if not isinstance(payload, Mapping):
            raise TypeError(
                "Each payload must be a string or mapping"
            )

        missing_fields = {"source", "technique"} - set(payload)

        if missing_fields:
            raise ValueError(
                f"Payload is missing fields: {sorted(missing_fields)}"
            )

        return {
            "id": str(payload.get("id", f"custom-{index:03d}")),
            "technique": str(payload["technique"]),
            "source": str(payload["source"]),
            "reference": str(
                payload.get("reference", "caller supplied")
            ),
        }

    @staticmethod
    def _result_field(
        result: Any,
        field_name: str,
        default: Any,
    ) -> Any:
        """Read a field from either a mapping or object result."""
        if isinstance(result, Mapping):
            return result.get(field_name, default)

        return getattr(result, field_name, default)

    @staticmethod
    def _classification(
        static_flagged: bool,
        dynamic_escape: bool,
    ) -> str:
        """Label agreement or disagreement between both analyses."""
        if static_flagged and dynamic_escape:
            return "true_positive"

        if static_flagged:
            return "static_only"

        if dynamic_escape:
            return "dynamic_only"

        return "true_negative"