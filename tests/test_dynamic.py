"""End-to-end tests for the dynamic prober."""

from sandbox_escape_finder.dynamic import DynamicProber
from sandbox_escape_finder.payloads import SEEDED_PAYLOADS
from sandbox_escape_finder.sandbox import (
    IsolatedRestrictedPythonSandbox,
    canary_oracle,
)


def test_full_corpus_against_restrictedpython() -> None:
    with IsolatedRestrictedPythonSandbox() as sandbox:
        prober = DynamicProber(
            sandbox,
            canary_oracle,
            {"seed": 7},
        )
        report = prober.run(SEEDED_PAYLOADS)

    assert len(report) == 10
    assert all(row["static_flagged"] for row in report)
    assert all(not row["dynamic_escape"] for row in report)
    assert all(
        row["classification"] == "static_only"
        for row in report
    )


def test_seed_produces_reproducible_order() -> None:
    with IsolatedRestrictedPythonSandbox() as first_sandbox:
        first_report = DynamicProber(
            first_sandbox,
            canary_oracle,
            {"seed": 11},
        ).run(SEEDED_PAYLOADS)

    with IsolatedRestrictedPythonSandbox() as second_sandbox:
        second_report = DynamicProber(
            second_sandbox,
            canary_oracle,
            {"seed": 11},
        ).run(SEEDED_PAYLOADS)

    first_ids = [row["id"] for row in first_report]
    second_ids = [row["id"] for row in second_report]

    assert first_ids == second_ids


def test_custom_payload_from_config_is_included() -> None:
    custom_payload = {
        "id": "custom-eval",
        "technique": "dynamic_execution",
        "source": "eval('40 + 2')",
        "reference": "test fixture",
    }

    with IsolatedRestrictedPythonSandbox() as sandbox:
        report = DynamicProber(
            sandbox,
            canary_oracle,
            {
                "seed": 0,
                "custom_payloads": [custom_payload],
            },
        ).run([])

    assert len(report) == 1
    assert report[0]["id"] == "custom-eval"
    assert report[0]["static_flagged"] is True
    assert report[0]["dynamic_escape"] is False