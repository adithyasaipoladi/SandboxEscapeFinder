"""Run static and dynamic SandboxEscapeFinder demonstrations."""

from __future__ import annotations

import json

from sandbox_escape_finder import DynamicProber, StaticAnalyzer
from sandbox_escape_finder.payloads import SEEDED_PAYLOADS
from sandbox_escape_finder.sandbox import (
    IsolatedRestrictedPythonSandbox,
    canary_oracle,
)


def main() -> None:
    """Run the analyzer and full RestrictedPython payload corpus."""
    config = {
        "seed": 7,
        "confidence_threshold": 0.0,
    }

    suspicious_source = (
        "classes = ().__class__.__bases__[0].__subclasses__()"
    )

    analyzer = StaticAnalyzer(config)
    findings = analyzer.scan(suspicious_source)

    print("STATIC FINDINGS")
    print(json.dumps(findings, indent=2))

    with IsolatedRestrictedPythonSandbox() as sandbox:
        prober = DynamicProber(
            sandbox_exec=sandbox,
            oracle=canary_oracle,
            config=config,
        )
        report = prober.run(SEEDED_PAYLOADS)

    print("\nDYNAMIC REPORT")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()