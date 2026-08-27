"""AST-based detection of Python sandbox escape techniques."""

from __future__ import annotations

import ast
from typing import Any

from .config import validate_config


DUNDER_ATTRIBUTES = {
    "__class__",
    "__bases__",
    "__mro__",
    "__subclasses__",
}


class EscapeVisitor(ast.NodeVisitor):
    """Visit AST nodes and record suspicious escape-technique usage."""

    def __init__(self, enabled_techniques: set[str]) -> None:
        self.enabled_techniques = enabled_techniques
        self.findings: list[dict[str, Any]] = []

    def add_finding(
        self,
        technique: str,
        node: ast.AST,
        confidence: float,
        evidence: str,
    ) -> None:
        """Add one finding with its AST type and source location."""
        if technique not in self.enabled_techniques:
            return

        self.findings.append(
            {
                "technique": technique,
                "node_type": type(node).__name__,
                "line": getattr(node, "lineno", None),
                "column": getattr(node, "col_offset", None),
                "end_line": getattr(node, "end_lineno", None),
                "end_column": getattr(node, "end_col_offset", None),
                "confidence": confidence,
                "evidence": evidence,
            }
        )

    def visit_Attribute(self, node: ast.Attribute) -> None:
        """Detect suspicious attribute access such as value.__class__."""
        if node.attr in DUNDER_ATTRIBUTES:
            self.add_finding(
                technique="dunder_traversal",
                node=node,
                confidence=0.95,
                evidence=f"Access to attribute {node.attr!r}",
            )

        self.generic_visit(node)


class StaticAnalyzer:
    """Scan Python source code for known sandbox-escape techniques."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config = validate_config(config)

    def scan(self, source_code: str) -> list[dict[str, Any]]:
        """Parse source code and return findings above the configured threshold."""
        if not isinstance(source_code, str):
            raise TypeError("source_code must be a string")

        tree = ast.parse(source_code)
        visitor = EscapeVisitor(set(self.config["enabled_techniques"]))
        visitor.visit(tree)

        threshold = self.config["confidence_threshold"]
        return [
            finding
            for finding in visitor.findings
            if finding["confidence"] >= threshold
        ]