"""AST-based detection of Python sandbox escape techniques."""

from __future__ import annotations

import ast
from typing import Any

from .config import validate_config


ATTRIBUTE_RULES: dict[str, tuple[str, float]] = {
    # Object hierarchy traversal
    "__class__": ("dunder_traversal", 0.95),
    "__bases__": ("dunder_traversal", 0.95),
    "__mro__": ("dunder_traversal", 0.95),
    "__subclasses__": ("dunder_traversal", 1.0),

    # Hidden namespace recovery
    "__globals__": ("globals_closure_access", 1.0),
    "__closure__": ("globals_closure_access", 0.95),

    # Built-in function recovery
    "__builtins__": ("builtins_recovery", 1.0),

    # Generator and frame introspection
    "gi_frame": ("frame_introspection", 0.95),
    "gi_code": ("frame_introspection", 0.85),
    "f_back": ("frame_introspection", 0.95),
    "f_globals": ("frame_introspection", 1.0),
    "f_locals": ("frame_introspection", 0.90),
}

DYNAMIC_CALLS = {
    "eval",
    "exec",
    "compile",
    "__import__",
}


class EscapeVisitor(ast.NodeVisitor):
    """Visit AST nodes and record suspicious escape-technique usage."""

    def __init__(self, enabled_techniques: set[str]) -> None:
        self.enabled_techniques = enabled_techniques
        self.findings: list[dict[str, Any]] = []
        self._finding_keys: set[tuple[str, int | None, int | None]] = set()

    def add_finding(
        self,
        technique: str,
        node: ast.AST,
        confidence: float,
        evidence: str,
    ) -> None:
        """Add a unique finding with its AST type and source location."""
        if technique not in self.enabled_techniques:
            return

        line = getattr(node, "lineno", None)
        column = getattr(node, "col_offset", None)
        key = (technique, line, column)

        if key in self._finding_keys:
            return

        self._finding_keys.add(key)
        self.findings.append(
            {
                "technique": technique,
                "node_type": type(node).__name__,
                "line": line,
                "column": column,
                "end_line": getattr(node, "end_lineno", None),
                "end_column": getattr(node, "end_col_offset", None),
                "confidence": confidence,
                "evidence": evidence,
            }
        )

    def visit_Attribute(self, node: ast.Attribute) -> None:
        """Detect direct access to dangerous runtime attributes."""
        rule = ATTRIBUTE_RULES.get(node.attr)

        if rule is not None:
            technique, confidence = rule
            self.add_finding(
                technique=technique,
                node=node,
                confidence=confidence,
                evidence=f"Access to attribute {node.attr!r}",
            )

        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        """Detect direct attempts to recover the builtins namespace."""
        if node.id in {"__builtins__", "builtins"}:
            self.add_finding(
                technique="builtins_recovery",
                node=node,
                confidence=0.95,
                evidence=f"Reference to name {node.id!r}",
            )

        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        """Detect dangerous calls and indirect attribute traversal."""
        if isinstance(node.func, ast.Name) and node.func.id in DYNAMIC_CALLS:
            self.add_finding(
                technique="dynamic_execution",
                node=node,
                confidence=1.0,
                evidence=f"Call to {node.func.id!r}",
            )

        self._check_getattr_call(node)
        self._check_format_call(node)
        self.generic_visit(node)

    def _check_getattr_call(self, node: ast.Call) -> None:
        """Detect getattr(object, 'dangerous_attribute') patterns."""
        if not (
            isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            return

        attribute_name = node.args[1].value
        rule = ATTRIBUTE_RULES.get(attribute_name)

        if rule is not None:
            technique, confidence = rule
            self.add_finding(
                technique=technique,
                node=node,
                confidence=confidence,
                evidence=f"Indirect access to attribute {attribute_name!r}",
            )

    def _check_format_call(self, node: ast.Call) -> None:
        """Detect suspicious traversal inside str.format fields."""
        if not (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"format", "format_map"}
            and isinstance(node.func.value, ast.Constant)
            and isinstance(node.func.value.value, str)
        ):
            return

        template = node.func.value.value
        suspicious_tokens = (
            ".__",
            "[__",
            "__class__",
            "__globals__",
            "__builtins__",
        )

        if any(token in template for token in suspicious_tokens):
            self.add_finding(
                technique="format_string_access",
                node=node,
                confidence=0.90,
                evidence="Suspicious attribute traversal in format string",
            )


class StaticAnalyzer:
    """Scan Python source code for known sandbox-escape techniques."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config = validate_config(config)

    def scan(self, source_code: str) -> list[dict[str, Any]]:
        """Parse source code and return findings above the threshold."""
        if not isinstance(source_code, str):
            raise TypeError("source_code must be a string")

        tree = ast.parse(source_code)
        visitor = EscapeVisitor(set(self.config["enabled_techniques"]))
        visitor.visit(tree)

        threshold = self.config["confidence_threshold"]
        findings = [
            finding
            for finding in visitor.findings
            if finding["confidence"] >= threshold
        ]

        return sorted(
            findings,
            key=lambda finding: (
                finding["line"] or 0,
                finding["column"] or 0,
                finding["technique"],
            ),
        )