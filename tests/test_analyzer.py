"""Tests for the AST-based static analyzer."""

import pytest

from sandbox_escape_finder.analyzer import StaticAnalyzer


def detected_techniques(source: str) -> set[str]:
    """Return only the technique names found in a source snippet."""
    findings = StaticAnalyzer().scan(source)
    return {finding["technique"] for finding in findings}


def test_detects_dunder_traversal() -> None:
    findings = StaticAnalyzer().scan("value.__class__")

    assert len(findings) == 1
    assert findings[0]["technique"] == "dunder_traversal"
    assert findings[0]["node_type"] == "Attribute"
    assert findings[0]["line"] == 1
    assert findings[0]["confidence"] == 0.95


@pytest.mark.parametrize(
    ("source", "expected_technique"),
    [
        ("function.__globals__", "globals_closure_access"),
        ("print(__builtins__)", "builtins_recovery"),
        ("generator.gi_frame.f_globals", "frame_introspection"),
        ("'{0.__class__}'.format(value)", "format_string_access"),
        ("eval('2 + 2')", "dynamic_execution"),
    ],
)
def test_detects_named_techniques(
    source: str,
    expected_technique: str,
) -> None:
    assert expected_technique in detected_techniques(source)


@pytest.mark.parametrize(
    "source",
    [
        "value.upper()",
        "public_values = {'name': 'Ada'}",
        "safe_builtins = {'len': len}",
        "total = sum(number for number in range(3))",
        "'Hello, {}!'.format(name)",
        "evaluate(expression)",
    ],
)
def test_allows_benign_code(source: str) -> None:
    assert StaticAnalyzer().scan(source) == []


def test_detects_indirect_getattr_traversal() -> None:
    techniques = detected_techniques("getattr(value, '__class__')")

    assert "dunder_traversal" in techniques


def test_respects_enabled_techniques() -> None:
    analyzer = StaticAnalyzer(
        {"enabled_techniques": ["dynamic_execution"]}
    )

    findings = analyzer.scan("value.__class__; eval('2 + 2')")

    assert {finding["technique"] for finding in findings} == {
        "dynamic_execution"
    }


def test_respects_confidence_threshold() -> None:
    analyzer = StaticAnalyzer({"confidence_threshold": 0.96})

    findings = analyzer.scan("value.__class__; value.__subclasses__()")

    assert {finding["evidence"] for finding in findings} == {
        "Access to attribute '__subclasses__'"
    }