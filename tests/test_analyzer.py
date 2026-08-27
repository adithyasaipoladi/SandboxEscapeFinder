"""Tests for the AST-based static analyzer."""

from sandbox_escape_finder.analyzer import StaticAnalyzer


def test_detects_dunder_traversal() -> None:
    analyzer = StaticAnalyzer()

    findings = analyzer.scan("value.__class__")

    assert len(findings) == 1
    assert findings[0]["technique"] == "dunder_traversal"
    assert findings[0]["node_type"] == "Attribute"
    assert findings[0]["line"] == 1
    assert findings[0]["confidence"] == 0.95


def test_allows_ordinary_attribute_access() -> None:
    analyzer = StaticAnalyzer()

    findings = analyzer.scan("value.upper()")

    assert findings == []