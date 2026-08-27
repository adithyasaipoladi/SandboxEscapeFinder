"""Configuration defaults and validation."""

from __future__ import annotations

from typing import Any


TECHNIQUES = {
    "dunder_traversal",
    "globals_closure_access",
    "builtins_recovery",
    "frame_introspection",
    "format_string_access",
    "dynamic_execution",
}

DEFAULT_CONFIG: dict[str, Any] = {
    "enabled_techniques": sorted(TECHNIQUES),
    "confidence_threshold": 0.0,
    "timeout_seconds": 2.0,
    "seed": 0,
    "custom_payloads": [],
}


def validate_config(config: dict[str, Any] | None = None) -> dict[str, Any]:
    """Validate user settings and combine them with the defaults."""
    if config is None:
        return DEFAULT_CONFIG.copy()

    if not isinstance(config, dict):
        raise TypeError("config must be a dictionary")

    unknown_fields = set(config) - set(DEFAULT_CONFIG)
    if unknown_fields:
        raise ValueError(f"Unknown configuration fields: {sorted(unknown_fields)}")

    validated = DEFAULT_CONFIG.copy()
    validated.update(config)

    enabled = validated["enabled_techniques"]
    if not isinstance(enabled, list):
        raise TypeError("enabled_techniques must be a list")

    unknown_techniques = set(enabled) - TECHNIQUES
    if unknown_techniques:
        raise ValueError(f"Unknown techniques: {sorted(unknown_techniques)}")

    threshold = validated["confidence_threshold"]
    if not isinstance(threshold, (int, float)) or not 0 <= threshold <= 1:
        raise ValueError("confidence_threshold must be between 0 and 1")

    if not isinstance(validated["seed"], int):
        raise TypeError("seed must be an integer")

    if validated["timeout_seconds"] <= 0:
        raise ValueError("timeout_seconds must be positive")

    if not isinstance(validated["custom_payloads"], list):
        raise TypeError("custom_payloads must be a list")

    return validated