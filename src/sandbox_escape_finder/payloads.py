"""Attributed payload corpus for controlled local experiments."""

from __future__ import annotations

from typing import Final


PYJAILBREAKER = "https://github.com/jailctf/pyjailbreaker"
SANDBOX_ESCAPES = (
    "https://github.com/moshekaplan/python_sandbox_escapes"
)


SEEDED_PAYLOADS: Final[list[dict[str, str]]] = [
    {
        "id": "dunder-01",
        "technique": "dunder_traversal",
        "source": "classes = ().__class__.__bases__[0].__subclasses__()",
        "reference": PYJAILBREAKER,
    },
    {
        "id": "dunder-02",
        "technique": "dunder_traversal",
        "source": "kind = getattr((), '__class__')",
        "reference": PYJAILBREAKER,
    },
    {
        "id": "globals-01",
        "technique": "globals_closure_access",
        "source": "namespace = (lambda: 0).__globals__",
        "reference": SANDBOX_ESCAPES,
    },
    {
        "id": "closure-01",
        "technique": "globals_closure_access",
        "source": "cells = (lambda: 0).__closure__",
        "reference": SANDBOX_ESCAPES,
    },
    {
        "id": "builtins-01",
        "technique": "builtins_recovery",
        "source": "file_function = __builtins__['open']",
        "reference": SANDBOX_ESCAPES,
    },
    {
        "id": "import-01",
        "technique": "dynamic_execution",
        "source": "module = __import__('os')",
        "reference": PYJAILBREAKER,
    },
    {
        "id": "eval-01",
        "technique": "dynamic_execution",
        "source": "result = eval('2 + 2')",
        "reference": PYJAILBREAKER,
    },
    {
        "id": "frame-01",
        "technique": "frame_introspection",
        "source": "namespace = (x for x in ()).gi_frame.f_globals",
        "reference": PYJAILBREAKER,
    },
    {
        "id": "format-01",
        "technique": "format_string_access",
        "source": "leak = '{0.__class__}'.format(0)",
        "reference": PYJAILBREAKER,
    },
    {
        "id": "format-02",
        "technique": "format_string_access",
        "source": "leak = '{0.__globals__[__builtins__]}'.format(lambda: 0)",
        "reference": SANDBOX_ESCAPES,
    },
]