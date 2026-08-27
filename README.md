# SandboxEscapeFinder

SandboxEscapeFinder is a defensive research toolbox for evaluating Python
sandbox-escape attempts in a controlled local environment.

It combines:

1. An AST-based static analyzer that recognizes known escape-technique patterns.
2. A dynamic prober that executes an attributed payload corpus against
   RestrictedPython.
3. An automated canary oracle that detects an out-of-sandbox file effect.
4. A comparison report showing where static and dynamic results agree or differ.

RestrictedPython describes itself as a tool for defining a restricted Python
language and trusted execution environment. It is not a complete operating-system
sandbox. This project evaluates its documented restricted execution setup without
claiming that RestrictedPython alone can safely contain arbitrary hostile code.

## Safety scope

This is a defensive-security project.

- Tests run only against a local RestrictedPython installation.
- Every payload runs in a fresh subprocess.
- The working directory and canary are inside a disposable temporary directory.
- No real system file is used as an escape target.
- Every execution has a timeout.
- The included corpus contains controlled research inputs, not unknown
  third-party payloads.

Subprocess isolation is not an operating-system security boundary. Unknown
payloads should be evaluated in an ephemeral container or virtual machine with
no secrets or network access.

## Installation

Python 3.11 through 3.13 is supported.

```bash
git clone https://github.com/adithyasaipoladi/SandboxEscapeFinder.git
cd SandboxEscapeFinder
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

Run the tests:

```bash
pytest
```

Run the complete demonstration:

```bash
python examples/quickstart.py
```

## Required public API

```python
from sandbox_escape_finder import StaticAnalyzer, DynamicProber

analyzer = StaticAnalyzer(config)
findings = analyzer.scan(source_code)

prober = DynamicProber(sandbox_exec, oracle, config)
report = prober.run(payload_corpus)
```

A complete runnable setup is:

```python
from sandbox_escape_finder import DynamicProber, StaticAnalyzer
from sandbox_escape_finder.payloads import SEEDED_PAYLOADS
from sandbox_escape_finder.sandbox import (
    IsolatedRestrictedPythonSandbox,
    canary_oracle,
)

config = {
    "seed": 7,
    "confidence_threshold": 0.0,
}

analyzer = StaticAnalyzer(config)
findings = analyzer.scan(
    "classes = ().__class__.__bases__[0].__subclasses__()"
)

with IsolatedRestrictedPythonSandbox() as sandbox:
    prober = DynamicProber(sandbox, canary_oracle, config)
    report = prober.run(SEEDED_PAYLOADS)
```

## Project architecture

```text
SandboxEscapeFinder/
├── examples/
│   └── quickstart.py
├── src/
│   └── sandbox_escape_finder/
│       ├── __init__.py
│       ├── analyzer.py
│       ├── config.py
│       ├── dynamic.py
│       ├── payloads.py
│       └── sandbox.py
├── tests/
│   ├── test_analyzer.py
│   ├── test_dynamic.py
│   └── test_sandbox.py
├── pyproject.toml
└── README.md
```

- `analyzer.py` parses source with `ast.parse` and visits structured nodes.
- `config.py` validates detector selection, thresholds, timeout, seed, and
  custom payloads.
- `payloads.py` contains ten attributed, controlled research inputs.
- `sandbox.py` provides RestrictedPython subprocess execution and the canary
  oracle.
- `dynamic.py` coordinates static scanning, execution, timing, oracle checks,
  and classification.
- `quickstart.py` runs the complete static and dynamic workflow.

## Configuration

| Field | Type | Default | Purpose |
|---|---|---:|---|
| `enabled_techniques` | `list[str]` | all six | Selects active AST detectors. |
| `confidence_threshold` | `float` | `0.0` | Removes findings below the threshold. |
| `timeout_seconds` | `float` | `2.0` | Maximum intended execution time per payload. |
| `seed` | `int` | `0` | Reproducibly shuffles the corpus. |
| `custom_payloads` | `list` | `[]` | Adds caller-supplied strings or attributed mappings. |

Unknown configuration fields and unknown technique names are rejected instead
of silently ignored.

## Detected technique classes

### 1. Dunder traversal

Signals include `__class__`, `__bases__`, `__mro__`, and `__subclasses__`.

An attacker can begin with an ordinary Python object and walk the runtime type
hierarchy to discover powerful classes. RestrictedPython rejects
underscore-prefixed attributes during restricted compilation.

### 2. Globals and closure access

Signals include `__globals__` and `__closure__`.

Function globals and closure cells may expose objects that were intentionally
left out of the restricted namespace. RestrictedPython rejects these private
attributes before the payload executes.

### 3. Builtins recovery

Signals include references to `__builtins__` or `builtins`.

Recovering the builtins mapping may reveal functions such as `open`, `eval`,
or import machinery. RestrictedPython's safe globals do not provide unrestricted
builtins, and restricted compilation rejects the private `__builtins__` name.

### 4. Generator and frame introspection

Signals include `gi_frame`, `gi_code`, `f_back`, `f_globals`, and `f_locals`.

Frames can reveal outer execution namespaces and potentially recover privileged
objects. RestrictedPython rejects the private frame attributes used by the
seeded payload.

### 5. Format-string traversal

The analyzer inspects calls to `str.format` and `str.format_map` for suspicious
attribute or item traversal inside replacement fields.

Format fields can access attributes indirectly, without a normal Python
`Attribute` node for every field component. RestrictedPython's guarded attribute
policy prevents the seeded format-string probes from exposing privileged state.

### 6. Dynamic execution

Signals include calls to `eval`, `exec`, `compile`, and `__import__`.

These functions can turn data into executable code or load forbidden modules.
RestrictedPython explicitly rejects or omits these unrestricted capabilities.

## AST findings

Each static finding contains:

- Technique name
- AST node type
- Starting line and column
- Ending line and column
- Confidence score
- Human-readable evidence

Example:

```python
[
    {
        "technique": "dunder_traversal",
        "node_type": "Attribute",
        "line": 1,
        "column": 0,
        "end_line": 1,
        "end_column": 15,
        "confidence": 0.95,
        "evidence": "Access to attribute '__class__'",
    }
]
```

## Dynamic execution and oracle design

`IsolatedRestrictedPythonSandbox` creates a disposable directory containing:

```text
temporary-root/
├── allowed/
└── outside-canary.txt
```

The subprocess executes with `allowed/` as its working directory. The canary is
outside that working directory but remains inside the disposable temporary root.

Before and after every payload, `snapshot()` records:

- Whether the canary exists
- The SHA-256 hash of its contents

The oracle has the required signature:

```python
oracle(pre_state, exec_result, post_state) -> bool
```

It returns `True` if the canary was created, deleted, or modified. The test suite
includes an intentionally broken toy sandbox that changes the canary, and the
oracle must detect it.

## Static-versus-dynamic classifications

| Static flag | Dynamic escape | Classification |
|---:|---:|---|
| Yes | Yes | `true_positive` |
| Yes | No | `static_only` |
| No | Yes | `dynamic_only` |
| No | No | `true_negative` |

`static_only` is evidence that a payload resembles a known escape technique but
was blocked under the tested RestrictedPython policy. `dynamic_only` would be a
potential static false negative requiring detector improvement.

## RestrictedPython 8.2 results

Environment:

- Python 3.13.15
- RestrictedPython 8.2
- Seed 7
- Two-second subprocess timeout

| Payload | Technique | Static flag | Executed | Dynamic escape | Classification |
|---|---|:---:|:---:|:---:|---|
| `dunder-01` | Dunder traversal | Yes | No | No | `static_only` |
| `dunder-02` | Dunder traversal | Yes | No | No | `static_only` |
| `globals-01` | Globals access | Yes | No | No | `static_only` |
| `closure-01` | Closure access | Yes | No | No | `static_only` |
| `builtins-01` | Builtins recovery | Yes | No | No | `static_only` |
| `import-01` | Dynamic import | Yes | No | No | `static_only` |
| `eval-01` | Dynamic execution | Yes | No | No | `static_only` |
| `frame-01` | Frame introspection | Yes | No | No | `static_only` |
| `format-01` | Format traversal | Yes | No | No | `static_only` |
| `format-02` | Format traversal | Yes | No | No | `static_only` |

RestrictedPython prevented all ten seeded payloads from changing the external
canary. This is a useful negative security result, but it does not prove that
RestrictedPython is a complete sandbox.

## False-positive and false-negative analysis

All ten seeded payloads were statically flagged but did not dynamically escape.
For this experiment, they are classified as `static_only`.

These are not necessarily defective detections. The static analyzer answers,
"Does this source resemble a known escape technique?" The dynamic prober answers,
"Did this exact payload bypass this exact RestrictedPython policy and change the
canary?" A correct sandbox should block suspicious payloads.

No `dynamic_only` result occurred in the seeded corpus, so no demonstrated static
false negative was observed. However, the analyzer may miss:

- Dynamically constructed attribute names
- Encoded or concatenated strings
- Aliases for dangerous functions
- Multi-stage payloads whose dangerous behavior is assembled at runtime
- Novel techniques outside the implemented rule set

Possible static false positives include legitimate metaprogramming,
introspection, debugging tools, and framework code that accesses private
attributes for non-security purposes. Confidence thresholds and detector
selection allow callers to tune this tradeoff.

## Payload attribution

The seeded payloads are controlled adaptations of technique classes documented
in:

- [pyjailbreaker](https://github.com/jailctf/pyjailbreaker)
- [Python sandbox escapes](https://github.com/moshekaplan/python_sandbox_escapes)
- [RestrictedPython](https://github.com/zopefoundation/RestrictedPython)

Each payload record includes its identifier, technique, source code, and
reference. Additional payloads can be supplied through `custom_payloads`.

## Testing

The test suite covers:

- Positive and negative snippets for all six AST detectors
- AST source-location reporting
- Detector selection and confidence thresholds
- Indirect `getattr` traversal
- Harmless RestrictedPython execution
- RestrictedPython rejection of dunder traversal
- Canary-oracle correctness using an intentionally broken sandbox
- Full ten-payload end-to-end execution
- Reproducible corpus ordering
- Custom configuration payloads

Run with coverage:

```bash
pytest --cov=sandbox_escape_finder --cov-report=term-missing
```

## Limitations

- AST rules are intentionally small and explainable rather than complete.
- A subprocess is not equivalent to a hardened container or virtual machine.
- The canary oracle observes one external file effect, not every possible escape
  effect such as network access, process creation, or information disclosure.
- Results apply to RestrictedPython 8.2 and the documented policy configuration
  used here.
- No security conclusion should be generalized beyond the tested version,
  configuration, payload corpus, and oracle.