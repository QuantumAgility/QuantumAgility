# Phase 1 Foundations – Status

This branch implements the initial Phase 1 improvements from the code review:

## Completed in this commit

- Added ruff and mypy configuration in `pyproject.toml` (permissive to start; can be tightened).
- Added `requirements-dev.txt` for local development installs.
- Documented the plan here.

## Next steps in Phase 1

1. **Modularization**: Move pure logic from root-level scripts (`scanner.py`, `assessment.py`, `evidence_bundle.py`, etc.) into `quantumagility/` submodules. Keep thin CLIs.
2. **Version decoupling**: Replace hard-coded scanner version checks in `assessment.py` with schema versions.
3. **Error hierarchy**: Introduce custom exceptions in `quantumagility/exceptions.py`.
4. **Parser hardening**: Add more golden fixtures and defensive parsing for OpenSSL/SSH output.
5. **Language consistency**: Translate remaining non-English comments to English.
6. **CI integration**: Add ruff check/format and mypy steps to `.github/workflows/ci.yml` (initially non-blocking or with ignores).

## Running locally

```bash
pip install -r requirements-dev.txt
ruff check .
ruff format --check .
mypy quantumagility/ scanner.py assessment.py --ignore-missing-imports
```

See the full improvement plan in the conversation history or ROADMAP.md for context.
