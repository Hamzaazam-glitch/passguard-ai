# CLAUDE.md — Engineering & Viva Guardrails

## 1. Golden Rules
- **Keep `core/` Viva-Friendly:** Every file in `core/` must be easy for a BS Software Engineering student to explain line-by-line. Avoid over-abstracted design patterns, metaclasses, or unreadable one-liners in `core/`.
- **Strict Layer Separation:** `core/` must NEVER import from `api/` or `web/`. Both `main.py` (CLI) and `api/server.py` (FastAPI) must call the exact same functions in `core/`.
- **No Scope Creep:** Do not add databases, user authentication, or heavy deep-learning frameworks (PyTorch/TensorFlow). Stick to `scikit-learn` + flat files (`txt`/`csv`/`json`).

## 2. Information Security Standards
- **CSPRNG Only:** Always use Python's `secrets` module for password generation. NEVER use `random`.
- **No Real User Data:** Only use publicly available research lists (SecLists) and synthetic passwords. Never log or store real credentials.
- **Safe File Handling:** Always use `pathlib.Path`, explicit UTF-8 encoding, and context managers (`with open(...)`).

## 3. Code Style & Documentation
- Python 3.12+ with type hints on all function signatures.
- Every public function in `core/` must have a concise docstring explaining: *What it does*, *Inputs*, and *Return value*.
- Maximum ~150 lines per module in `core/`. If a module grows larger, refactor cleanly.

## 4. Workflow Discipline
- Update `PROGRESS.md` after completing every task.
- Run `pytest` before marking any phase complete.
- Never commit `.venv/`, `__pycache__/`, or temporary files.
