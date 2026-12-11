# Contributing to PassGuard AI

Thank you for helping improve PassGuard AI. Keep pull requests small, focused, and aligned with the dual-layer architecture.

## Architectural Rules

1. **Keep `core/` clean and dependency-light:** Modules in `core/` implement the security and ML fundamentals (`analyzer.py`, `generator.py`, `ml_model.py`, `batch_processor.py`). They must stay under ~150 lines each, include type hints and docstrings (*What it does*, *Inputs*, *Return value*), and never import from `api/` or `web/`.
2. **Use `secrets` only for generation:** Never introduce Python's `random` module anywhere in password generation paths.
3. **No real user credentials:** Use only public research wordlists (SecLists) and synthetic passwords in datasets and tests.
4. **Safe file I/O:** Use `pathlib.Path`, explicit `encoding="utf-8"`, and `with open(...)` context managers.

## Before Opening a Pull Request

1. Activate your Python 3.12 virtual environment and install pinned dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Run the unit test suite and confirm every test passes:
   ```bash
   pytest -v
   ```
3. Run the CLI batch pipeline to confirm end-to-end compatibility:
   ```bash
   python main.py
   ```
