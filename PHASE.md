# PassGuard AI — Phased Execution Roadmap

## Phase 0: Foundation & Data Prep
- Initialize Git repository, Python 3.12 virtual environment, `.gitignore`, and folder structure.
- Download/curate 1,000 weak passwords from SecLists into `data/weak_passwords.txt`.
- Pin dependencies in `requirements.txt`.
- **Exit Gate:** Repo structure matches `ARCHITECTURE.md` and `data/weak_passwords.txt` has exactly 1,000 clean lines.

## Phase 1: Core Security Engine (`core/`)
- Build `core/analyzer.py` (rules, O(1) dictionary check, Shannon entropy, crack-time estimate).
- Build `core/generator.py` (`secrets`-based CSPRNG generator).
- Build `core/ml_model.py` (5-feature extractor + Random Forest training/prediction).
- Build `core/batch_processor.py` & `main.py` CLI runner.
- **Exit Gate:** Running `python main.py` processes all 1,000 passwords, writes `data/strong_passwords.txt` & `data/comparison_report.csv`, and prints Before vs. After stats with 0 errors.

## Phase 2: Testing, Code Review & Security Audit
- Write unit tests in `tests/` (`pytest`).
- Run clean-code & readability review (`Ponytail 5` + `first-reader`) to ensure viva-readiness.
- Run security audit (`Claude-BugHunter`) on generator randomness, file I/O, and input handling.
- **Exit Gate:** 100% tests passing, zero high/medium security issues, every function in `core/` has a clear docstring.

## Phase 3: API & Interactive Showcase UI
- Build `api/server.py` (FastAPI wrapping `core/` without duplicating logic).
- Build sleek dark web dashboard (`web/`) using `Taste Skill` + `Impeccable`.
- Run E2E browser verification using `Playwright CLI`.
- **Exit Gate:** Live password analysis and generation work end-to-end in browser with zero console errors.

## Phase 4: Open-Source Polish & Viva/LinkedIn Prep
- Finalize architecture diagrams (`Archify`) and polished `README.md` (`Humanizer`).
- Add MIT `LICENSE`, `CONTRIBUTING.md`, and GitHub Actions CI workflow.
- Record 60-second demo video (`OpenScreen`).
- Prepare 1-page Viva Q&A cheat sheet for all 3 team members.
- **Exit Gate:** Repo is public-ready, demo video exported, and team can explain every module in under 2 minutes.
