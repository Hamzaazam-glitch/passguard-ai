# PassGuard AI

![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.166-009688?logo=fastapi&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.10-F7931E?logo=scikitlearn&logoColor=white)
![Tests](https://img.shields.io/badge/pytest-12%20passing-10B981)
![License: MIT](https://img.shields.io/badge/License-MIT-8B5CF6)

PassGuard AI detects weak passwords and generates high-entropy replacements using NIST SP 800-63B checks, O(1) dictionary lookups against 1,000 common SecLists credentials, Shannon entropy scoring, a 5-feature Random Forest classifier, and Python's `secrets` CSPRNG module.

![PassGuard AI Dark Dashboard Preview](web/dashboard_preview.png)

---

## Dual-Layer Architecture

The codebase separates the pure security engine from the HTTP and browser interface so both the CLI runner and web dashboard execute identical logic:

- **Core Engine (`core/`):** Self-contained Python modules (`analyzer.py`, `generator.py`, `ml_model.py`, `batch_processor.py`) with zero imports from `api/` or `web/`.
- **Showcase Layer (`api/` + `web/` + `main.py`):** A FastAPI server exposing `/api/health`, `/api/analyze`, `/api/generate`, and `/api/benchmark`, paired with a zero-build dark web dashboard and a terminal CLI runner.

![PassGuard AI Workflow Graph](WORKFLOW_GRAPH.png)

```mermaid
flowchart LR
    Input["weak_passwords.txt / Live Input"] --> Core["core/ (analyzer, ml_model, generator, batch_processor)"]
    Core --> Artifacts["strong_passwords.txt + comparison_report.csv + password_model.joblib"]
    Core --> CLI["main.py (Batch & Interactive CLI)"]
    Core --> API["api/server.py (FastAPI)"]
    API --> Web["web/ (Dark Dashboard)"]
```

---

## 1,000-Password SecLists Benchmark

Running `python main.py` evaluates all 1,000 passwords in `data/weak_passwords.txt`, trains the Random Forest model on an 80/20 stratified split (1,600 train / 400 test samples), generates 1,000 unique 16-character CSPRNG replacements in `data/strong_passwords.txt`, and writes `data/comparison_report.csv`:

| Metric | Before (SecLists Weak) | After (CSPRNG Strong) |
| :--- | :---: | :---: |
| **Total Passwords** | 1,000 | 1,000 |
| **Average Length** | 6.24 | 16.00 |
| **Avg Shannon Entropy (bits)** | 14.52 | 61.53 |
| **Avg Rule Score (/100)** | 0.00 | 99.97 |
| **Rule-Flagged Weak** | 1,000 | 0 |
| **ML-Flagged Weak** | 1,000 | 0 |
| **ML Test Accuracy** | 100.00% | 100.00% |

Each 16-character generated password draws from an 88-character alphabet (uppercase, lowercase, digits, symbols), providing 103.35 bits of brute-force keyspace entropy.

---

## Quick Start

### 1. Setup Environment

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt
```

### 2. CLI Lab Mode

Run the full 1,000-password batch pipeline and print the Before vs. After summary:

```bash
python main.py
```

Launch the interactive viva demo menu (live single-password check and custom-length generator):

```bash
python main.py --interactive
```

### 3. Web Dashboard Mode

Start the FastAPI backend and open `http://127.0.0.1:8000` in your browser:

```bash
uvicorn api.server:app --reload --port 8000
```

### 4. Run Tests

```bash
pytest -v
```

---

## Project Structure

```text
passguard-ai/
├── core/
│   ├── analyzer.py          # O(1) dictionary, NIST rules, Shannon entropy, crack time
│   ├── generator.py         # CSPRNG password generator using Python secrets
│   ├── ml_model.py          # 5-feature Random Forest classifier + joblib persistence
│   └── batch_processor.py   # 1,000-password pipeline & CSV benchmark writer
├── api/
│   └── server.py            # FastAPI endpoints wrapping core/ + static web mount
├── web/
│   ├── index.html           # Dark luxury workbench UI
│   ├── styles.css           # Obsidian theme & responsive grid
│   ├── app.js               # Live analyzer, CSPRNG generator & benchmark fetchers
│   └── dashboard_preview.png
├── data/
│   ├── weak_passwords.txt   # 1,000 SecLists passwords
│   ├── strong_passwords.txt # 1,000 generated replacements
│   ├── comparison_report.csv
│   └── password_model.joblib
├── tests/                   # 12 pytest unit tests
├── main.py                  # CLI entry point
├── requirements.txt         # Pinned dependencies
└── LICENSE                  # MIT License
```

---

## Team

Built for **BS Software Engineering — Information Security Lab**:

- **Hassan Lodhi** (`BSE-25F-620`) — `core/analyzer.py`, `core/batch_processor.py`
- **Muhammad Ibrahim** (`BSE-25F-619`) — `core/ml_model.py`
- **Abdul Rehman** (`BSE-25F-644`) — `core/generator.py`, `main.py`
