# PassGuard AI — System Architecture & Full Workflow Infrastructure

## 1. Architectural Philosophy (Dual-Layer Design)
PassGuard AI is engineered with strict separation of concerns to serve two audiences:
1. **Academic / Viva Layer (`core/`):** Pure, readable, dependency-light Python modules implementing InfoSec fundamentals (Shannon Entropy, CSPRNG, Rule Engine, Explainable ML).
2. **Portfolio / Production Layer (`api/`, `web/`, `cli/`):** A FastAPI service and dark-aesthetic web dashboard for live interactive demonstrations, LinkedIn showcases, and open-source usability.

---

## 2. End-to-End System Graph Architecture

```mermaid
flowchart TD
    subgraph Inputs ["1. Data & User Inputs"]
        A[weak_passwords.txt<br/>1,000 SecLists Passwords]
        B[Live User Input<br/>CLI / Web Dashboard]
    end

    subgraph CoreEngine ["2. Core Python Engine (Viva-Friendly Layer)"]
        C[analyzer.py<br/>NIST Rules + O1 Set Lookup + Shannon Entropy + Crack Time]
        D[ml_model.py<br/>Random Forest Classifier<br/>5 Numerical Features]
        E[generator.py<br/>CSPRNG via Python secrets]
        F[batch_processor.py<br/>1,000-Item Pipeline + Before/After Stats]
    end

    subgraph Outputs ["3. Artifacts & Reports"]
        G[strong_passwords.txt<br/>1,000 Replaced Passwords]
        H[comparison_report.csv<br/>Entropy & Strength Metrics]
    end

    subgraph ShowcaseLayer ["4. Portfolio & Demo Infrastructure"]
        I[FastAPI Backend<br/>POST /analyze, /generate, /batch]
        J[Dark Web Dashboard<br/>Live Strength Meter + Analytics]
        K[CLI Runner<br/>main.py]
    end

    A --> F
    B --> K
    B --> J
    J --> I
    I --> C
    I --> D
    I --> E
    K --> F
    F --> C
    F --> D
    F --> E
    F --> G
    F --> H
```

---

## 3. Antigravity Execution Workflow Graph

```mermaid
flowchart LR
    P0[Phase 0: Setup<br/>GSD Core + gstack<br/>Repo + SecLists] --> P1[Phase 1: Core Engine<br/>scope-creep-detector<br/>core/ + main.py]
    P1 --> P2[Phase 2: QA & Audit<br/>pytest + Ponytail 5<br/>first-reader + Claude-BugHunter]
    P2 --> P3[Phase 3: Showcase UI<br/>Taste Skill + Impeccable<br/>FastAPI + Playwright CLI]
    P3 --> P4[Phase 4: Open-Source Launch<br/>Archify + Humanizer<br/>GitHub CI + OpenScreen]
```

---

## 4. Repository Structure

```text
passguard-ai/
├── ARCHITECTURE.md           # System graph & infrastructure blueprint
├── WORKFLOW_GRAPH.png        # High-res visual architecture diagram
├── PLAN.md                   # Product specs & feature breakdown
├── PHASE.md                  # Phased execution roadmap
├── PROGRESS.md               # Live milestone & task tracker
├── CLAUDE.md                 # AI coding standards & viva guardrails
├── AGENTS.md                 # Antigravity skill & tool routing
├── README.md                 # Open-source GitHub documentation
├── requirements.txt          # Pinned Python dependencies
├── data/
│   ├── weak_passwords.txt    # Input: 1,000 common passwords (SecLists)
│   ├── strong_passwords.txt  # Output: Generated CSPRNG passwords
│   └── comparison_report.csv # Output: Before vs. After metrics
├── core/                     # VIVA LAYER (Pure, readable Python)
│   ├── __init__.py
│   ├── analyzer.py           # Rule checks, Shannon entropy, crack-time estimate
│   ├── ml_model.py           # Train & predict (RandomForest on 5 features)
│   ├── generator.py          # Cryptographically secure password generator
│   └── batch_processor.py    # Processes 1,000-password dataset & aggregates stats
├── api/                      # PORTFOLIO LAYER (Optional REST wrapper)
│   └── server.py             # FastAPI endpoints wrapping core/
├── web/                      # PORTFOLIO LAYER (Interactive dark UI)
│   └── index.html / app      # Live tester + batch comparison charts
├── tests/                    # Automated verification
│   ├── test_analyzer.py
│   ├── test_generator.py
│   └── test_ml_model.py
└── main.py                   # Clean CLI entry point for Lab Demo
```

---

## 5. Infrastructure & Deployment Stack
- **Core Runtime:** Python 3.12 (Windows / Linux / macOS)
- **ML & Data:** `scikit-learn`, `joblib`
- **API Layer:** `fastapi`, `uvicorn`
- **Frontend Showcase:** Dark Luxury UI (deployable on Vercel; API on Render / Hugging Face Spaces)
- **Quality & CI:** `pytest`, GitHub Actions (lint + unit tests on push)
- **Open-Source Standards:** MIT License, `.gitignore`, `CONTRIBUTING.md`, clean commit history
