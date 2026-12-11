# PassGuard AI — Master Project Plan

## 1. Project Identity
- **Project Title:** AI-Based Weak Password Detection and Strong Password Generator Using Python
- **Open-Source Name:** `PassGuard AI`
- **Team:**
  - Hassan Lodhi (`BSE-25F-620`)
  - Muhammad Ibrahim (`BSE-25F-619`)
  - Abdul Rehman (`BSE-25F-644`)
- **Program:** BS Software Engineering — Information Security Lab

## 2. Core Deliverables (Lab Requirements + Portfolio Upgrades)
1. **Dataset (`data/weak_passwords.txt`):** 1,000 real-world weak passwords sourced from SecLists (no real user credentials).
2. **Rule-Based & Entropy Analyzer (`core/analyzer.py`):**
   - Checks length, character classes, repeated characters, sequential patterns (`1234`, `abcd`), and O(1) dictionary lookup against `weak_passwords.txt`.
   - Computes **Shannon Entropy (bits)** and estimated brute-force crack time.
   - Maps results against **NIST SP 800-63B** guidelines.
3. **Explainable ML Classifier (`core/ml_model.py`):**
   - Trained on synthetic + SecLists labeled dataset (Weak vs. Strong).
   - Uses 5 transparent numerical features: `length`, `uppercase_count`, `digit_count`, `symbol_count`, `shannon_entropy`.
   - Model: `RandomForestClassifier` (saved via `joblib`, accuracy & confusion matrix logged).
4. **CSPRNG Strong Password Generator (`core/generator.py`):**
   - Uses Python `secrets` module (never `random`).
   - Guarantees configurable length (default 16+), uniqueness, and high entropy (>90 bits).
5. **Batch Processor & Comparison Report (`core/batch_processor.py`):**
   - Reads all 1,000 weak passwords, flags them, generates 1,000 unique replacements into `strong_passwords.txt`, and outputs Before vs. After metrics in `comparison_report.csv`.

## 3. Portfolio & LinkedIn Showcase Layer
1. **Interactive Web Dashboard:**
   - Matte black / obsidian aesthetic.
   - Real-time password strength analyzer (Rule + Entropy + ML Verdict).
   - One-click CSPRNG password generator with copy button.
   - Visual "Before vs. After" benchmark card for the 1,000-password dataset.
2. **Open-Source GitHub Repo:**
   - Architecture diagram (`WORKFLOW_GRAPH.png`), GIF/video demo, badges, quick-start instructions, and MIT license.
3. **LinkedIn Launch Assets:**
   - 60-second screen-recorded walkthrough (`OpenScreen`).
   - Technical breakdown post highlighting InfoSec + ML + Clean Architecture.

## 4. Team Viva Ownership Split
- **Hassan Lodhi (`BSE-25F-620`):** `analyzer.py` + `batch_processor.py` (Entropy, NIST rules, O(1) lookup)
- **Muhammad Ibrahim (`BSE-25F-619`):** `ml_model.py` (Feature extraction, Random Forest training & evaluation)
- **Abdul Rehman (`BSE-25F-644`):** `generator.py` + `main.py` (CSPRNG `secrets` vs `random`, CLI & output verification)
