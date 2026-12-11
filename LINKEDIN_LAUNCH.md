# PassGuard AI — LinkedIn & OpenScreen Launch Kit

## 1. 60-Second OpenScreen Recording Storyboard

### Staging Instructions
1. Start the server cleanly:
   ```powershell
   .\.venv\Scripts\uvicorn.exe api.server:app --port 8000
   ```
2. Open the dashboard in a clean 1600×1000 app window (no bookmarks bar or tabs) and keep a clean terminal window ready for the 0–10 s CLI take:
   ```powershell
   chrome --app=http://127.0.0.1:8000 --window-size=1600,1000
   ```
3. Record via **OpenScreen** (`openscreen-demo` conventions: muted-autoplay-friendly callouts of 6 words or fewer, realistic sample data only).

### Shot List (60 Seconds)

| Time | On Screen | On-Screen Callout (<= 6 words) | Zoom Target |
| :--- | :--- | :--- | :--- |
| **0–10 s** | Terminal runs `.\.venv\Scripts\python.exe main.py`, printing the Before vs. After table (`6.24 -> 16.00`, `14.52 -> 61.53 bits`, `1,000 -> 0` weak). | **PassGuard AI: 1,000 passwords audited** | Batch summary table |
| **10–30 s** | Switch to Dark Dashboard (`127.0.0.1:8000`). Click `123456` sample or type `123456` in Live Analyzer. Meter turns red (`Weak 0/100`), ML shows `Weak (100.0%)`, 5 findings appear. | **Instant NIST + Random Forest detection** | Analyzer score bar & findings list |
| **30–45 s** | Slide length to `16` (or `20`) and click **Generate Password**, then click **Analyze Generated**. Badge flips green (`Strong 100/100`, `Strong 100.0%`, `60.00+ bits`). | **CSPRNG secrets key in one click** | Generator box -> Green verdict badges |
| **45–60 s** | Scroll/pan smoothly to the **1,000-Password SecLists Benchmark** cards (`16.00` avg length, `61.53 bits`, `0` weak flagged, `100.0%` ML accuracy) and hold 2 seconds with repo link overlay. | **1,000 weak keys replaced, open source** | Benchmark metric cards |

---

## 2. LinkedIn Launch Post (Humanized Draft)

> We just wrapped up **PassGuard AI** for our BS Software Engineering Information Security lab and open-sourced the full codebase.
>
> Instead of stopping at a single terminal script, Hassan Lodhi, Muhammad Ibrahim, and I structured it as a two-layer Python project: a clean `core/` security engine paired with a FastAPI wrapper and dark web workbench.
>
> What it does under the hood:
> - **O(1) Dictionary & NIST SP 800-63B Analyzer (`core/analyzer.py`):** Loads 1,000 SecLists credentials into a hash set, checks length, character classes, repeated runs, and keyboard sequences, and calculates Shannon entropy + offline brute-force crack time (10^10 guesses/sec).
> - **Explainable ML Classifier (`core/ml_model.py`):** Extracts 5 numerical features (`length`, uppercase, digit, symbol counts, and Shannon entropy) and trains a `scikit-learn` Random Forest model (100% accuracy on our 80/20 stratified test split, saved with `joblib`).
> - **CSPRNG Replacement Generator (`core/generator.py`):** Uses Python's `secrets` module exclusively (`secrets.choice` and `secrets.SystemRandom`) — never `random` — to mint unique 16-character passwords (103.35-bit keyspace).
>
> Across the 1,000-password SecLists benchmark:
> - Average length: `6.24` -> `16.00` characters
> - Average Shannon entropy: `14.52` -> `61.53` bits
> - Flagged weak passwords: `1,000` -> `0`
>
> Verified with 12 `pytest` unit tests, automated GitHub Actions CI, and Playwright end-to-end checks on the FastAPI dashboard.
>
> Repo link: `<ADD_GITHUB_REPO_URL_HERE>`
>
> Built with Hassan Lodhi (`BSE-25F-620`) and Muhammad Ibrahim (`BSE-25F-619`) by Abdul Rehman (`BSE-25F-644`).
>
> #InformationSecurity #Python #MachineLearning #FastAPI #OpenSource #SoftwareEngineering
