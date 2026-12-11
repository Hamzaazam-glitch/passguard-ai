# PassGuard AI — Lab Viva Cheat Sheet (1-Page Reference)

## 1. Two-Minute Ownership Scripts

### Hassan Lodhi (`BSE-25F-620`) — `core/analyzer.py` & `core/batch_processor.py`
> "I built the rule-based analyzer and batch evaluation pipeline. First, `load_weak_passwords` reads all 1,000 SecLists passwords into a Python `set` for O(1) average-case membership lookup instead of O(n) list scanning. Next, `calculate_shannon_entropy` computes character distribution probabilities $p_i = c_i / L$ and multiplies $-\sum p_i \log_2(p_i)$ by password length $L$ to get total bits of unpredictability, which `estimate_crack_time` converts into human-readable brute-force duration at $10^{10}$ offline guesses/sec. In `analyze_password`, we check NIST SP 800-63B minimum length (8 chars), character classes, 3+ repeated chars, 4-char alphanumeric sequences or keyboard walks (`qwerty`, `asdf`), and dictionary hits, returning a 0–100 score and explicit reasons. Finally, `batch_processor.py` runs both the rule analyzer and ML classifier over all 1,000 weak passwords, generates 1,000 replacements, and writes `data/comparison_report.csv`."

### Muhammad Ibrahim (`BSE-25F-619`) — `core/ml_model.py`
> "I built the explainable machine learning classifier. In `extract_features`, every password is converted into 5 transparent numerical features: `[length, uppercase_count, digit_count, symbol_count, shannon_entropy]`. In `train_model`, we pair the 1,000 SecLists weak passwords (label `0`) with 1,000 generated CSPRNG strong passwords (label `1`), perform an 80/20 stratified `train_test_split` (1,600 train, 400 test), and fit a 100-tree `RandomForestClassifier` with `random_state=42` for reproducible evaluation. We serialize the trained model via `joblib.dump` to `data/password_model.joblib`, and `predict_strength` loads it once via `load_model` to return `'Weak'` or `'Strong'` along with `predict_proba` confidence scores."

### Abdul Rehman (`BSE-25F-644`) — `core/generator.py` & `main.py`
> "I built the cryptographically secure password generator and CLI demo runner. `core/generator.py` uses Python's `secrets` module exclusively (`secrets.choice` and `secrets.SystemRandom`) and never imports `random`, because `random` uses Mersenne Twister, which is deterministic and predictable from observed outputs. `generate_strong_password` enforces a minimum length of 8 (default 16), guarantees at least one uppercase letter, lowercase letter, digit, and symbol from our 88-character alphabet (`103.35` bits of keyspace entropy at length 16), and shuffles the characters securely. `generate_unique_passwords` uses a `set` to return 1,000 distinct strong passwords. Finally, `main.py` provides both a one-command batch report (`python main.py`) and an interactive viva demo (`python main.py --interactive`) with guarded input validation."

---

## 2. Top 10 Teacher Viva Questions & Answers

1. **Why use `secrets` instead of `random`?**
   `random` uses the Mersenne Twister PRNG, whose internal state can be reconstructed after observing enough outputs. `secrets` draws from the OS cryptographic randomness source (`os.urandom` / CryptGenRandom / BCryptGenRandom), making generated passwords unpredictable.

2. **What is Shannon Entropy in password analysis?**
   Shannon entropy measures character unpredictability based on symbol frequency: $H = -L \sum p_i \log_2(p_i)$. Repeated characters like `"aaaaaa"` yield `0.0` bits because every character is certain, while 16 mixed unique characters reach ~60–64 Shannon bits (and `103.35` bits of 88-symbol keyspace entropy).

3. **Why use a `set` for `weak_passwords.txt` instead of a `list`?**
   A Python `set` uses a hash table, giving O(1) average lookup time per password instead of O(n) linear search. That keeps both batch processing and live API keystroke analysis instantaneous.

4. **Why not use a neural network or deep learning (PyTorch/BERT) here?**
   Our inputs are short strings evaluated on 5 clear numerical features (`length`, `uppercase_count`, `digit_count`, `symbol_count`, `shannon_entropy`). A `RandomForestClassifier` trains in under a second on CPU, requires zero GPU dependencies, achieves 100% test accuracy on this separation task, and can be explained directly in a viva.

5. **Why does the Random Forest achieve 100% test accuracy, and what is its limitation?**
   SecLists weak passwords average `6.24` chars and `14.52` bits of entropy, whereas our generated passwords are 16 chars with all 4 character classes (`61.53` bits avg Shannon entropy), creating a clean boundary. Because the model only checks 5 numerical features, a long dictionary-like passphrase (`"passwordpassword"`) could fool the ML model alone, which is why we pair it with the O(1) dictionary and pattern rule engine.

6. **How do you prevent real user credential leakage?**
   PassGuard AI never collects, logs, or stores user credentials in a database. All training and benchmark samples come strictly from the public SecLists `10k-most-common.txt` research list and synthetic CSPRNG outputs.

7. **Which NIST SP 800-63B rules does `analyzer.py` enforce?**
   It rejects passwords under 8 characters, checks passwords against a known breached/common-password dictionary (`weak_passwords.txt`), penalizes repetitive runs (`aaa`) and sequences (`1234`, `qwerty`), and avoids arbitrary complexity lockouts on valid long passphrases.

8. **Why do both `main.py` and `api/server.py` call `core/`?**
   Following strict separation of concerns, `core/` contains all security, entropy, ML, and generation logic with zero `api/` or `web/` imports. Both the CLI and FastAPI endpoints call the exact same functions so behavior never drifts between terminal and browser demos.

9. **How is brute-force crack time estimated?**
   `estimate_crack_time` calculates $2^{\text{entropy\_bits}} / 10^{10}$ seconds, assuming an offline attacker capable of $10^{10}$ (10 billion) guesses per second, and formats the result into seconds, minutes, hours, days, years, or centuries.

10. **How did you verify that the system works end-to-end?**
    We ran automated `pytest` unit tests across `analyzer.py`, `breach_checker.py`, `generator.py` (including an AST check proving `random` is never imported), and `ml_model.py`, executed `python main.py` over all 1,000 SecLists passwords, and verified the FastAPI + dashboard flow in headless Chromium via `playwright-cli` with zero console or network errors.

---

## 3. PassGuard AI v2.0 Concepts (3-Line Viva Explanations)

- **How k-Anonymity (SHA-1 5-Char Prefix) Protects Privacy:**
  PassGuard hashes the password locally with `SHA-1` and sends only the first 5 hex characters (`prefix`) to Have I Been Pwned (`api.pwnedpasswords.com/range/{prefix}`). HIBP returns all matching hash suffixes for that 5-char bucket, and Python checks for the remaining 35 characters locally in memory. Neither the plaintext password nor the full hash ever leaves your machine.

- **Why Leetspeak Does Not Fool Modern Crackers:**
  Attackers use rule-based mangling (like Hashcat `best64` or `leetspeak` rules) that automatically swap `@ -> a`, `0 -> o`, `1/! -> i`, `3 -> e`, and `$ -> s` on every dictionary word in milliseconds. Normalizing leetspeak and trailing digits before checking `weak_passwords.txt` catches disguised weak passwords like `P@ssw0rd` and `Adm1n123`.

- **Why NIST Passphrases Beat Short Complex Passwords:**
  NIST SP 800-63B favors length over forced symbol tricks because a short 8-character password like `Ab1!xyz9` is hard for humans to remember yet far faster to brute-force than a 26+ character random passphrase (`tiger-amber-prism-cedar-47`). Combining multiple CSPRNG-chosen words creates massive entropy without hurting usability.

- **How the Zero-Knowledge Browser Auditor Works Offline:**
  When a user drops a `site,password` CSV file into the Vault Auditor, JavaScript reads the file via the browser's local `File` API and runs entropy, leetspeak, keyboard-walk, and duplicate-password reuse checks directly in browser RAM. No network `fetch()` request is made and zero credentials are transmitted to FastAPI or any external server.
