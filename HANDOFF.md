# PassGuard AI v3.0 — Session Handoff

- **Commit:** `fdbb94c` (branch `master`)
- **Tests:** `19/19 pytest` passing (`.\.venv\Scripts\pytest.exe -v`)
- **Verified Manually:** Web Studio, Zero-Knowledge CSV Auditor, Red Team GPU Sim, and Chrome Extension MV3 (`extension/`)

## Local Run Commands
- **Tests:** `.\.venv\Scripts\pytest.exe -v`
- **Batch CLI:** `.\.venv\Scripts\python.exe main.py`
- **SDK CLI:** `.\.venv\Scripts\passguard.exe check|gen|redteam`
- **Web Server:** `.\.venv\Scripts\uvicorn.exe api.server:app --host 127.0.0.1 --port 8000`

## Next Session Step
- Deploy live to **Vercel** (`vercel.json` + fallback `Dockerfile`), build `dist/` artifacts (Chrome Extension ZIP + PyPI wheel), rename branch `master -> main`, push GitHub Release `v3.0.0`, and publish LinkedIn launch.
