"""FastAPI showcase backend wrapping PassGuard AI core/ without duplicating logic."""

from contextlib import asynccontextmanager
import csv
import os
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from core.analyzer import (
    analyze_password,
    calculate_shannon_entropy,
    estimate_crack_time,
    load_weak_passwords,
)
from core.batch_processor import (
    DEFAULT_MODEL_PATH,
    DEFAULT_REPORT_PATH,
    DEFAULT_STRONG_PATH,
    DEFAULT_WEAK_PATH,
    run_batch_pipeline,
)
from core.breach_checker import check_hibp_breach
from core.generator import generate_passphrase, generate_unique_passwords
from core.ml_model import fit_random_forest, load_model, predict_strength
from core.red_team import simulate_red_team_attack

BASE_DIR = Path(__file__).resolve().parent.parent
WEAK_PATH = BASE_DIR / DEFAULT_WEAK_PATH
STRONG_PATH = BASE_DIR / DEFAULT_STRONG_PATH
REPORT_PATH = BASE_DIR / DEFAULT_REPORT_PATH
MODEL_PATH = BASE_DIR / DEFAULT_MODEL_PATH
WEB_DIR = BASE_DIR / "web"
IS_VERCEL = bool(os.environ.get("VERCEL"))
TMP_MODEL_PATH = Path("/tmp/password_model.joblib")


class AnalyzeRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)
    check_breach: bool = True


class RedTeamRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)


class GenerateRequest(BaseModel):
    length: int = Field(16, ge=8, le=64)
    count: int = Field(1, ge=1, le=20)
    mode: Literal["random", "passphrase"] = "random"
    word_count: int = Field(4, ge=3, le=8)


def _ensure_loaded(application: FastAPI) -> None:
    """Initialize weak dictionary and Random Forest model safely for local or serverless."""
    if getattr(application.state, "initialized", False):
        return

    weak_set = load_weak_passwords(WEAK_PATH)
    model = None
    candidate_paths = [MODEL_PATH, TMP_MODEL_PATH] if IS_VERCEL else [MODEL_PATH]
    for path in candidate_paths:
        if path.is_file():
            try:
                model = load_model(path)
                break
            except Exception:
                model = None

    if model is None:
        if WEAK_PATH.is_file():
            with open(WEAK_PATH, "r", encoding="utf-8", errors="replace") as file:
                weak_list = [line.strip() for line in file if line.strip()]
        else:
            weak_list = ["123456", "password", "qwerty", "admin", "letmein"]
        model, _ = fit_random_forest(weak_list)

    if not IS_VERCEL and not REPORT_PATH.is_file() and WEAK_PATH.is_file():
        run_batch_pipeline(WEAK_PATH, STRONG_PATH, REPORT_PATH, MODEL_PATH)

    application.state.weak_set = weak_set
    application.state.model = model
    application.state.initialized = True


@asynccontextmanager
async def lifespan(application: FastAPI):
    """Load SecLists weak dictionary and trained Random Forest model at startup."""
    _ensure_loaded(application)
    yield


app = FastAPI(title="PassGuard AI API", version="3.0.0", lifespan=lifespan)


@app.get("/api/health")
def health() -> dict[str, object]:
    """Return service health, loaded model status, and weak dataset count."""
    _ensure_loaded(app)
    return {
        "status": "ok",
        "version": "3.0.0",
        "model_loaded": getattr(app.state, "model", None) is not None,
        "dataset_size": len(getattr(app.state, "weak_set", set())),
    }


@app.post("/api/analyze")
def analyze(payload: AnalyzeRequest) -> dict[str, object]:
    """Analyze a password using rules, ML classifier, and optional HIBP k-Anonymity."""
    _ensure_loaded(app)
    weak_set: set[str] = app.state.weak_set
    model = app.state.model
    rule_res = analyze_password(payload.password, weak_set)
    ml_res = predict_strength(payload.password, MODEL_PATH, model=model)
    breach_res = (
        check_hibp_breach(payload.password)
        if payload.check_breach
        else {"checked": False, "breached": False, "breach_count": 0}
    )
    return {
        "is_weak": rule_res["is_weak"],
        "score": rule_res["score"],
        "reasons": rule_res["reasons"],
        "entropy_bits": rule_res["entropy_bits"],
        "crack_time": rule_res["crack_time"],
        "ml_verdict": ml_res["label"],
        "ml_confidence": ml_res["confidence"],
        "ml_probabilities": ml_res["probabilities"],
        "breach": breach_res,
    }


@app.post("/api/redteam")
def redteam(payload: RedTeamRequest) -> dict[str, object]:
    """Run defensive Hashcat mutation and RTX 4090 GPU crack-time simulation."""
    _ensure_loaded(app)
    return simulate_red_team_attack(payload.password, app.state.weak_set)


@app.post("/api/generate")
def generate(payload: GenerateRequest) -> dict[str, object]:
    """Generate CSPRNG random keys or NIST-aligned memorable passphrases."""
    if payload.mode == "passphrase":
        seen: set[str] = set()
        passwords: list[str] = []
        while len(passwords) < payload.count:
            candidate = generate_passphrase(word_count=payload.word_count)
            if candidate not in seen:
                seen.add(candidate)
                passwords.append(candidate)
    else:
        passwords = generate_unique_passwords(count=payload.count, length=payload.length)

    items = []
    for pw in passwords:
        entropy_bits = calculate_shannon_entropy(pw)
        items.append(
            {
                "password": pw,
                "mode": payload.mode,
                "length": len(pw),
                "entropy_bits": entropy_bits,
                "crack_time": estimate_crack_time(entropy_bits),
            }
        )
    return {"passwords": items}


@app.get("/api/benchmark")
def benchmark() -> dict[str, object]:
    """Read Before vs. After 1,000-password benchmark metrics from comparison_report.csv."""
    if not REPORT_PATH.is_file():
        raise HTTPException(status_code=404, detail="Benchmark report not found.")
    metrics: dict[str, dict[str, float]] = {}
    with open(REPORT_PATH, "r", encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file):
            metrics[row["metric"]] = {
                "before": float(row["before_weak"]),
                "after": float(row["after_strong"]),
            }
    return {"metrics": metrics}


if WEB_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="web")
