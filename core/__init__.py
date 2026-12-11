"""PassGuard AI core security engine (Viva-friendly, dependency-light layer)."""

from .analyzer import (
    analyze_password,
    calculate_shannon_entropy,
    estimate_crack_time,
    load_weak_passwords,
)
from .batch_processor import run_batch_pipeline
from .breach_checker import check_hibp_breach
from .generator import (
    generate_passphrase,
    generate_strong_password,
    generate_unique_passwords,
)
from .ml_model import extract_features, predict_strength, train_model
from .red_team import simulate_red_team_attack

__all__ = [
    "load_weak_passwords",
    "calculate_shannon_entropy",
    "estimate_crack_time",
    "analyze_password",
    "check_hibp_breach",
    "generate_strong_password",
    "generate_passphrase",
    "generate_unique_passwords",
    "extract_features",
    "train_model",
    "predict_strength",
    "run_batch_pipeline",
    "simulate_red_team_attack",
]
