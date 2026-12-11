"""Unit tests for core.ml_model."""

from pathlib import Path
import pytest

from core.analyzer import load_weak_passwords
from core.generator import generate_strong_password
from core.ml_model import extract_features, predict_strength, train_model


def test_extract_features_returns_five_numerics() -> None:
    feats = extract_features("Ab1!xyZ9")
    assert len(feats) == 5
    assert all(isinstance(val, (int, float)) for val in feats)
    assert feats[0] == 8.0   # length
    assert feats[1] == 2.0   # uppercase_count
    assert feats[2] == 2.0   # digit_count
    assert feats[3] == 1.0   # symbol_count
    assert feats[4] > 0.0    # shannon_entropy


def test_train_model_and_predict_strength(tmp_path: Path) -> None:
    weak_list = sorted(load_weak_passwords(Path("data/weak_passwords.txt")))
    model_file = tmp_path / "test_model.joblib"

    metrics = train_model(weak_list, model_file)
    assert model_file.exists()
    assert metrics["accuracy"] >= 0.95
    assert metrics["train_size"] == 1600
    assert metrics["test_size"] == 400

    weak_pred = predict_strength("123456", model_file)
    assert weak_pred["label"] == "Weak"
    assert weak_pred["confidence"] >= 0.8

    strong_pw = generate_strong_password(length=16)
    strong_pred = predict_strength(strong_pw, model_file)
    assert strong_pred["label"] == "Strong"
    assert strong_pred["confidence"] >= 0.8


def test_ml_model_error_handling(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        predict_strength("123456", tmp_path / "missing_model.joblib")
    with pytest.raises(ValueError):
        train_model(["abc", "123"], tmp_path / "unused.joblib")
