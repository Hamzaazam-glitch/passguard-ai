"""Batch pipeline comparing weak SecLists passwords against CSPRNG replacements.

Owner: Hassan Lodhi (BSE-25F-620)
"""

import csv
from pathlib import Path

from .analyzer import analyze_password, load_weak_passwords
from .generator import generate_unique_passwords
from .ml_model import load_model, predict_strength, train_model

DEFAULT_WEAK_PATH = Path("data/weak_passwords.txt")
DEFAULT_STRONG_PATH = Path("data/strong_passwords.txt")
DEFAULT_REPORT_PATH = Path("data/comparison_report.csv")
DEFAULT_MODEL_PATH = Path("data/password_model.joblib")


def _summarize_group(
    passwords: list[str],
    weak_set: set[str],
    model_path: Path,
    model: object,
) -> dict[str, float | int]:
    """Analyze a list of passwords and aggregate rule + ML metrics."""
    total_len = 0
    total_entropy = 0.0
    total_score = 0
    rule_weak = 0
    ml_weak = 0

    for pw in passwords:
        analysis = analyze_password(pw, weak_set)
        ml_result = predict_strength(pw, model_path, model=model)
        total_len += len(pw)
        total_entropy += float(analysis["entropy_bits"])
        total_score += int(analysis["score"])
        if analysis["is_weak"]:
            rule_weak += 1
        if ml_result["label"] == "Weak":
            ml_weak += 1

    count = len(passwords)
    return {
        "count": count,
        "avg_length": round(total_len / count, 2),
        "avg_entropy_bits": round(total_entropy / count, 2),
        "avg_score": round(total_score / count, 2),
        "rule_weak_count": rule_weak,
        "ml_weak_count": ml_weak,
    }


def _write_report_csv(
    report_path: Path,
    before: dict[str, float | int],
    after: dict[str, float | int],
    ml_accuracy: float,
) -> None:
    """Write Before vs. After metrics to CSV."""
    report_path.parent.mkdir(parents=True, exist_ok=True)
    rows = [
        ("total_passwords", before["count"], after["count"]),
        ("avg_length", before["avg_length"], after["avg_length"]),
        ("avg_shannon_entropy_bits", before["avg_entropy_bits"], after["avg_entropy_bits"]),
        ("avg_rule_score", before["avg_score"], after["avg_score"]),
        ("rule_flagged_weak_count", before["rule_weak_count"], after["rule_weak_count"]),
        ("ml_flagged_weak_count", before["ml_weak_count"], after["ml_weak_count"]),
        ("ml_test_accuracy", ml_accuracy, ml_accuracy),
    ]
    with open(report_path, "w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["metric", "before_weak", "after_strong"])
        writer.writerows(rows)


def run_batch_pipeline(
    weak_path: Path | str = DEFAULT_WEAK_PATH,
    strong_path: Path | str = DEFAULT_STRONG_PATH,
    report_path: Path | str = DEFAULT_REPORT_PATH,
    model_path: Path | str = DEFAULT_MODEL_PATH,
) -> dict[str, object]:
    """Run the full 1,000-password analysis, ML training, replacement, and CSV report.

    Inputs:
        weak_path: Input file of weak passwords (one per line).
        strong_path: Output file for generated CSPRNG strong passwords.
        report_path: Output CSV path for Before vs. After comparison metrics.
        model_path: Output joblib path for the trained RandomForestClassifier.
    Return value:
        Summary dict containing before, after, ml_metrics, and output file paths.
    """
    weak_file = Path(weak_path)
    strong_file = Path(strong_path)
    report_file = Path(report_path)
    model_file = Path(model_path)

    if not weak_file.is_file():
        raise FileNotFoundError(f"Weak password dataset not found: {weak_file}")

    with open(weak_file, "r", encoding="utf-8", errors="replace") as file:
        weak_passwords = [line.strip() for line in file if line.strip()]
    if not weak_passwords:
        raise ValueError(f"Weak password dataset is empty: {weak_file}")

    weak_set = load_weak_passwords(weak_file)
    ml_metrics = train_model(weak_passwords, model_file)
    loaded_model = load_model(model_file)

    strong_passwords = generate_unique_passwords(len(weak_passwords), length=16)
    strong_file.parent.mkdir(parents=True, exist_ok=True)
    with open(strong_file, "w", encoding="utf-8") as file:
        file.write("\n".join(strong_passwords) + "\n")

    before_stats = _summarize_group(weak_passwords, weak_set, model_file, loaded_model)
    after_stats = _summarize_group(strong_passwords, weak_set, model_file, loaded_model)
    _write_report_csv(report_file, before_stats, after_stats, float(ml_metrics["accuracy"]))

    return {
        "before": before_stats,
        "after": after_stats,
        "ml_metrics": ml_metrics,
        "strong_path": str(strong_file),
        "report_path": str(report_file),
        "model_path": str(model_file),
    }
