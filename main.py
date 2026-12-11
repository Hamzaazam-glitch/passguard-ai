"""PassGuard AI CLI entry point for batch evaluation and live viva demonstration.

Owner: Abdul Rehman (BSE-25F-644)
"""

import argparse
from pathlib import Path

from core.analyzer import analyze_password, load_weak_passwords
from core.batch_processor import (
    DEFAULT_MODEL_PATH,
    DEFAULT_REPORT_PATH,
    DEFAULT_STRONG_PATH,
    DEFAULT_WEAK_PATH,
    run_batch_pipeline,
)
from core.generator import generate_strong_password
from core.ml_model import predict_strength


def print_summary(result: dict[str, object]) -> None:
    """Print a clean Before vs. After terminal comparison table."""
    before = result["before"]
    after = result["after"]
    ml_metrics = result["ml_metrics"]

    print("\n=== PassGuard AI — Batch Pipeline Summary ===")
    print(f"{'Metric':<28} | {'Before (Weak)':>14} | {'After (Strong)':>14}")
    print("-" * 62)
    print(f"{'Total Passwords':<28} | {before['count']:>14} | {after['count']:>14}")
    print(f"{'Average Length':<28} | {before['avg_length']:>14.2f} | {after['avg_length']:>14.2f}")
    print(
        f"{'Avg Shannon Entropy (bits)':<28} | "
        f"{before['avg_entropy_bits']:>14.2f} | {after['avg_entropy_bits']:>14.2f}"
    )
    print(f"{'Avg Rule Score (/100)':<28} | {before['avg_score']:>14.2f} | {after['avg_score']:>14.2f}")
    print(f"{'Rule-Flagged Weak':<28} | {before['rule_weak_count']:>14} | {after['rule_weak_count']:>14}")
    print(f"{'ML-Flagged Weak':<28} | {before['ml_weak_count']:>14} | {after['ml_weak_count']:>14}")
    print("-" * 62)
    print(f"ML Test Accuracy : {float(ml_metrics['accuracy']) * 100:.2f}%")
    print(f"Strong Passwords : {result['strong_path']}")
    print(f"CSV Report       : {result['report_path']}")
    print(f"Saved ML Model   : {result['model_path']}\n")


def _analyze_single(password: str, weak_set: set[str], model_path: Path) -> None:
    """Display combined rule-based and ML analysis for one password."""
    rule_res = analyze_password(password, weak_set)
    ml_res = predict_strength(password, model_path)
    verdict = "WEAK" if rule_res["is_weak"] else "STRONG"
    print(f"\nRule Verdict : {verdict} (Score: {rule_res['score']}/100)")
    print(f"Entropy      : {rule_res['entropy_bits']} bits")
    print(f"Crack Time   : {rule_res['crack_time']}")
    print(f"ML Verdict   : {ml_res['label']} (Confidence: {float(ml_res['confidence']) * 100:.1f}%)")
    if rule_res["reasons"]:
        print("Reasons:")
        for reason in rule_res["reasons"]:
            print(f"  - {reason}")


def interactive_demo() -> None:
    """Run an interactive CLI menu for live lab viva demonstrations."""
    weak_set = load_weak_passwords(DEFAULT_WEAK_PATH)
    if not DEFAULT_MODEL_PATH.exists():
        print("Training ML model via initial batch pipeline...")
        try:
            print_summary(run_batch_pipeline())
        except (FileNotFoundError, ValueError) as exc:
            print(f"Cannot initialize demo: {exc}")
            return

    while True:
        print("\nPassGuard AI — Viva Demo Menu")
        print("1. Analyze a password (Rules + Entropy + ML)")
        print("2. Generate a strong CSPRNG password")
        print("3. Re-run 1,000-password batch pipeline")
        print("4. Exit")
        choice = input("Select [1-4]: ").strip()
        if choice == "1":
            pw = input("Enter password to test: ")
            _analyze_single(pw, weak_set, DEFAULT_MODEL_PATH)
        elif choice == "2":
            raw_len = input("Length (default 16): ").strip()
            try:
                length = int(raw_len) if raw_len else 16
                generated = generate_strong_password(length=length)
            except ValueError as exc:
                print(f"Invalid length: {exc}")
                continue
            print(f"\nGenerated Password: {generated}")
            _analyze_single(generated, weak_set, DEFAULT_MODEL_PATH)
        elif choice == "3":
            print_summary(run_batch_pipeline())
        elif choice == "4":
            break
        else:
            print("Invalid choice. Enter 1, 2, 3, or 4.")


def main() -> None:
    """Parse CLI arguments and run batch pipeline or interactive viva mode."""
    parser = argparse.ArgumentParser(description="PassGuard AI — Password Security Engine")
    parser.add_argument(
        "-i", "--interactive", action="store_true", help="Launch interactive viva demo menu"
    )
    args = parser.parse_args()

    if args.interactive:
        interactive_demo()
    else:
        result = run_batch_pipeline(
            weak_path=DEFAULT_WEAK_PATH,
            strong_path=DEFAULT_STRONG_PATH,
            report_path=DEFAULT_REPORT_PATH,
            model_path=DEFAULT_MODEL_PATH,
        )
        print_summary(result)


if __name__ == "__main__":
    main()
