"""Explainable Random Forest password strength classifier (5 numerical features).

Owner: Muhammad Ibrahim (BSE-25F-619)
"""

from pathlib import Path

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split

from .analyzer import calculate_shannon_entropy

FEATURE_NAMES = [
    "length",
    "uppercase_count",
    "digit_count",
    "symbol_count",
    "shannon_entropy",
]


def extract_features(password: str) -> list[float]:
    """Extract 5 numerical features from a password for ML classification.

    Inputs:
        password: Candidate password string.
    Return value:
        List of [length, uppercase_count, digit_count, symbol_count, shannon_entropy].
    """
    length = float(len(password))
    uppercase_count = float(sum(1 for c in password if c.isupper()))
    digit_count = float(sum(1 for c in password if c.isdigit()))
    symbol_count = float(sum(1 for c in password if not c.isalnum() and not c.isspace()))
    shannon_entropy = calculate_shannon_entropy(password)
    return [length, uppercase_count, digit_count, symbol_count, shannon_entropy]


def fit_random_forest(weak_passwords: list[str]) -> tuple[RandomForestClassifier, dict[str, object]]:
    """Train a RandomForestClassifier in memory without touching the filesystem.

    Inputs:
        weak_passwords: List of weak passwords (label 0, minimum 5 entries).
    Return value:
        Tuple of (trained RandomForestClassifier, metrics dict).
    """
    from .generator import generate_unique_passwords

    if len(weak_passwords) < 5:
        raise ValueError("weak_passwords must contain at least 5 entries for 80/20 stratified split.")

    strong_passwords = generate_unique_passwords(len(weak_passwords), length=16)
    samples = weak_passwords + strong_passwords
    labels = [0] * len(weak_passwords) + [1] * len(strong_passwords)
    features = [extract_features(pw) for pw in samples]

    x_train, x_test, y_train, y_test = train_test_split(
        features, labels, test_size=0.2, random_state=42, stratify=labels
    )

    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(x_train, y_train)

    predictions = model.predict(x_test)
    accuracy = round(float(accuracy_score(y_test, predictions)), 4)
    report = classification_report(
        y_test, predictions, target_names=["Weak", "Strong"], output_dict=True
    )
    metrics: dict[str, object] = {
        "accuracy": accuracy,
        "train_size": len(x_train),
        "test_size": len(x_test),
        "classification_report": report,
    }
    return model, metrics


def train_model(weak_passwords: list[str], model_path: Path | str | None = None) -> dict[str, object]:
    """Train a RandomForestClassifier and optionally save it to disk with joblib.

    Inputs:
        weak_passwords: List of weak passwords (label 0).
        model_path: Optional destination path to save the serialized joblib model.
    Return value:
        Dict with accuracy, train_size, test_size, classification_report, model_path.
    """
    model, metrics = fit_random_forest(weak_passwords)
    if model_path is not None:
        dest = Path(model_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(model, dest)
        metrics["model_path"] = str(dest)
    else:
        metrics["model_path"] = None
    return metrics


def load_model(model_path: Path | str) -> RandomForestClassifier:
    """Load a trained RandomForestClassifier from a joblib file.

    Inputs:
        model_path: Path to the saved joblib model file.
    Return value:
        The deserialized scikit-learn RandomForestClassifier instance.
    """
    path = Path(model_path)
    if not path.is_file():
        raise FileNotFoundError(f"Trained model not found: {path}")
    return joblib.load(path)


def predict_strength(
    password: str,
    model_path: Path | str,
    model: RandomForestClassifier | None = None,
) -> dict[str, object]:
    """Predict password strength ('Weak' or 'Strong') with confidence probability.

    Inputs:
        password: Candidate password string to classify.
        model_path: Path to the trained joblib RandomForestClassifier file.
        model: Optional preloaded classifier instance to avoid repeated disk reads.
    Return value:
        Dict with label ('Weak' or 'Strong'), confidence (0-1), and probabilities.
    """
    classifier = model if model is not None else load_model(model_path)
    features = [extract_features(password)]
    probs = classifier.predict_proba(features)[0]
    weak_prob = round(float(probs[0]), 4)
    strong_prob = round(float(probs[1]), 4)
    label = "Strong" if strong_prob >= weak_prob else "Weak"
    confidence = max(weak_prob, strong_prob)
    return {
        "label": label,
        "confidence": confidence,
        "probabilities": {"Weak": weak_prob, "Strong": strong_prob},
    }
