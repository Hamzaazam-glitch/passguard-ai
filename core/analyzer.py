"""Rule-based, entropy, leetspeak, and dictionary password analyzer (NIST SP 800-63B).

Owner: Hassan Lodhi (BSE-25F-620)
"""

from collections import Counter
import math
from pathlib import Path

KEYBOARD_WALKS = ("qwerty", "asdfgh", "zxcvbn", "qazwsx", "1qaz2wsx")
LEET_MAP = str.maketrans({"@": "a", "0": "o", "1": "i", "!": "i", "3": "e", "$": "s"})
ATTACK_SPEED_GPS = 1e10  # 10 billion offline guesses per second


def load_weak_passwords(filepath: Path | str) -> set[str]:
    """Load common weak passwords into a set for O(1) dictionary lookup.

    Inputs:
        filepath: Path to the UTF-8 text file containing one password per line.
    Return value:
        A set of normalized lowercase password strings for fast membership checks.
    """
    path = Path(filepath)
    if not path.is_file():
        return set()
    with open(path, "r", encoding="utf-8", errors="replace") as file:
        return {line.strip().lower() for line in file if line.strip()}


def calculate_shannon_entropy(password: str) -> float:
    """Compute total Shannon entropy of a password in bits.

    Inputs:
        password: The candidate password string to measure.
    Return value:
        Total Shannon entropy in bits (length * per-character entropy).
    """
    if not password:
        return 0.0
    length = len(password)
    counts = Counter(password)
    entropy_per_char = -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
    return round(entropy_per_char * length, 2)


def estimate_crack_time(entropy_bits: float) -> str:
    """Estimate human-readable offline brute-force crack time at 10^10 guesses/sec.

    Inputs:
        entropy_bits: Password entropy in bits.
    Return value:
        Human-readable duration string (e.g., 'Instant', '3.2 hours', '14.7 years').
    """
    if entropy_bits <= 0:
        return "Instant"
    seconds = (2.0**entropy_bits) / ATTACK_SPEED_GPS
    if seconds < 1:
        return "Instant (< 1 second)"
    units = [
        ("centuries", 60 * 60 * 24 * 365.25 * 100),
        ("years", 60 * 60 * 24 * 365.25),
        ("days", 60 * 60 * 24),
        ("hours", 60 * 60),
        ("minutes", 60),
        ("seconds", 1),
    ]
    for label, divisor in units:
        if seconds >= divisor:
            return f"{seconds / divisor:,.1f} {label}"
    return "Instant (< 1 second)"


def _has_sequence(password: str, min_run: int = 4) -> tuple[bool, bool]:
    """Return (has_keyboard_walk, has_sequential_chars) flags."""
    lower = password.lower()
    has_walk = any(walk in lower for walk in KEYBOARD_WALKS)
    has_seq = False
    for idx in range(len(lower) - min_run + 1):
        segment = lower[idx : idx + min_run]
        if not segment.isalnum():
            continue
        diffs = [ord(segment[j + 1]) - ord(segment[j]) for j in range(min_run - 1)]
        if all(d == 1 for d in diffs) or all(d == -1 for d in diffs):
            has_seq = True
            break
    return has_walk, has_seq


def _has_repeated_chars(password: str, min_run: int = 3) -> bool:
    """Check for 3 or more identical consecutive characters (e.g., 'aaa', '111')."""
    for idx in range(len(password) - min_run + 1):
        if len(set(password[idx : idx + min_run])) == 1:
            return True
    return False


def analyze_password(password: str, weak_set: set[str]) -> dict[str, object]:
    """Evaluate password strength using NIST rules, leetspeak, dictionary, and entropy.

    Inputs:
        password: The password string to evaluate.
        weak_set: Preloaded set of known weak passwords from SecLists.
    Return value:
        Dict with keys: is_weak, score, reasons, entropy_bits, crack_time.
    """
    reasons: list[str] = []
    score = 100
    entropy_bits = calculate_shannon_entropy(password)
    lower = password.lower()
    in_dict = password in weak_set or lower in weak_set

    leet_norm = lower.translate(LEET_MAP)
    leet_stem = lower.rstrip("0123456789!@#$%^&*").translate(LEET_MAP)
    in_leet = not in_dict and (
        leet_norm in weak_set or (len(leet_stem) >= 4 and leet_stem in weak_set)
    )

    if in_dict:
        reasons.append("Found in SecLists common weak-password dictionary")
        score -= 50
    elif in_leet:
        reasons.append("Matches weak dictionary password after leetspeak normalization")
        score -= 45

    if len(password) < 8:
        reasons.append("Below NIST SP 800-63B minimum length (8 characters)")
        score -= 35
    elif len(password) < 12:
        reasons.append("Shorter than recommended 12+ characters")
        score -= 15

    classes = {
        "uppercase letter": any(c.isupper() for c in password),
        "lowercase letter": any(c.islower() for c in password),
        "digit": any(c.isdigit() for c in password),
        "symbol": any(not c.isalnum() and not c.isspace() for c in password),
    }
    missing = [name for name, present in classes.items() if not present]
    if missing:
        reasons.append(f"Missing character class: {', '.join(missing)}")
        score -= 10 * len(missing)

    if _has_repeated_chars(password):
        reasons.append("Contains 3+ repeated consecutive characters")
        score -= 15
    has_walk, has_seq = _has_sequence(password)
    if has_walk:
        reasons.append("Contains predictable keyboard-walk pattern (e.g., qwerty, asdfgh)")
        score -= 15
    if has_seq:
        reasons.append("Contains sequential character pattern (e.g., 1234, abcd)")
        score -= 15
    if entropy_bits < 40:
        reasons.append("Low Shannon entropy (< 40 bits)")
        score -= 15

    score = max(0, min(100, score))
    is_weak = in_dict or in_leet or len(password) < 8 or score < 60
    return {
        "is_weak": is_weak,
        "score": score,
        "reasons": reasons,
        "entropy_bits": entropy_bits,
        "crack_time": estimate_crack_time(entropy_bits),
    }
