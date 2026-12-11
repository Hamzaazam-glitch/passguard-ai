"""Educational Red Team / Purple Team password attack simulator.

Owner: Hassan Lodhi (BSE-25F-620)
"""

import re

from .analyzer import LEET_MAP, calculate_shannon_entropy

GPU_PROFILES = {
    "fast_unsalted_md5_sha1": ("MD5 / SHA-1 (Unsalted)", 1e11),
    "standard_salted_sha256": ("SHA-256 (Salted)", 1e10),
    "slow_kdf_bcrypt_argon2": ("bcrypt / Argon2id (Adaptive KDF)", 1e5),
}


def _format_gpu_time(entropy_bits: float, guesses_per_sec: float) -> str:
    """Format offline RTX 4090 crack duration for a given hash speed."""
    if entropy_bits <= 0:
        return "Instant"
    seconds = (2.0**entropy_bits) / guesses_per_sec
    if seconds < 1:
        return "Instant (< 1 second)"
    for label, divisor in (
        ("centuries", 60 * 60 * 24 * 365.25 * 100),
        ("years", 60 * 60 * 24 * 365.25),
        ("days", 60 * 60 * 24),
        ("hours", 60 * 60),
        ("minutes", 60),
        ("seconds", 1),
    ):
        if seconds >= divisor:
            return f"{seconds / divisor:,.1f} {label}"
    return "Instant (< 1 second)"


def _detect_attack_vector(password: str, weak_set: set[str], entropy_bits: float) -> tuple[str, bool]:
    """Identify the fastest Hashcat-style mutation or brute-force attack vector."""
    lower = password.lower()
    if lower in weak_set:
        return "Direct dictionary hit (SecLists Top 1,000)", True
    stem = re.sub(r"(?:202[0-6]|1234|123|!)+$", "", lower)
    leet_stem = stem.translate(LEET_MAP)
    if stem != lower and (stem in weak_set or leet_stem in weak_set):
        return "Hashcat suffix/year mutation (word + 2020-2026 / ! / 123)", True
    if lower.translate(LEET_MAP) in weak_set:
        return "Hashcat leetspeak rule mutation (@/0/1/3/$)", True
    if password != lower and lower in weak_set:
        return "Hashcat toggle-case capitalization mutation", True
    if entropy_bits < 40:
        return "Exhaustive GPU mask / brute-force attack (< 40 bits)", True
    return "Resistant to dictionary & Hashcat rule masks", False


def simulate_red_team_attack(password: str, weak_set: set[str]) -> dict[str, object]:
    """Simulate Hashcat rule mutations and RTX 4090 GPU cracking across 3 hash tiers.

    Inputs:
        password: Candidate password string to evaluate defensively.
        weak_set: Preloaded set of common weak passwords from SecLists.
    Return value:
        Dict with attack_vector, vulnerability_level, gpu_estimates, and blue_team_fix.
    """
    entropy_bits = calculate_shannon_entropy(password)
    attack_vector, matched = _detect_attack_vector(password, weak_set, entropy_bits)
    gpu_estimates = {
        key: {"label": label, "time": _format_gpu_time(entropy_bits, rate)}
        for key, (label, rate) in GPU_PROFILES.items()
    }

    if matched or entropy_bits < 35:
        vulnerability = "Critical"
        fix = "Replace immediately with a 16+ char CSPRNG key or 4-word passphrase and store with Argon2id."
    elif entropy_bits < 50:
        vulnerability = "High"
        fix = "Increase length to 16+ characters or switch to a 4-word passphrase; enforce bcrypt/Argon2id."
    elif entropy_bits < 60:
        vulnerability = "Moderate"
        fix = "Add length to reach 60+ Shannon bits and enforce slow adaptive hashing (Argon2id)."
    else:
        vulnerability = "Low (Hardened)"
        fix = "Password resists GPU dictionary masks; pair with Argon2id/bcrypt and MFA."

    return {
        "attack_vector": attack_vector,
        "vulnerability_level": vulnerability,
        "gpu_estimates": gpu_estimates,
        "blue_team_fix": fix,
    }
