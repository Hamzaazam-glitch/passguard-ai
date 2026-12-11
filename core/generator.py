"""Cryptographically secure password generator using Python's secrets module.

Owner: Abdul Rehman (BSE-25F-644)
"""

import secrets
import string

SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?"
FULL_ALPHABET = string.ascii_uppercase + string.ascii_lowercase + string.digits + SYMBOLS
_CSPRNG = secrets.SystemRandom()


def generate_strong_password(length: int = 16) -> str:
    """Generate a single cryptographically strong random password.

    Inputs:
        length: Desired password length (minimum 8, default 16 for >90-bit keyspace).
    Return value:
        A shuffled random string containing uppercase, lowercase, digit, and symbol.
    """
    if length < 8:
        raise ValueError("Password length must be at least 8 characters.")

    chars = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
        secrets.choice(SYMBOLS),
    ]
    chars.extend(secrets.choice(FULL_ALPHABET) for _ in range(length - 4))
    _CSPRNG.shuffle(chars)
    return "".join(chars)


def generate_unique_passwords(count: int, length: int = 16) -> list[str]:
    """Generate a list of unique high-entropy passwords (>90-bit keyspace at len>=15).

    Inputs:
        count: Number of unique passwords to generate.
        length: Length of each generated password (default 16).
    Return value:
        A list of `count` distinct strong passwords.
    """
    if count < 0:
        raise ValueError("Count cannot be negative.")

    passwords: list[str] = []
    seen: set[str] = set()
    while len(passwords) < count:
        candidate = generate_strong_password(length=length)
        if candidate not in seen:
            seen.add(candidate)
            passwords.append(candidate)
    return passwords
