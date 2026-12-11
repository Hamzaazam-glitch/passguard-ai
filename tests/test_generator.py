"""Unit tests for core.generator."""

import ast
from pathlib import Path
import pytest

from core.generator import (
    SYMBOLS,
    generate_passphrase,
    generate_strong_password,
    generate_unique_passwords,
)


def test_generate_strong_password_meets_complexity() -> None:
    pw = generate_strong_password()
    assert len(pw) >= 16
    assert any(c.isupper() for c in pw)
    assert any(c.islower() for c in pw)
    assert any(c.isdigit() for c in pw)
    assert any(c in SYMBOLS for c in pw)


def test_generate_strong_password_rejects_short_length() -> None:
    with pytest.raises(ValueError):
        generate_strong_password(length=7)


def test_generate_unique_passwords_returns_100_unique() -> None:
    batch = generate_unique_passwords(100, length=16)
    assert len(batch) == 100
    assert len(set(batch)) == 100
    assert all(len(pw) == 16 for pw in batch)


def test_generator_uses_secrets_only_no_random_import() -> None:
    source = Path("core/generator.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module)
    assert "secrets" in imported_modules
    assert "random" not in imported_modules


def test_generate_passphrase_structure_and_validation() -> None:
    phrase = generate_passphrase(word_count=4)
    parts = phrase.split("-")
    assert len(parts) == 5
    assert len(set(parts[:4])) == 4
    assert parts[4].isdigit() and 10 <= int(parts[4]) <= 99

    with pytest.raises(ValueError):
        generate_passphrase(word_count=2)
