"""Unit tests for core.analyzer."""

from pathlib import Path

from core.analyzer import (
    analyze_password,
    calculate_shannon_entropy,
    estimate_crack_time,
    load_weak_passwords,
)


def test_load_weak_passwords_returns_1000_entries() -> None:
    weak_set = load_weak_passwords(Path("data/weak_passwords.txt"))
    assert isinstance(weak_set, set)
    assert len(weak_set) == 1000
    assert "password" in weak_set
    assert "123456" in weak_set


def test_load_weak_passwords_missing_file_returns_empty_set(tmp_path: Path) -> None:
    assert load_weak_passwords(tmp_path / "does_not_exist.txt") == set()


def test_calculate_shannon_entropy() -> None:
    assert calculate_shannon_entropy("") == 0.0
    assert calculate_shannon_entropy("aaaaaa") == 0.0
    weak_entropy = calculate_shannon_entropy("123456")
    strong_entropy = calculate_shannon_entropy("X9#kL2!mP7@qR4$z")
    assert 0 < weak_entropy < 20
    assert strong_entropy > 55


def test_estimate_crack_time_labels() -> None:
    assert estimate_crack_time(0.0) == "Instant"
    assert "Instant" in estimate_crack_time(15.0)
    assert "years" in estimate_crack_time(62.0) or "centuries" in estimate_crack_time(62.0)


def test_analyze_password_flags_weak_and_passes_strong() -> None:
    weak_set = load_weak_passwords(Path("data/weak_passwords.txt"))

    for sample in ("password", "123456", "qwerty", "aaa111", "abc"):
        res = analyze_password(sample, weak_set)
        assert res["is_weak"] is True
        assert res["score"] < 60
        assert len(res["reasons"]) >= 1

    seq_res = analyze_password("Test1234!@", weak_set)
    assert any("sequential" in r.lower() for r in seq_res["reasons"])

    rep_res = analyze_password("Zaaa99!@Strong", weak_set)
    assert any("repeated" in r.lower() for r in rep_res["reasons"])

    strong_res = analyze_password("K9#mP2!xQ7@vL4$n", weak_set)
    assert strong_res["is_weak"] is False
    assert strong_res["score"] >= 80
    assert strong_res["entropy_bits"] > 50
    assert isinstance(strong_res["crack_time"], str)

    sym_res = analyze_password("K9!\"#$mP2@xQ7vL4", weak_set)
    assert not any("sequential" in r.lower() for r in sym_res["reasons"])


def test_analyze_password_catches_leetspeak_and_keyboard_walks() -> None:
    weak_set = load_weak_passwords(Path("data/weak_passwords.txt"))

    for leet_pw in ("P@ssw0rd", "Adm1n123"):
        res = analyze_password(leet_pw, weak_set)
        assert res["is_weak"] is True
        assert any("leetspeak" in r.lower() for r in res["reasons"])

    for walk_pw in ("asdfgh99!", "zxcvbn12!"):
        res = analyze_password(walk_pw, weak_set)
        assert res["is_weak"] is True
        assert any("keyboard-walk" in r.lower() for r in res["reasons"])
