"""Unit tests for core.red_team and core.cli."""

from pathlib import Path

from core.analyzer import load_weak_passwords
from core.cli import app_cli
from core.red_team import simulate_red_team_attack


def test_red_team_detects_mutations_and_benchmarks_gpus() -> None:
    weak_set = load_weak_passwords(Path("data/weak_passwords.txt"))

    direct = simulate_red_team_attack("123456", weak_set)
    assert direct["vulnerability_level"] == "Critical"
    assert "dictionary" in str(direct["attack_vector"]).lower()
    assert set(direct["gpu_estimates"].keys()) == {
        "fast_unsalted_md5_sha1",
        "standard_salted_sha256",
        "slow_kdf_bcrypt_argon2",
    }

    year_mut = simulate_red_team_attack("Password2025!", weak_set)
    assert year_mut["vulnerability_level"] == "Critical"
    assert "mutation" in str(year_mut["attack_vector"]).lower()

    leet_mut = simulate_red_team_attack("P@ssw0rd", weak_set)
    assert leet_mut["vulnerability_level"] == "Critical"

    strong = simulate_red_team_attack("K9#mP2!xQ7@vL4$n", weak_set)
    assert strong["vulnerability_level"] == "Low (Hardened)"
    assert "resistant" in str(strong["attack_vector"]).lower()


def test_sdk_cli_commands_exit_zero(capsys) -> None:
    assert app_cli(["gen", "--length", "18"]) == 0
    assert app_cli(["gen", "--mode", "passphrase"]) == 0
    assert app_cli(["redteam", "Password2025!"]) == 0
    captured = capsys.readouterr().out
    assert "Vulnerability : Critical" in captured
