"""Installable PassGuard AI CLI entry point (`passguard`).

Owner: Abdul Rehman (BSE-25F-644)
"""

import argparse
from pathlib import Path

from .analyzer import analyze_password, calculate_shannon_entropy, load_weak_passwords
from .breach_checker import check_hibp_breach
from .generator import generate_passphrase, generate_strong_password
from .red_team import simulate_red_team_attack

DEFAULT_WEAK_PATH = Path("data/weak_passwords.txt")


def _get_weak_set() -> set[str]:
    """Load SecLists weak set from CWD or package root when available."""
    if DEFAULT_WEAK_PATH.is_file():
        return load_weak_passwords(DEFAULT_WEAK_PATH)
    pkg_data = Path(__file__).resolve().parent.parent / DEFAULT_WEAK_PATH
    return load_weak_passwords(pkg_data)


def app_cli(argv: list[str] | None = None) -> int:
    """Run the PassGuard AI SDK command-line interface.

    Inputs:
        argv: Optional list of CLI argument strings (defaults to sys.argv).
    Return value:
        Integer exit status code (0 on success).
    """
    parser = argparse.ArgumentParser(prog="passguard", description="PassGuard AI Security SDK")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Analyze a password with NIST rules & HIBP")
    p_check.add_argument("password", help="Password string to inspect")

    p_gen = sub.add_parser("gen", help="Generate a CSPRNG key or NIST passphrase")
    p_gen.add_argument("--mode", choices=["random", "passphrase"], default="random")
    p_gen.add_argument("--length", type=int, default=16, help="Random key length (>=8)")
    p_gen.add_argument("--words", type=int, default=4, help="Passphrase word count (>=3)")

    p_rt = sub.add_parser("redteam", help="Simulate GPU & Hashcat attacks on a password")
    p_rt.add_argument("password", help="Password string to test")

    args = parser.parse_args(argv)
    if args.command == "check":
        res = analyze_password(args.password, _get_weak_set())
        breach = check_hibp_breach(args.password)
        print(f"Verdict: {'WEAK' if res['is_weak'] else 'STRONG'} ({res['score']}/100)")
        print(f"Entropy: {res['entropy_bits']} bits | Crack Time: {res['crack_time']}")
        if breach["checked"]:
            print(f"HIBP   : {'BREACHED (' + str(breach['breach_count']) + ')' if breach['breached'] else '0 known breaches'}")
        for reason in res["reasons"]:
            print(f"  - {reason}")
    elif args.command == "gen":
        pw = generate_passphrase(word_count=args.words) if args.mode == "passphrase" else generate_strong_password(length=args.length)
        print(f"{pw}  ({calculate_shannon_entropy(pw)} Shannon bits)")
    elif args.command == "redteam":
        rt = simulate_red_team_attack(args.password, _get_weak_set())
        print(f"Vulnerability : {rt['vulnerability_level']}")
        print(f"Attack Vector : {rt['attack_vector']}")
        for gpu in rt["gpu_estimates"].values():
            print(f"  - {gpu['label']}: {gpu['time']}")
        print(f"Blue Team Fix : {rt['blue_team_fix']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(app_cli())
