"""Offline unit tests for core.breach_checker (mocked HIBP k-Anonymity API)."""

import hashlib
from urllib.error import URLError

from core.breach_checker import check_hibp_breach


class _FakeResponse:
    def __init__(self, text: str) -> None:
        self._data = text.encode("utf-8")

    def read(self) -> bytes:
        return self._data

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None


def test_check_hibp_breach_hit_uses_5_char_prefix(monkeypatch) -> None:
    digest = hashlib.sha1(b"123456").hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    requested_urls: list[str] = []

    def fake_urlopen(req, timeout=3.0):
        requested_urls.append(req.full_url)
        return _FakeResponse(f"00000000000000000000000000000000000:1\n{suffix}:38614932\n")

    monkeypatch.setattr("core.breach_checker.urlopen", fake_urlopen)
    res = check_hibp_breach("123456")

    assert requested_urls == [f"https://api.pwnedpasswords.com/range/{prefix}"]
    assert res == {"checked": True, "breached": True, "breach_count": 38614932}


def test_check_hibp_breach_clean_miss(monkeypatch) -> None:
    monkeypatch.setattr(
        "core.breach_checker.urlopen",
        lambda req, timeout=3.0: _FakeResponse("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:5\n"),
    )
    res = check_hibp_breach("K9#mP2!xQ7@vL4$n")
    assert res == {"checked": True, "breached": False, "breach_count": 0}


def test_check_hibp_breach_offline_fallback(monkeypatch) -> None:
    def fail_urlopen(req, timeout=3.0):
        raise URLError("offline")

    monkeypatch.setattr("core.breach_checker.urlopen", fail_urlopen)
    assert check_hibp_breach("123456") == {"checked": False, "breached": False, "breach_count": 0}
    assert check_hibp_breach("") == {"checked": False, "breached": False, "breach_count": 0}
