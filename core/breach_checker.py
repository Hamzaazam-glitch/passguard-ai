"""Zero-knowledge Have I Been Pwned (HIBP) breach checker using k-Anonymity.

Owner: Hassan Lodhi (BSE-25F-620)
"""

import hashlib
from urllib.error import URLError
from urllib.request import Request, urlopen

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"


def check_hibp_breach(password: str, timeout: float = 3.0) -> dict[str, object]:
    """Check if a password appears in HIBP breaches using 5-char SHA-1 k-Anonymity.

    Inputs:
        password: Candidate password string (hashed locally; never sent in full).
        timeout: HTTP request timeout in seconds before graceful offline fallback.
    Return value:
        Dict with keys: checked (bool), breached (bool), breach_count (int).
    """
    if not password:
        return {"checked": False, "breached": False, "breach_count": 0}

    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    req = Request(
        HIBP_RANGE_URL.format(prefix=prefix),
        headers={"User-Agent": "PassGuard-AI-v2"},
    )
    try:
        with urlopen(req, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
        for line in body.splitlines():
            parts = line.strip().split(":")
            if len(parts) == 2 and parts[0].upper() == suffix:
                count = int(parts[1])
                return {"checked": True, "breached": count > 0, "breach_count": count}
        return {"checked": True, "breached": False, "breach_count": 0}
    except (URLError, OSError, TimeoutError, ValueError):
        return {"checked": False, "breached": False, "breach_count": 0}
