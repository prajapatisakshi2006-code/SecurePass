"""Optional Have I Been Pwned Pwned Passwords range lookup."""

import hashlib
import hmac
import re
from urllib.request import Request, urlopen

from app.config import HIBP_RANGE_URL, HIBP_TIMEOUT_SECONDS


class BreachLookupError(RuntimeError):
    """Safe-to-display breach lookup failure without secret material."""


def check_breach(password: str, timeout: float = HIBP_TIMEOUT_SECONDS) -> dict[str, object]:
    """Send only the first five SHA-1 hex chars and compare suffixes locally."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    request = Request(HIBP_RANGE_URL.format(prefix), headers={"Add-Padding": "true", "User-Agent": "SecurePass-Intelligence-educational"})
    try:
        with urlopen(request, timeout=timeout) as response:
            body = response.read(1_000_000).decode("ascii", errors="strict")
    except Exception as exc:
        raise BreachLookupError("Breach lookup is unavailable; status is unknown.") from exc
    valid_rows = 0
    matching_count: int | None = None
    for line in body.splitlines():
        parts = line.strip().split(":", 1)
        if len(parts) != 2 or not re.fullmatch(r"[0-9A-Fa-f]{35}", parts[0]):
            continue
        try:
            count = int(parts[1])
        except ValueError:
            continue
        if count < 0:
            continue
        valid_rows += 1
        if hmac.compare_digest(parts[0].upper(), suffix):
            matching_count = count
    if not valid_rows:
        raise BreachLookupError("Breach lookup returned an invalid response; status is unknown.")
    if matching_count:
        return {"status": "exposed", "occurrences": matching_count, "privacy": "Only a five-character SHA-1 prefix was sent; the suffix was compared locally."}
    return {"status": "not_found", "occurrences": 0, "privacy": "Only a five-character SHA-1 prefix was sent; the suffix was compared locally. Absence does not prove the password was never exposed."}
