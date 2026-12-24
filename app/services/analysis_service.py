"""Coordinates local assessment and optional breach intelligence."""

from app.core.password_analyzer import analyze_password
from app.services.breach_checker import BreachLookupError, check_breach


def assess_password(password: str, include_breach_check: bool = False) -> dict[str, object]:
    result = analyze_password(password)
    result["breach"] = {"status": "not_checked", "occurrences": None} if not include_breach_check else None
    if include_breach_check:
        try:
            result["breach"] = check_breach(password)
        except BreachLookupError:
            result["breach"] = {"status": "unknown", "occurrences": None, "message": "Lookup unavailable; no conclusion can be drawn."}
    if isinstance(result["breach"], dict) and result["breach"].get("status") == "exposed":
        result["recommendations"].insert(0, "Replace this password immediately anywhere it is used, and do not reuse it.")
    return result
