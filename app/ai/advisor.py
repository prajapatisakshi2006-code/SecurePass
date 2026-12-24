"""Optional AI explanation adapter. Only allowlisted metadata can cross the boundary."""

import json
import os
from urllib.request import Request, urlopen

from app.config import AI_API_KEY_ENV, AI_BASE_URL, AI_MODEL

ALLOWED_RECOMMENDATIONS = {
    "Increase password length", "Avoid predictable sequences", "Replace exposed password",
    "Use a unique password", "Use a password manager", "Avoid common patterns",
}


def sanitize_metadata(assessment: dict[str, object]) -> dict[str, object]:
    """Project assessment into a small schema; no password or arbitrary strings pass through."""
    score = assessment.get("strength_score", 0)
    score = score if isinstance(score, int) and 0 <= score <= 4 else 0
    length = assessment.get("length", 0)
    length_cat = "short" if not isinstance(length, int) or length < 12 else "medium" if length < 20 else "long"
    entropy = assessment.get("entropy", {})
    entropy_cat = entropy.get("category", "unknown") if isinstance(entropy, dict) else "unknown"
    if entropy_cat not in {"low", "moderate", "high", "very_high"}: entropy_cat = "unknown"
    breach = assessment.get("breach", {})
    breach_status = breach.get("status", "unknown") if isinstance(breach, dict) else "unknown"
    if breach_status not in {"not_checked", "unknown", "not_found", "exposed"}: breach_status = "unknown"
    patterns = assessment.get("patterns", [])
    pattern_ids = [p.get("id") for p in patterns if isinstance(p, dict) and p.get("id") in {
        "repeated_characters", "repeated_structure", "sequence_or_keyboard", "date_or_year", "predictable_suffix", "predictable_prefix", "common_substitution"}]
    recommendations = []
    if length_cat == "short": recommendations.append("Increase password length")
    if "sequence_or_keyboard" in pattern_ids: recommendations.append("Avoid predictable sequences")
    if breach_status == "exposed": recommendations.append("Replace exposed password")
    if assessment.get("dictionary_match"): recommendations.append("Avoid common patterns")
    recommendations.extend(["Use a unique password", "Use a password manager"])
    return {"strength_score": score, "length_category": length_cat,
            "common_pattern_detected": bool(pattern_ids or assessment.get("dictionary_match")),
            "pattern_ids": pattern_ids, "breach_status": breach_status,
            "entropy_category": entropy_cat,
            "recommendations": list(dict.fromkeys(x for x in recommendations if x in ALLOWED_RECOMMENDATIONS))}


def fallback_explanation(metadata: dict[str, object]) -> str:
    parts = [f"The deterministic assessment score is {metadata['strength_score']} out of 4."]
    if metadata["length_category"] == "short": parts.append("A longer password or passphrase is recommended.")
    if metadata["common_pattern_detected"]: parts.append("Detected patterns can make guesses more predictable.")
    if metadata["breach_status"] == "exposed": parts.append("The breach corpus reports this password; replace it anywhere it is used.")
    elif metadata["breach_status"] == "unknown": parts.append("Breach status is unknown because the lookup was unavailable.")
    parts.append("Use a unique password stored in a password manager. This explanation does not change the engine's score.")
    return " ".join(parts)


def explain_sanitized(metadata: dict[str, object]) -> dict[str, object]:
    """Explain a strict metadata object; no password-bearing input is accepted here."""
    score = metadata.get("strength_score", 0)
    length_cat = metadata.get("length_category", "unknown")
    common = metadata.get("common_pattern_detected", False) is True
    breach_status = metadata.get("breach_status", "unknown")
    entropy_cat = metadata.get("entropy_category", "unknown")
    if not isinstance(score, int) or score not in range(5): score = 0
    if length_cat not in {"short", "medium", "long"}: length_cat = "unknown"
    if breach_status not in {"not_checked", "unknown", "not_found", "exposed"}: breach_status = "unknown"
    if entropy_cat not in {"low", "moderate", "high", "very_high", "unknown"}: entropy_cat = "unknown"
    pattern_ids = metadata.get("pattern_ids", [])
    allowed_ids = {"repeated_characters", "repeated_structure", "sequence_or_keyboard", "date_or_year", "predictable_suffix", "predictable_prefix", "common_substitution"}
    if not isinstance(pattern_ids, list): pattern_ids = []
    pattern_ids = [x for x in pattern_ids if x in allowed_ids]
    cleaned = {"strength_score": score, "length_category": length_cat, "common_pattern_detected": common or bool(pattern_ids),
               "pattern_ids": pattern_ids, "breach_status": breach_status, "entropy_category": entropy_cat,
               "recommendations": [x for x in metadata.get("recommendations", []) if x in ALLOWED_RECOMMENDATIONS]
               if isinstance(metadata.get("recommendations", []), list) else []}
    api_key = os.getenv(AI_API_KEY_ENV)
    if not api_key:
        return {"provider": "deterministic_fallback", "metadata": cleaned, "explanation": fallback_explanation(cleaned)}
    prompt = ("Explain these deterministic password security findings in plain language. Do not invent or alter scores, "
              "do not claim security guarantees, and give defensive advice only. Findings JSON: " + json.dumps(cleaned))
    payload = json.dumps({"model": AI_MODEL, "messages": [{"role": "user", "content": prompt}], "temperature": 0.2}).encode()
    request = Request(AI_BASE_URL.rstrip("/") + "/chat/completions", data=payload,
                      headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}, method="POST")
    try:
        with urlopen(request, timeout=10) as response:
            data = json.loads(response.read(100_000).decode("utf-8"))
        content = data["choices"][0]["message"]["content"]
        if not isinstance(content, str) or len(content) > 4000: raise ValueError("Invalid AI response")
        return {"provider": "openai_compatible", "metadata": cleaned, "explanation": content}
    except Exception:
        return {"provider": "deterministic_fallback", "metadata": cleaned, "explanation": fallback_explanation(cleaned)}


def explain_assessment(assessment: dict[str, object]) -> dict[str, object]:
    return explain_sanitized(sanitize_metadata(assessment))
