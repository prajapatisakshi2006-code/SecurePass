"""Create a text assessment report without including password material."""


def render_report(assessment: dict[str, object]) -> str:
    breach = assessment.get("breach", {})
    patterns = assessment.get("patterns", [])
    lines = ["# SecurePass Intelligence Security Assessment", "",
             "> Estimates are contextual and do not guarantee security.", "",
             "## Summary", f"- Strength estimate: {assessment.get('strength_label', 'unknown')} ({assessment.get('strength_score', 'unknown')} / 4)",
             f"- Password length: {assessment.get('length', 'unknown')} characters",
             f"- Breach status: {breach.get('status', 'unknown') if isinstance(breach, dict) else 'unknown'}",
             f"- Reported breach occurrences: {breach.get('occurrences', 'not available') if isinstance(breach, dict) else 'not available'}",
             f"- Scorer: {assessment.get('scorer', 'unknown')}", "",
             f"- Dictionary match: {'yes' if assessment.get('dictionary_match') else 'no'}",
             f"- Character groups observed: {', '.join(k for k, v in assessment.get('character_types', {}).items() if v) or 'none'}",
             "## Entropy estimate", f"- Theoretical: {assessment.get('entropy', {}).get('theoretical_entropy_bits', 'unknown')} bits",
             f"- Category: {assessment.get('entropy', {}).get('category', 'unknown')}",
             "- Theoretical entropy assumes independent, uniformly random characters; human patterns lower effective unpredictability.", "",
             "## Findings"]
    if patterns:
        lines.extend(f"- {item['id']}: {item['explanation']}" for item in patterns)
    else: lines.append("- No local patterns detected by the configured checks.")
    if assessment.get("zxcvbn_patterns"):
        lines.append("- zxcvbn pattern classes: " + ", ".join(str(x) for x in assessment["zxcvbn_patterns"]))
    lines.extend(["", "## Recommendations"])
    lines.extend(f"- {item}" for item in assessment.get("recommendations", []))
    lines.extend(["", "## Limitations", str(assessment.get("limitations", "Estimates vary by attacker resources, hashing, and rate limiting.")),
                  "Absence from a breach corpus does not prove a password has never been exposed.",
                  "NIST: https://pages.nist.gov/800-63-4/sp800-63b.html",
                  "OWASP Authentication: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
                  "OWASP Password Storage: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html"])
    return "\n".join(lines)
