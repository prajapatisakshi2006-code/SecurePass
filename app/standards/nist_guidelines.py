"""Selected NIST SP 800-63B-4 guidance references."""

REFERENCE = {"name": "NIST SP 800-63B-4 Digital Identity Guidelines", "url": "https://pages.nist.gov/800-63-4/sp800-63b.html"}
GUIDANCE = [
    {"topic": "Length", "guidance": "Require at least 15 characters for single-factor passwords; allow at least 64 characters as a maximum. MFA context has specific minimum allowances.", "reference": REFERENCE},
    {"topic": "Blocklists", "guidance": "Compare new passwords against commonly used, expected, or compromised values and explain rejections.", "reference": REFERENCE},
    {"topic": "Composition", "guidance": "Do not impose arbitrary character-composition rules; use length and blocklist screening.", "reference": REFERENCE},
    {"topic": "Rate limiting", "guidance": "Verifiers need effective throttling of failed authentication attempts.", "reference": REFERENCE},
    {"topic": "Password managers", "guidance": "Allow password managers and autofill; avoid unnecessarily restrictive maximum lengths.", "reference": REFERENCE},
    {"topic": "Changes", "guidance": "Require password changes when there is evidence of compromise; avoid routine periodic changes without cause.", "reference": REFERENCE},
]
