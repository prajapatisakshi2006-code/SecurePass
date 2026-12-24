"""Map findings to educational mitigations and authoritative references."""

from app.standards.nist_guidelines import GUIDANCE as NIST
from app.standards.owasp_guidelines import AUTH, STORAGE

MAPPINGS = [
    {"finding": "Common or dictionary password", "mitigation": "Reject commonly used or compromised passwords and explain why.", "reference": NIST[1]["reference"]},
    {"finding": "Short password", "mitigation": "Favor adequate length, allow passphrases, and support password managers.", "reference": NIST[0]["reference"]},
    {"finding": "Password is stored in plaintext", "mitigation": "Do not store it; if building a verifier, use a suitable salted adaptive password hash such as Argon2id.", "reference": STORAGE},
    {"finding": "Online guessing exposure", "mitigation": "Rate-limit authentication attempts and use layered authentication controls.", "reference": AUTH},
]


def standards_dashboard() -> list[dict[str, object]]:
    return MAPPINGS + [{"finding": item["topic"], "mitigation": item["guidance"], "reference": item["reference"]} for item in NIST]
