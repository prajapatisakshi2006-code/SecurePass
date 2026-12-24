"""Character-pool entropy estimate with explicit randomness caveats."""

import math


def analyze_entropy(password: str) -> dict[str, object]:
    pool = 0
    if any(c.islower() for c in password): pool += 26
    if any(c.isupper() for c in password): pool += 26
    if any(c.isdigit() for c in password): pool += 10
    if any(not c.isalnum() for c in password): pool += 33
    bits = len(password) * math.log2(pool) if password and pool else 0.0
    category = "low" if bits < 40 else "moderate" if bits < 70 else "high" if bits < 100 else "very_high"
    return {
        "length": len(password), "character_pool_estimate": pool,
        "method": "Approximate ASCII character-pool estimate; Unicode code points and human selection bias are not modeled.",
        "theoretical_entropy_bits": round(bits, 1), "category": category,
        "explanation": "This assumes every character was selected independently and uniformly. Human choices, words, dates, and patterns can make effective unpredictability much lower; use pattern and zxcvbn findings alongside this estimate.",
    }
