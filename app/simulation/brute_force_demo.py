"""Safe search-space arithmetic only; does not enumerate or attempt guesses."""

import math


def search_space(length: int, alphabet_size: int, guesses_per_second: float = 1e10) -> dict[str, object]:
    if not 1 <= length <= 256 or not 1 <= alphabet_size <= 256 or guesses_per_second <= 0:
        raise ValueError("Length, alphabet size, and guess rate must be positive and within safe bounds.")
    log10_space = length * math.log10(alphabet_size)
    seconds_log10 = log10_space - math.log10(guesses_per_second) - math.log10(2)
    return {"length": length, "alphabet_size": alphabet_size, "search_space_log10": round(log10_space, 2),
            "estimated_average_seconds_log10": round(seconds_log10, 2), "assumption": "Uniformly random secret, exhaustive offline guessing, and a hypothetical rate. Real attacks depend heavily on hashing and attacker resources."}
