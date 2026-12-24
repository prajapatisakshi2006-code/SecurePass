"""Presentation labels for the zxcvbn 0-4 score; no independent guarantee."""

LABELS = {0: "very weak", 1: "weak", 2: "fair", 3: "strong", 4: "very strong"}


def score_label(score: int) -> str:
    return LABELS.get(score, "unknown")
