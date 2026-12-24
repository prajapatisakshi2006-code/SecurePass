"""Reusable aggregate metrics for authorized/synthetic assessment metadata."""

import numpy as np
import pandas as pd


def summarize(frame: pd.DataFrame) -> dict[str, object]:
    if frame.empty: return {"records": 0, "mean_score": 0.0, "mean_length": 0.0, "breach_exposure_rate": None, "weakness_frequency": {}}
    vulnerabilities: dict[str, int] = {}
    if "vulnerabilities" in frame:
        for cell in frame["vulnerabilities"].fillna("").astype(str):
            for vuln in {v.strip() for v in cell.split(";") if v.strip()}:
                vulnerabilities[vuln] = vulnerabilities.get(vuln, 0) + 1
    exposed = None
    if "breach_exposed" in frame:
        values = frame["breach_exposed"].map(lambda v: str(v).strip().casefold() in {"true", "1", "yes"})
        exposed = round(float(np.mean(values)) * 100, 1)
    entropy_dist = frame["entropy_category"].fillna("unknown").value_counts().to_dict() if "entropy_category" in frame else {}
    return {"records": int(len(frame)), "mean_score": round(float(frame["strength_score"].mean()), 2),
            "mean_length": round(float(frame["length"].mean()), 2),
            "score_distribution": {int(k): int(v) for k, v in frame["strength_score"].value_counts().sort_index().items()},
            "length_distribution": [int(v) for v in frame["length"].tolist()],
            "weakness_frequency": vulnerabilities, "entropy_distribution": {str(k): int(v) for k, v in entropy_dist.items()},
            "breach_exposure_rate_percent": exposed}


def compare_assessments(before: dict[str, object], after: dict[str, object]) -> dict[str, object]:
    return {"score_change": int(after.get("strength_score", 0)) - int(before.get("strength_score", 0)),
            "length_change": int(after.get("length", 0)) - int(before.get("length", 0)),
            "before_score": before.get("strength_score"), "after_score": after.get("strength_score")}
