"""Validate and process explicit synthetic assessment datasets."""

from io import BytesIO
import pandas as pd

ALLOWED_COLUMNS = {"strength_score", "length", "entropy_category", "vulnerabilities", "breach_exposed"}
FORBIDDEN_NAMES = {"password", "plaintext", "secret", "credential", "hash", "email", "username"}


def load_assessment_csv(raw: bytes, max_bytes: int = 5_000_000) -> pd.DataFrame:
    if not raw or len(raw) > max_bytes: raise ValueError("CSV is empty or exceeds the upload size limit.")
    try: frame = pd.read_csv(BytesIO(raw), nrows=100_001)
    except Exception as exc: raise ValueError("CSV could not be parsed.") from exc
    if len(frame) > 100_000: raise ValueError("CSV exceeds the 100,000-row limit.")
    normalized = {str(c).strip().casefold(): c for c in frame.columns}
    if len(normalized) != len(frame.columns): raise ValueError("CSV has duplicate or ambiguous column names.")
    if any(any(term in col for term in FORBIDDEN_NAMES) for col in normalized):
        raise ValueError("CSV includes a prohibited sensitive column name.")
    if set(normalized) - ALLOWED_COLUMNS: raise ValueError("CSV has unsupported columns.")
    if not {"strength_score", "length"}.issubset(normalized):
        raise ValueError("CSV requires strength_score and length columns.")
    frame.columns = [str(c).strip().casefold() for c in frame.columns]
    frame["strength_score"] = pd.to_numeric(frame["strength_score"], errors="coerce")
    frame["length"] = pd.to_numeric(frame["length"], errors="coerce")
    if frame[["strength_score", "length"]].isna().any().any(): raise ValueError("Score and length must be numeric.")
    if not frame["strength_score"].between(0, 4).all() or not frame["length"].between(0, 1024).all():
        raise ValueError("Score must be 0-4 and length must be 0-1024.")
    return frame
