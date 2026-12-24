"""Plotly charts for synthetic assessment summaries."""

import plotly.express as px
import pandas as pd


def charts(frame: pd.DataFrame) -> dict[str, object]:
    result = {"strength": px.histogram(frame, x="strength_score", nbins=5, title="Strength score distribution"),
              "length": px.histogram(frame, x="length", title="Password length distribution")}
    if "entropy_category" in frame:
        result["entropy"] = px.histogram(frame, x="entropy_category", title="Entropy estimate categories")
    if "breach_exposed" in frame:
        result["breach"] = px.histogram(frame, x="breach_exposed", title="Breach exposure")
    if "vulnerabilities" in frame:
        rows = []
        for cell in frame["vulnerabilities"].fillna("").astype(str): rows.extend(v.strip() for v in cell.split(";") if v.strip())
        result["vulnerabilities"] = px.bar(pd.Series(rows).value_counts().rename_axis("finding").reset_index(name="count"), x="finding", y="count", title="Detected weaknesses")
    return result
