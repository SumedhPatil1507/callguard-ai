"""Cross-date ring-width segments against precomputed master chronologies."""

from __future__ import annotations

import math
from typing import Any

import numpy as np
import pandas as pd

try:  # Support both ``import src.dating`` and ``import dating`` from src/.
    from .detrend import detrend_series
except ImportError:  # pragma: no cover - exercised by direct script-style imports
    from detrend import detrend_series


def score_candidate_years(
    segment_rwi: np.ndarray,
    chronology: pd.Series,
    candidate_years: range,
) -> dict[int, float]:
    """Score candidate end years by correlation and its dendrochronology t.

    A candidate year is scored only when the chronology contains all 50 years
    from ``year - 49`` through ``year``. Incomplete windows and constant or
    non-finite data receive ``-inf``. Perfect correlations map to signed
    infinity, the limiting value of the t statistic.
    """
    segment = np.asarray(segment_rwi, dtype=float)
    if segment.ndim != 1 or segment.size != 50:
        raise ValueError("segment_rwi must contain exactly 50 values")
    if not isinstance(chronology, pd.Series):
        raise TypeError("chronology must be a pandas Series indexed by calendar year")

    values_by_year = chronology.copy()
    try:
        values_by_year.index = values_by_year.index.astype(int)
    except (TypeError, ValueError) as exc:
        raise ValueError("chronology index must contain integer calendar years") from exc

    scores: dict[int, float] = {}
    n = 50
    segment_centered = segment - np.mean(segment)
    segment_norm = float(np.linalg.norm(segment_centered))
    for year in candidate_years:
        year = int(year)
        window_years = range(year - 49, year + 1)
        window = values_by_year.reindex(window_years).to_numpy(dtype=float)
        if window.size != n or not np.all(np.isfinite(window)) or not np.all(np.isfinite(segment)):
            scores[year] = -math.inf
            continue
        window_centered = window - np.mean(window)
        window_norm = float(np.linalg.norm(window_centered))
        denominator = segment_norm * window_norm
        if denominator == 0 or not math.isfinite(denominator):
            scores[year] = -math.inf
            continue
        r = float(np.dot(segment_centered, window_centered) / denominator)
        r = min(1.0, max(-1.0, r))
        if abs(r) == 1.0:
            scores[year] = math.copysign(math.inf, r)
        else:
            scores[year] = r * math.sqrt((n - 2) / (1.0 - r * r))
    return scores


def _get(row: Any, name: str) -> Any:
    """Read a field from a pandas row, mapping, or attribute object."""
    if isinstance(row, pd.Series):
        return row[name]
    if isinstance(row, dict):
        return row[name]
    return getattr(row, name)


def _read_widths(value: Any) -> np.ndarray:
    if isinstance(value, str):
        try:
            return np.asarray([float(item) for item in value.split()], dtype=float)
        except ValueError as exc:
            raise ValueError("widths_mm must contain numeric ring widths") from exc
    return np.asarray(value, dtype=float)


def date_segment(
    segment_row: Any,
    chronologies: dict,
    temperature: float = 1.0,
) -> np.ndarray:
    """Return probabilities for end years 1600 through 2020 for one segment.

    ``segment_row`` must provide ``species``, ``latitude``, ``longitude`` and
    ``widths_mm``. A matching five-degree regional chronology is preferred;
    otherwise the species-wide chronology is used. Regional keys follow
    :func:`src.chronology.build_chronologies`: ``(species, (lat_bucket,
    lon_bucket))``. The row is detrended and scored independently, without
    accessing any other test segment.
    """
    if not math.isfinite(temperature) or temperature <= 0:
        raise ValueError("temperature must be a finite positive number")

    species = _get(segment_row, "species")
    latitude = float(_get(segment_row, "latitude"))
    longitude = float(_get(segment_row, "longitude"))
    raw_widths = _read_widths(_get(segment_row, "widths_mm"))
    if raw_widths.ndim != 1 or raw_widths.size != 50:
        raise ValueError("segment_row widths_mm must contain exactly 50 values")

    chronology = None
    lat_bucket = int(5 * np.floor(latitude / 5 + 0.5))
    lon_bucket = int(5 * np.floor(longitude / 5 + 0.5))
    regional_key = (species, (lat_bucket, lon_bucket))
    if regional_key in chronologies:
        chronology = chronologies[regional_key]
    elif species in chronologies:
        chronology = chronologies[species]
    if chronology is None:
        raise KeyError(f"No species-wide or regional chronology for species {species!r}")

    segment_rwi = detrend_series(raw_widths)
    years = range(1600, 2021)
    scores = score_candidate_years(segment_rwi, chronology, years)
    t_values = np.asarray([scores[year] for year in years], dtype=float)
    probabilities = np.zeros(t_values.size, dtype=float)

    positive_infinity = np.isposinf(t_values)
    if np.any(positive_infinity):
        probabilities[positive_infinity] = 1.0 / int(positive_infinity.sum())
        return probabilities
    finite = np.isfinite(t_values)
    if not np.any(finite):
        # No chronology window was usable; keep the output valid and neutral.
        return np.full(t_values.size, 1.0 / t_values.size, dtype=float)

    scaled = t_values[finite] / temperature
    scaled -= np.max(scaled)
    weights = np.exp(scaled)
    probabilities[finite] = weights / weights.sum()
    return probabilities
