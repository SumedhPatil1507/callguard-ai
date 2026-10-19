"""Leakage-safe synthetic calibration for tree-ring dating temperatures."""

from __future__ import annotations

import io
from contextlib import redirect_stdout
from collections.abc import Iterable, Sequence
from typing import Callable

import numpy as np
import pandas as pd

try:
    from .chronology import build_chronologies
    from .dating import date_segment
    from .detrend import detrend_series
except ImportError:  # pragma: no cover - supports imports with src/ on sys.path
    from chronology import build_chronologies
    from dating import date_segment
    from detrend import detrend_series


def _parse_widths(value: object) -> np.ndarray:
    if isinstance(value, str):
        try:
            return np.asarray([float(item) for item in value.split()], dtype=float)
        except ValueError as exc:
            raise ValueError("widths_mm must contain numeric values") from exc
    return np.asarray(value, dtype=float)


def make_synthetic_test_set(
    train_series_df: pd.DataFrame,
    train_sites_df: pd.DataFrame,
    n_samples: int = 500,
    seed: int = 42,
) -> list[dict]:
    """Sample dated 50-ring windows from training series for calibration.

    Each result has the test-like fields ``segment_id``, ``species``,
    ``latitude``, ``longitude`` and ``widths_mm``, plus ``true_year``. Private
    ``_source_*`` fields identify the held-out source; calibration uses them
    to remove the entire source site (and thus its source series) from that
    sample's chronology.

    Sampling is without replacement where possible and with replacement when
    fewer than ``n_samples`` eligible training series exist.
    """
    if n_samples < 0:
        raise ValueError("n_samples must be non-negative")
    required_series = {"series_id", "site_id", "first_year", "n_rings", "widths_mm"}
    required_sites = {"site_id", "species", "latitude", "longitude"}
    missing_series = required_series - set(train_series_df.columns)
    missing_sites = required_sites - set(train_sites_df.columns)
    if missing_series or missing_sites:
        raise ValueError(
            f"Missing columns: series={sorted(missing_series)}, sites={sorted(missing_sites)}"
        )

    sites = train_sites_df.set_index("site_id").to_dict("index")
    eligible = []
    parsed_widths: dict[object, np.ndarray] = {}
    for row in train_series_df.to_dict("records"):
        widths = _parse_widths(row["widths_mm"])
        if widths.ndim != 1 or widths.size != int(row["n_rings"]):
            raise ValueError(f"Invalid widths_mm/n_rings for series {row['series_id']!r}")
        first_year = int(row["first_year"])
        # Choose a window whose known end year lies in the competition range.
        start_min = max(0, 1600 - first_year - 49)
        start_max = min(widths.size - 50, 2020 - first_year - 49)
        if start_min <= start_max:
            if row["site_id"] not in sites:
                raise ValueError(f"Series refers to unknown site_id {row['site_id']!r}")
            eligible.append(row)
            parsed_widths[row["series_id"]] = widths
    if n_samples and not eligible:
        raise ValueError("No training series contains at least 50 rings")

    rng = np.random.default_rng(seed)
    selected = rng.choice(len(eligible), size=n_samples, replace=len(eligible) < n_samples)
    samples: list[dict] = []
    for sample_number, selected_index in enumerate(selected):
        row = eligible[int(selected_index)]
        widths = parsed_widths[row["series_id"]]
        first_year = int(row["first_year"])
        start_min = max(0, 1600 - first_year - 49)
        start_max = min(widths.size - 50, 2020 - first_year - 49)
        start = int(rng.integers(start_min, start_max + 1))
        site_id = row["site_id"]
        site = sites[site_id]
        samples.append({
            "segment_id": f"synthetic_{sample_number:06d}",
            "species": site["species"],
            "latitude": float(site["latitude"]),
            "longitude": float(site["longitude"]),
            "widths_mm": widths[start:start + 50].copy(),
            "true_year": first_year + start + 49,
            "_source_site_id": site_id,
            "_source_series_id": row["series_id"],
        })
    return samples


def competition_score(probabilities: Sequence[Sequence[float]] | np.ndarray,
                      true_years: Sequence[int]) -> float:
    """Compute the competition mean negative log score exactly.

    Each row is normalized to sum to one. If a row sums to zero, its true-year
    probability is zero. The score then applies ``q = 0.999*p + 0.001/421``.
    """
    values = np.asarray(probabilities, dtype=float)
    years = np.asarray(true_years, dtype=int)
    if values.ndim != 2 or values.shape[1] != 421:
        raise ValueError("probabilities must have shape (n_samples, 421)")
    if years.ndim != 1 or years.size != values.shape[0]:
        raise ValueError("true_years must contain one year per probability row")
    if values.shape[0] == 0:
        raise ValueError("at least one sample is required to score")
    if np.any(~np.isfinite(values)) or np.any(values < 0):
        raise ValueError("probabilities must be finite and non-negative")
    if np.any((years < 1600) | (years > 2020)):
        raise ValueError("true years must be between 1600 and 2020")

    totals = values.sum(axis=1)
    normalized = np.divide(values, totals[:, None], out=np.zeros_like(values),
                           where=totals[:, None] > 0)
    row_indices = np.arange(values.shape[0])
    true_p = normalized[row_indices, years - 1600]
    q = 0.999 * true_p + 0.001 / 421
    return float(np.mean(-np.log(q)))


def calibrate_temperatures(
    train_series_df: pd.DataFrame,
    train_sites_df: pd.DataFrame,
    samples: Sequence[dict] | None = None,
    temperatures: Iterable[float] = (0.5, 1, 2, 4, 8),
    n_samples: int = 500,
    seed: int = 42,
    detrend_fn: Callable[[np.ndarray], np.ndarray] = detrend_series,
) -> dict[float, float]:
    """Evaluate temperatures using per-sample site-excluded chronologies.

    For every synthetic item, the chronology is rebuilt after removing its
    entire source site from both training tables. All requested temperatures
    are then scored on the same independently dated windows. The scores are
    printed and returned as a mapping from temperature to competition loss.
    """
    if samples is None:
        samples = make_synthetic_test_set(
            train_series_df, train_sites_df, n_samples=n_samples, seed=seed
        )
    samples = list(samples)
    if not samples:
        raise ValueError("samples must contain at least one synthetic segment")
    temperatures = tuple(float(value) for value in temperatures)
    if not temperatures or any(not np.isfinite(t) or t <= 0 for t in temperatures):
        raise ValueError("temperatures must be finite positive values")

    predictions_by_temperature = {
        temperature: np.empty((len(samples), 421), dtype=float)
        for temperature in temperatures
    }
    true_years = []
    chronology_cache: dict[object, dict] = {}
    for i, sample in enumerate(samples):
        source_site = sample.get("_source_site_id")
        if source_site is None:
            raise ValueError("Each calibration sample must include _source_site_id")
        if source_site not in chronology_cache:
            kept_sites = train_sites_df[train_sites_df["site_id"] != source_site]
            kept_series = train_series_df[train_series_df["site_id"] != source_site]
            # build_chronologies prints its summary for interactive use; suppress
            # those per-window details here so calibration prints only its scores.
            with redirect_stdout(io.StringIO()):
                chronology_cache[source_site] = build_chronologies(
                    kept_sites, kept_series, detrend_fn
                )
        chronology_map = chronology_cache[source_site]
        for temperature in temperatures:
            predictions_by_temperature[temperature][i] = date_segment(
                sample, chronology_map, temperature=temperature
            )
        true_years.append(int(sample["true_year"]))

    scores: dict[float, float] = {}
    for temperature in temperatures:
        score = competition_score(predictions_by_temperature[temperature], true_years)
        scores[temperature] = score
        print(f"temperature={temperature:g}: score={score:.6f}")
    return scores
