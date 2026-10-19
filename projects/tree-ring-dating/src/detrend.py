"""Simple ring-width detrending helpers."""

from __future__ import annotations

from operator import index

import numpy as np


def detrend_series(widths: np.ndarray, window: int = 21) -> np.ndarray:
    """Convert raw ring widths to a standardized ring-width index (RWI).

    Each width is divided by its centered rolling median. Near the beginning
    and end of the input, the rolling window shrinks to the available values.
    This is a simplified version of the detrending step used in
    dendrochronology, replacing a spline or negative-exponential curve fit
    with a local median trend. It operates only on ``widths``; applying it to
    a full training series or an individual 50-width test segment therefore
    uses no information from any other series.

    For an even ``window``, the centered window contains one extra value on
    the right. The rolling median is floored at a small positive epsilon so
    zero-width runs cannot cause division by zero.
    """
    try:
        window = index(window)
    except TypeError as exc:
        raise TypeError("window must be an integer") from exc
    if window < 1:
        raise ValueError("window must be at least 1")

    values = np.asarray(widths, dtype=float)
    if values.ndim != 1:
        raise ValueError("widths must be a one-dimensional array")
    if values.size == 0:
        return values.copy()

    # A local median can be zero when all nearby rings are unmeasurable.
    # Use a scale-aware but tightly bounded floor to keep division finite.
    scale = float(np.max(np.abs(values)))
    epsilon = max(np.finfo(float).eps, scale * 1e-12)
    left = (window - 1) // 2
    right = window // 2
    trend = np.empty(values.size, dtype=float)
    for i in range(values.size):
        start = max(0, i - left)
        stop = min(values.size, i + right + 1)
        trend[i] = max(float(np.median(values[start:stop])), epsilon)

    return values / trend
