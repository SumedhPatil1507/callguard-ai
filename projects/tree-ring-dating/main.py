"""Build and validate the tree-ring dating competition submission."""

from __future__ import annotations

import argparse
import csv
import math
import time
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

from src.calibrate import calibrate_temperatures
from src.chronology import build_chronologies
from src.dating import date_segment
from src.detrend import detrend_series


TEMPERATURES = (0.5, 1.0, 2.0, 4.0, 8.0)
N_YEARS = 421


def validate_submission(path: Path, test_segments: pd.DataFrame) -> None:
    """Re-read a submission and verify identifiers and probability fields."""
    if list(test_segments.columns).count("segment_id") != 1:
        raise ValueError("test_segments.csv must contain a segment_id column")
    expected_ids = [str(value) for value in test_segments["segment_id"]]
    if len(set(expected_ids)) != len(expected_ids):
        raise ValueError("test_segments.csv contains duplicate segment_id values")

    with path.open("r", encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != ["segment_id", "probabilities"]:
            raise ValueError("submission.csv must have exactly segment_id,probabilities columns")
        rows = list(reader)

    submitted_ids = [row["segment_id"] for row in rows]
    counts = Counter(submitted_ids)
    duplicates = [segment_id for segment_id, count in counts.items() if count != 1]
    if duplicates:
        raise ValueError(f"Submission has duplicate segment IDs: {duplicates[:5]}")
    if set(submitted_ids) != set(expected_ids) or len(submitted_ids) != len(expected_ids):
        missing = sorted(set(expected_ids) - set(submitted_ids))
        extra = sorted(set(submitted_ids) - set(expected_ids))
        raise ValueError(f"Submission ID mismatch; missing={missing[:5]}, extra={extra[:5]}")

    for row in rows:
        items = row["probabilities"].split()
        if len(items) != N_YEARS:
            raise ValueError(
                f"{row['segment_id']} has {len(items)} probabilities; expected {N_YEARS}"
            )
        try:
            values = np.asarray([float(item) for item in items], dtype=float)
        except ValueError as exc:
            raise ValueError(f"{row['segment_id']} has a non-numeric probability") from exc
        if np.any(~np.isfinite(values)) or np.any(values < 0):
            raise ValueError(f"{row['segment_id']} has non-finite or negative probabilities")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=None,
                        help="directory containing train_sites.csv, train_series.csv, and test_segments.csv")
    parser.add_argument("--output", type=Path, default=Path("submission.csv"),
                        help="submission file path (default: submission.csv)")
    parser.add_argument("--calibration-samples", type=int, default=500,
                        help="number of synthetic windows for temperature calibration (default: 500)")
    parser.add_argument("--seed", type=int, default=42,
                        help="random seed for synthetic calibration windows")
    args = parser.parse_args()

    started = time.perf_counter()
    data_dir = args.data_dir
    if data_dir is None:
        data_dir = Path("data") if Path("data").is_dir() else Path("dataset/public")
    if args.calibration_samples < 1:
        parser.error("--calibration-samples must be at least 1")
    required_files = ("train_sites.csv", "train_series.csv", "test_segments.csv")
    missing = [name for name in required_files if not (data_dir / name).is_file()]
    if missing:
        parser.error(f"missing {', '.join(missing)} in data directory {data_dir}")

    train_sites = pd.read_csv(data_dir / "train_sites.csv")
    train_series = pd.read_csv(data_dir / "train_series.csv")
    test_segments = pd.read_csv(data_dir / "test_segments.csv")
    if "segment_id" not in test_segments.columns:
        raise ValueError("test_segments.csv is missing segment_id")

    print(f"Calibrating temperature using {args.calibration_samples} synthetic windows...")
    temperature_scores = calibrate_temperatures(
        train_series,
        train_sites,
        temperatures=TEMPERATURES,
        n_samples=args.calibration_samples,
        seed=args.seed,
        detrend_fn=detrend_series,
    )
    best_temperature = min(temperature_scores, key=temperature_scores.get)
    best_score = temperature_scores[best_temperature]
    baseline = math.log(N_YEARS)
    print(f"Best temperature: {best_temperature:g} (synthetic score {best_score:.6f})")
    print(f"Uniform baseline: {baseline:.6f}; leaderboard reference: 4.067")

    chronologies = build_chronologies(train_sites, train_series, detrend_series)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["segment_id", "probabilities"])
        for row in test_segments.itertuples(index=False):
            probabilities = date_segment(row, chronologies, temperature=best_temperature)
            if (probabilities.shape != (N_YEARS,)
                    or np.any(~np.isfinite(probabilities))
                    or np.any(probabilities < 0)):
                raise ValueError(f"Invalid probabilities generated for {row.segment_id}")
            serialized = " ".join(f"{value:.17g}" for value in probabilities)
            writer.writerow([row.segment_id, serialized])

    validate_submission(args.output, test_segments)
    print(f"Validated {len(test_segments)} rows in {args.output}.")
    print(f"Total runtime: {time.perf_counter() - started:.1f} seconds")


if __name__ == "__main__":
    main()
