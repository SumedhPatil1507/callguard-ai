"""Print a compact exploratory summary of the public tree-ring data.

Run from the repository root with:
    python notebooks/eda.py [data-directory]

The default data directory is ``data``. If it is absent, ``dataset/public``
is used when present.
"""
from __future__ import annotations

import argparse
import csv
import math
from collections import Counter
from pathlib import Path
from statistics import mean, median


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def parse_widths(value: str, source: str) -> list[float]:
    try:
        widths = [float(item) for item in value.split()]
    except ValueError as exc:
        raise ValueError(f"Invalid ring width in {source}: {value!r}") from exc
    if not widths or any(not math.isfinite(width) or width < 0 for width in widths):
        raise ValueError(f"Expected finite, non-negative ring widths in {source}")
    return widths


def angular_distance_degrees(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance expressed as a central angle in degrees."""
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    delta_phi = phi2 - phi1
    delta_lon = math.radians(lon2 - lon1)
    haversine = (math.sin(delta_phi / 2) ** 2
                 + math.cos(phi1) * math.cos(phi2) * math.sin(delta_lon / 2) ** 2)
    return math.degrees(2 * math.asin(min(1.0, math.sqrt(haversine))))


def summarize(data_dir: Path, nearby_degrees: float = 5.0) -> None:
    sites = read_csv(data_dir / "train_sites.csv")
    series = read_csv(data_dir / "train_series.csv")
    tests = read_csv(data_dir / "test_segments.csv")

    site_by_id = {row["site_id"]: row for row in sites}
    years_by_species: dict[str, list[int]] = {}
    all_years: list[int] = []
    ring_counts: list[int] = []
    zero_rings = total_rings = 0
    for row in series:
        site_id = row["site_id"]
        if site_id not in site_by_id:
            raise ValueError(f"Series {row.get('series_id')} refers to unknown site {site_id}")
        first_year = int(row["first_year"])
        n_rings = int(row["n_rings"])
        if n_rings < 1:
            raise ValueError(f"Series {row.get('series_id')} has invalid n_rings={n_rings}")
        widths = parse_widths(row["widths_mm"], f"series {row.get('series_id')}")
        if len(widths) != n_rings:
            raise ValueError(
                f"Series {row.get('series_id')} lists {len(widths)} widths, but n_rings={n_rings}"
            )
        last_year = first_year + n_rings - 1
        species = site_by_id[site_id]["species"]
        years_by_species.setdefault(species, []).extend((first_year, last_year))
        all_years.extend((first_year, last_year))
        ring_counts.append(n_rings)
        zero_rings += sum(width == 0 for width in widths)
        total_rings += len(widths)

    train_species = {row["species"] for row in sites}
    test_species = {row["species"] for row in tests}
    missing_species = sorted(test_species - train_species)

    # Collapse test items with identical species and rounded coordinates so the
    # site-combination count is distinct from the segment count.
    test_locations = {
        (row["species"], float(row["latitude"]), float(row["longitude"]))
        for row in tests
    }
    train_locations: dict[str, list[tuple[float, float]]] = {}
    for row in sites:
        train_locations.setdefault(row["species"], []).append(
            (float(row["latitude"]), float(row["longitude"]))
        )
    nearby_locations = 0
    for species, lat, lon in test_locations:
        if any(angular_distance_degrees(lat, lon, train_lat, train_lon) <= nearby_degrees
               for train_lat, train_lon in train_locations.get(species, [])):
            nearby_locations += 1

    # Count segment rows too, since repeated coordinates may represent several
    # independently scored test items.
    nearby_segments = 0
    for row in tests:
        lat, lon = float(row["latitude"]), float(row["longitude"])
        if any(angular_distance_degrees(lat, lon, train_lat, train_lon) <= nearby_degrees
               for train_lat, train_lon in train_locations.get(row["species"], [])):
            nearby_segments += 1

    print(f"Data directory: {data_dir}")
    print("\n1) Training year coverage")
    print(f"  Overall: {min(all_years)}–{max(all_years)}" if all_years else "  No training years found")
    for species in sorted(years_by_species):
        years = years_by_species[species]
        print(f"  {species}: {min(years)}–{max(years)}")

    print("\n2) Species coverage")
    print(f"  Unique species in train: {len(train_species)} ({', '.join(sorted(train_species))})")
    print(f"  Unique species in test:  {len(test_species)} ({', '.join(sorted(test_species))})")
    print(f"  Every test species appears in train: {'yes' if not missing_species else 'no'}")
    if missing_species:
        print(f"  Test-only species: {', '.join(missing_species)}")

    print("\n3) Training n_rings per series")
    if ring_counts:
        ordered = sorted(ring_counts)
        print(f"  Series: {len(ordered)}; min={ordered[0]}, median={median(ordered):g}, "
              f"mean={mean(ordered):.1f}, max={ordered[-1]}")
        print(f"  Quartiles by rank: Q1={ordered[(len(ordered)-1)//4]}, "
              f"Q3={ordered[3*(len(ordered)-1)//4]}")
        bins = Counter(f"{(count // 50) * 50}–{(count // 50) * 50 + 49}"
                       for count in ordered)
        print(f"  Counts in 50-ring bins: {dict(bins)}")
    else:
        print("  No training series found")

    print(f"\n4) Test locations with same-species training sites within {nearby_degrees:g}°")
    print(f"  Distinct species+latitude+longitude combinations: {nearby_locations}/{len(test_locations)}")
    print(f"  Test segments: {nearby_segments}/{len(tests)}")
    print("  Distance is great-circle central angle; species must match.")

    print("\n5) Zero-width rings")
    fraction = zero_rings / total_rings if total_rings else 0.0
    print(f"  Training series: {zero_rings:,}/{total_rings:,} rings ({fraction:.2%})")
    test_widths = [width for row in tests
                   for width in parse_widths(row["widths_mm"], f"segment {row.get('segment_id')}")]
    test_zeros = sum(width == 0 for width in test_widths)
    test_fraction = test_zeros / len(test_widths) if test_widths else 0.0
    print(f"  Test segments: {test_zeros:,}/{len(test_widths):,} rings ({test_fraction:.2%})")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data_dir", nargs="?", type=Path,
                        help="directory containing the three CSV files (default: data, or dataset/public)")
    parser.add_argument("--nearby-degrees", type=float, default=5.0,
                        help="same-species great-circle radius in degrees (default: 5)")
    args = parser.parse_args()
    if args.nearby_degrees <= 0:
        parser.error("--nearby-degrees must be positive")
    if args.data_dir is not None:
        data_dir = args.data_dir
    elif Path("data").is_dir():
        data_dir = Path("data")
    else:
        data_dir = Path("dataset/public")
    if not data_dir.is_dir():
        parser.error(f"data directory does not exist: {data_dir}")
    summarize(data_dir, args.nearby_degrees)


if __name__ == "__main__":
    main()
