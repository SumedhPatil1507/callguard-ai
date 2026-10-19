"""Build species-wide and regional master chronologies from ring series."""

from __future__ import annotations

from collections import defaultdict
from typing import Callable

import numpy as np
import pandas as pd


def build_chronologies(
    train_sites_df: pd.DataFrame,
    train_series_df: pd.DataFrame,
    detrend_fn: Callable[[np.ndarray], np.ndarray],
) -> dict:
    """Build robust year-indexed RWI chronologies from training series.

    The returned dictionary contains one species-wide :class:`pandas.Series`
    under each species code. For geographically broad species (at least a
    five-degree span in latitude or longitude), it also contains regional
    entries keyed by ``(species_code, (latitude_bucket, longitude_bucket))``.
    Buckets round coordinates to the nearest five degrees. If a bucket has
    fewer than three distinct sites, its regional key points to the
    species-wide chronology as a fallback.

    Each ring series is detrended independently. Within each chronology, the
    value for a calendar year is the median RWI among contributing series.
    The function does not use or pool any test data.
    """
    required_sites = {"site_id", "species", "latitude", "longitude"}
    required_series = {"site_id", "first_year", "n_rings", "widths_mm"}
    missing_sites = required_sites - set(train_sites_df.columns)
    missing_series = required_series - set(train_series_df.columns)
    if missing_sites or missing_series:
        details = []
        if missing_sites:
            details.append(f"train_sites_df missing columns: {sorted(missing_sites)}")
        if missing_series:
            details.append(f"train_series_df missing columns: {sorted(missing_series)}")
        raise ValueError("; ".join(details))

    site_info = train_sites_df.set_index("site_id").to_dict("index")
    # These maps hold year -> individual series values; taking the median at
    # the end gives each available core one vote for that year.
    species_values: dict[str, dict[int, list[float]]] = defaultdict(lambda: defaultdict(list))
    region_values: dict[tuple, dict[int, list[float]]] = defaultdict(lambda: defaultdict(list))
    species_sites: dict[str, set] = defaultdict(set)
    region_sites: dict[tuple, set] = defaultdict(set)
    species_coords: dict[str, list[tuple[float, float]]] = defaultdict(list)

    for row in train_series_df.itertuples(index=False):
        site_id = getattr(row, "site_id")
        if site_id not in site_info:
            raise ValueError(f"Training series refers to unknown site_id {site_id!r}")
        site = site_info[site_id]
        species = site["species"]
        latitude, longitude = float(site["latitude"]), float(site["longitude"])
        region = (int(5 * np.floor(latitude / 5 + 0.5)),
                  int(5 * np.floor(longitude / 5 + 0.5)))
        region_key = (species, region)
        widths = np.asarray([float(x) for x in str(getattr(row, "widths_mm")).split()], dtype=float)
        n_rings = int(getattr(row, "n_rings"))
        if widths.ndim != 1 or widths.size != n_rings or n_rings < 1:
            raise ValueError(f"Invalid widths_mm/n_rings for site_id {site_id!r}")
        rwi = np.asarray(detrend_fn(widths), dtype=float)
        if rwi.ndim != 1 or rwi.size != n_rings:
            raise ValueError("detrend_fn must return one RWI value per input ring")

        first_year = int(getattr(row, "first_year"))
        for year, value in enumerate(rwi, start=first_year):
            if np.isfinite(value):
                species_values[species][year].append(float(value))
                region_values[region_key][year].append(float(value))
        species_sites[species].add(site_id)
        region_sites[region_key].add(site_id)
        species_coords[species].append((latitude, longitude))

    def as_series(year_values: dict[int, list[float]]) -> pd.Series:
        years = sorted(year_values)
        values = [float(np.median(year_values[year])) for year in years]
        return pd.Series(values, index=pd.Index(years, name="year"), dtype=float)

    chronologies: dict = {}
    species_chronologies = {
        species: as_series(year_values)
        for species, year_values in species_values.items()
    }
    chronologies.update(species_chronologies)

    for species, coords in species_coords.items():
        latitudes = [coord[0] for coord in coords]
        longitudes = [coord[1] for coord in coords]
        geographically_broad = (
            max(latitudes) - min(latitudes) >= 5
            or max(longitudes) - min(longitudes) >= 5
        )
        if not geographically_broad:
            continue
        for region_key, year_values in region_values.items():
            if region_key[0] != species:
                continue
            if len(region_sites[region_key]) < 3:
                chronologies[region_key] = species_chronologies[species]
            else:
                chronologies[region_key] = as_series(year_values)

    print(f"Built {len(chronologies)} chronologies ({len(species_chronologies)} species-wide).")
    for key, chronology in chronologies.items():
        label = key if isinstance(key, str) else f"{key[0]} region {key[1]}"
        if chronology.empty:
            coverage = "no finite values"
        else:
            coverage = f"{chronology.index.min()}–{chronology.index.max()} ({len(chronology)} years)"
        print(f"  {label}: {coverage}")
    return chronologies
