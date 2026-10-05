"""Tests for the synthetic data generator.

1. A clean dataset must follow every rule (otherwise our "errors" would be mixed with accidental ones).
2. Injected errors must match the configured rates and be listed in the answer key.
3. The same seed must always give the same dataset (reproducible evaluation).
"""
import re
from datetime import date

from data_generator import reference as ref
from data_generator.generate import generate, main

AS_OF = date(2026, 9, 27)
SITE_ID = re.compile(r"^BH-(CAP|MUH|NOR|SOU)-\d{4}$")


def test_clean_dataset_follows_all_rules():
    ds = generate(num_sites=500, seed=1, as_of=AS_OF, with_errors=False)
    site_ids = {s["site_id"] for s in ds.sites}
    sector_ids = {s["sector_id"] for s in ds.sectors}
    controllers = {c["controller_id"]: c["controller_type"] for c in ds.controllers}
    min_lat, max_lat, min_lon, max_lon = ref.BAHRAIN_BOX

    assert len(ds.sites) == 500 and not ds.ground_truth
    for site in ds.sites:
        assert SITE_ID.match(site["site_id"])
        assert all(site[f] != "" for f in ("site_name", "region", "site_type", "latitude", "longitude"))
        assert min_lat <= site["latitude"] <= max_lat and min_lon <= site["longitude"] <= max_lon
        linked = sum(1 for s in ds.sectors if s["site_id"] == site["site_id"])
        assert linked == site["num_sectors"]
    assert len(site_ids) == len(ds.sites)                          # no duplicate IDs
    assert all(s["site_id"] in site_ids for s in ds.sectors)       # no orphan sectors
    for cell in ds.cells:
        assert cell["sector_id"] in sector_ids                     # no orphan cells
        assert cell["band"] in ref.BANDS[cell["technology"]]
        needed = ref.CONTROLLER_FOR_TECH[cell["technology"]]
        if needed:
            assert controllers[cell["controller_id"]] == needed
        else:
            assert cell["controller_id"] == ""


def test_injected_errors_match_rates_and_answer_key():
    ds = generate(num_sites=1000, seed=7, as_of=AS_OF)
    n_cells_before = len(ds.cells)  # cells are never added, only modified
    counts = {}
    for row in ds.ground_truth:
        counts[row["error_type"]] = counts.get(row["error_type"], 0) + 1

    for error_type, rate in ref.ERROR_RATES.items():
        total = n_cells_before if error_type in ("E3_invalid_value", "E4_tech_controller", "E6_orphan_cell") else 1000
        assert counts.get(error_type, 0) == round(rate * total), error_type

    # Every answer-key entry points to a record that exists in the dataset
    ids = {"site": {s["site_id"] for s in ds.sites}, "cell": {c["cell_id"] for c in ds.cells}}
    for row in ds.ground_truth:
        assert row["record_id"] in ids[row["table"]]

    # No record carries two injected errors
    keys = [(row["table"], row["record_id"]) for row in ds.ground_truth]
    assert len(keys) == len(set(keys))


def test_printed_summary_lists_every_error_type(tmp_path, monkeypatch, capsys):
    """The breakdown printed after generating must add up to the total (it once left out E11-E14)."""
    monkeypatch.setattr("sys.argv", ["generate", "--sites", "300", "--seed", "42", "--as-of", "2026-09-27",
                                     "--out", str(tmp_path)])
    main()
    lines = capsys.readouterr().out.splitlines()
    total = int(next(line for line in lines if "injected errors" in line).split()[2].replace(",", ""))
    listed = {line.split()[0]: int(line.split()[1]) for line in lines if re.match(r"^\s+E\d+_", line)}
    assert sum(listed.values()) == total
    assert {"E11_missing_access", "E12_missing_landlord"} <= set(listed)


def test_same_seed_gives_same_dataset():
    first = generate(num_sites=200, seed=42, as_of=AS_OF)
    second = generate(num_sites=200, seed=42, as_of=AS_OF)
    assert first.sites == second.sites
    assert first.cells == second.cells
    assert first.ground_truth == second.ground_truth
