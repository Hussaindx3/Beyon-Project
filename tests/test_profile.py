"""Tests for the baseline profiler.

The generator's answer key tells us exactly which errors exist, so the profiler
must find exactly those (and nothing in a clean dataset).
"""
from datetime import date

from data_generator.generate import generate, save
from quality.profile import load, profile

AS_OF = date(2026, 9, 27)


def run(tmp_path, with_errors):
    ds = generate(num_sites=1000, seed=42, as_of=AS_OF, with_errors=with_errors)
    save(ds, tmp_path)
    return ds, profile(load(tmp_path), AS_OF)


def test_clean_dataset_has_no_issues(tmp_path):
    _, result = run(tmp_path, with_errors=False)
    assert result["completeness"]["overall_pct"] == 100.0
    assert result["issues"]["total"] == 0


def test_profiler_finds_every_injected_error(tmp_path):
    ds, result = run(tmp_path, with_errors=True)
    injected = {}
    for row in ds.ground_truth:
        injected[row["error_type"]] = injected.get(row["error_type"], 0) + 1
    issues = result["issues"]

    assert result["completeness"]["sites"]["incomplete_records"] == injected["E1_missing_field"]
    assert issues["coordinates_out_of_range"] == injected["E2_coords_out_of_range"]
    assert issues["invalid_technology"] + issues["invalid_band"] == injected["E3_invalid_value"]
    assert issues["technology_controller_mismatch"] == injected["E4_tech_controller"]
    # Duplicates have no sectors, so they also show up as sector-count mismatches
    assert issues["sector_count_mismatch"] == injected["E5_sector_mismatch"] + injected["E7_duplicate_site"]
    assert issues["orphan_cells"] == injected["E6_orphan_cell"]
    assert issues["probable_duplicate_sites"] == injected["E7_duplicate_site"]
    assert issues["site_id_naming_violations"] == injected["E8_bad_naming"]
    assert issues["active_sites_with_all_equipment_decommissioned"] == injected["E9_status_conflict"]
    assert issues["stale_sites"] == injected["E10_stale_record"]
    assert issues["duplicate_ids"] == 0
    assert result["completeness"]["overall_pct"] < 100.0
