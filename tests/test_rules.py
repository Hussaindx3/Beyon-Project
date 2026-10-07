"""Tests for the validation rule engine (FR-02, FR-03, NFR-01, NFR-03, NFR-04, EM-03)."""
import time
from datetime import date
from pathlib import Path

import pytest

from data_generator.generate import generate, save
from quality.engine import CatalogueError, DEFAULT_CATALOGUE, load_catalogue, validate
from quality.evaluate import evaluate, read_ground_truth
from quality.profile import load

AS_OF = date(2026, 9, 27)
TABLES = ("sites", "sectors", "cells", "equipment", "controllers", "transmission")


@pytest.fixture(scope="module")
def catalogue():
    return load_catalogue()


@pytest.fixture(scope="module")
def dirty(tmp_path_factory):
    folder = tmp_path_factory.mktemp("dirty")
    save(generate(num_sites=1000, seed=42, as_of=AS_OF), folder)
    return load(folder), read_ground_truth(folder / "ground_truth.csv")


def as_strings(ds) -> dict:
    return {t: [{k: "" if v is None else str(v) for k, v in row.items()} for row in getattr(ds, t)] for t in TABLES}


def write_catalogue(tmp_path, text: str) -> Path:
    path = tmp_path / "catalogue.yaml"
    path.write_text(text, encoding="utf-8")
    return path


# --------------------------------------------------------------------------- the catalogue

def test_catalogue_has_the_agreed_rules(catalogue):
    """VR-01 to VR-10 from the proposal; VR-11 to VR-14 added after the mentor's review (5 Oct)."""
    assert [rule.id for rule in catalogue.rules] == [f"VR-{n:02d}" for n in range(1, 15)]
    assert catalogue.version == "1.3"          # 1.3: VR-14 wording after M2 (7 Oct)
    assert len(catalogue.sha256) == 64
    blocking = {rule.id for rule in catalogue.rules if rule.blocks_publication}
    assert blocking == {"VR-01", "VR-02", "VR-03", "VR-04", "VR-06", "VR-07", "VR-08"}


def test_catalogue_cannot_run_code(tmp_path):
    """yaml.safe_load refuses Python object tags (CWE-502: unsafe deserialisation)."""
    evil = write_catalogue(tmp_path, '!!python/object/apply:os.system ["echo hacked"]\n')
    with pytest.raises(CatalogueError, match="cannot read"):
        load_catalogue(evil)


@pytest.mark.parametrize("change, message", [
    (("check: stale_records", "check: delete_everything"), "unknown check"),
    (("severity: Low", "severity: Whatever"), "severity"),
    (("id: VR-10", "id: VR-09"), "unique"),
    (("max_age_days: 730", "max_age_days: 730\n      surprise: true\n    unexpected: 1"), "Extra inputs"),
    (("      max_age_days: 730\n", ""), "missing settings"),
    (("    blocks_publication: false\n", ""), "blocks_publication"),      # must be decided for every rule
])
def test_invalid_catalogue_is_refused(tmp_path, change, message):
    """Fail closed: a broken catalogue stops validation instead of silently skipping rules."""
    text = DEFAULT_CATALOGUE.read_text(encoding="utf-8")
    assert change[0] in text
    with pytest.raises(CatalogueError, match=message):
        load_catalogue(write_catalogue(tmp_path, text.replace(change[0], change[1], 1)))


def test_fingerprint_changes_when_a_rule_changes(tmp_path, catalogue):
    text = DEFAULT_CATALOGUE.read_text(encoding="utf-8").replace("max_age_days: 730", "max_age_days: 731")
    assert load_catalogue(write_catalogue(tmp_path, text)).sha256 != catalogue.sha256


# --------------------------------------------------------------------------- detection

def test_clean_dataset_has_no_issues(catalogue):
    clean = as_strings(generate(num_sites=1000, seed=42, as_of=AS_OF, with_errors=False))
    assert validate(clean, catalogue, AS_OF) == []


def test_every_injected_error_is_found_without_false_alarms(dirty, catalogue):
    tables, truth = dirty
    result = evaluate(validate(tables, catalogue, AS_OF), truth)
    for rule, scores in result["rules"].items():
        assert scores["recall"] == 1.0, f"{rule} missed errors: {scores}"
        assert scores["false_alarms"] == 0, f"{rule} raised false alarms: {scores}"
    assert result["totals"]["detected"] == result["totals"]["injected"] == 361 + 100      # E1-E10, then E11-E14


def test_engine_agrees_with_the_baseline_profiler(dirty, catalogue):
    """VR-01 to VR-10 give 381 issues = the 331 baseline issues + the 50 incomplete records the profiler
    counts separately. The newer rules add exactly their injected errors and known side effects."""
    tables, truth = dirty
    issues = validate(tables, catalogue, AS_OF)
    original = [i for i in issues if int(i.rule_id[3:]) <= 10]
    assert len(original) == 331 + 50
    side_effects = sum(len([e for e in (row.get("side_effects") or "").split(";") if e]) +
                       ("VR-14" in (row.get("also_flagged_by") or "")) for row in truth)
    assert len(issues) - len(original) == 41 + 41 + 10 + 8 + side_effects


def test_database_style_missing_values_give_the_same_result(dirty, catalogue):
    """CSV files give '' for a missing value; the database gives None. Both must count as missing."""
    tables, _ = dirty
    with_none = {t: [{k: (None if v == "" else v) for k, v in row.items()} for row in rows] for t, rows in tables.items()}
    assert len(validate(with_none, catalogue, AS_OF)) == len(validate(tables, catalogue, AS_OF))


def test_every_issue_is_actionable(dirty, catalogue):
    """NFR-03: each finding names the rule, its severity, the record and a suggested action."""
    tables, _ = dirty
    for issue in validate(tables, catalogue, AS_OF):
        assert issue.rule_id and issue.severity in ("High", "Medium", "Low")
        assert issue.record_id and issue.message.endswith(".") and len(issue.action) > 10


# --------------------------------------------------------------------------- rules are configuration

def test_switching_a_rule_off_removes_its_issues(tmp_path, dirty):
    text = DEFAULT_CATALOGUE.read_text(encoding="utf-8")
    vr10 = text.index("id: VR-10")
    text = text[:vr10] + text[vr10:].replace("enabled: true", "enabled: false", 1)
    issues = validate(dirty[0], load_catalogue(write_catalogue(tmp_path, text)), AS_OF)
    assert not any(issue.rule_id == "VR-10" for issue in issues)


def test_changing_a_threshold_changes_the_result(tmp_path, dirty, catalogue):
    strict = DEFAULT_CATALOGUE.read_text(encoding="utf-8").replace("max_age_days: 730", "max_age_days: 30")
    before = sum(i.rule_id == "VR-10" for i in validate(dirty[0], catalogue, AS_OF))
    after = sum(i.rule_id == "VR-10" for i in validate(dirty[0], load_catalogue(write_catalogue(tmp_path, strict)), AS_OF))
    assert after > before


# --------------------------------------------------------------------------- performance (NFR-01)

def test_ten_thousand_sites_validate_well_under_two_minutes(catalogue):
    tables = as_strings(generate(num_sites=10_000, seed=7, as_of=AS_OF))
    start = time.perf_counter()
    validate(tables, catalogue, AS_OF)
    assert time.perf_counter() - start < 120
