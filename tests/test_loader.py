"""Tests for the loader's safety checks (these run without a database)."""
from datetime import date

import pytest

from app.loader import LoadError, read_and_check
from data_generator.generate import generate, save


@pytest.fixture
def dataset_dir(tmp_path):
    save(generate(num_sites=50, seed=3, as_of=date(2026, 9, 27)), tmp_path)
    return tmp_path


def test_valid_files_are_accepted(dataset_dir):
    data = read_and_check(dataset_dir)
    assert len(data["sites"]) > 0
    # empty values become None (NULL in the database)
    assert all(v is None or v != "" for row in data["sites"] for v in row.values())


def test_missing_file_is_rejected(dataset_dir):
    (dataset_dir / "cells.csv").unlink()
    with pytest.raises(LoadError, match="Missing file"):
        read_and_check(dataset_dir)


def test_unexpected_columns_are_rejected(dataset_dir):
    path = dataset_dir / "sites.csv"
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[0] = lines[0] + ",password"          # an extra, unexpected column
    path.write_text("\n".join(lines), encoding="utf-8")
    with pytest.raises(LoadError, match="unexpected columns"):
        read_and_check(dataset_dir)


def test_row_with_extra_values_is_rejected(dataset_dir):
    path = dataset_dir / "controllers.csv"
    with path.open("a", encoding="utf-8") as f:
        f.write("BSC-99,BSC,Capital,Active,EXTRA\n")
    with pytest.raises(LoadError, match="extra values"):
        read_and_check(dataset_dir)


def test_formula_text_is_stored_as_plain_text(dataset_dir):
    # A spreadsheet formula in a field is just text to the loader (never executed);
    # exports will neutralise it later (SR-12).
    path = dataset_dir / "controllers.csv"
    with path.open("a", encoding="utf-8") as f:
        f.write('BSC-98,BSC,"=HYPERLINK(""http://evil"")",Active\n')
    data = read_and_check(dataset_dir)
    assert data["controllers"][-1]["region"] == '=HYPERLINK("http://evil")'
