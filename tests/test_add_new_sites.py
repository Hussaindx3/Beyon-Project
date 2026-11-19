"""tools/add_new_sites.py: a copy of a month with three new, valid, invented sites (DC-60, TC-68)."""
import csv

import pytest

from tools import add_new_sites
from tools.add_new_sites import NEW_SITES, TABLES

HEADER = ["site_id", "site_name", "region", "latitude", "longitude", "site_type", "status", "num_sectors",
          "on_air_date", "last_updated", "access_info", "landlord_name", "landlord_phone"]


def month(folder, end="\r\n"):
    folder.mkdir()
    for table in TABLES:
        (folder / f"{table}.csv").write_text("id\r\n", encoding="utf-8")
    rows = ",".join(HEADER) + "\r\n" + "BH-CAP-0001,Old,Capital,26.2,50.58,Macro,Active,0,,2025-01-01,k,l,x" + end
    (folder / "sites.csv").write_text(rows, encoding="utf-8")
    return folder


@pytest.mark.parametrize("end", ["\r\n", ""])                     # a file whose last row has no line end too
def test_three_new_sites_are_added_to_a_copy_and_the_month_is_untouched(tmp_path, end):
    source = month(tmp_path / "month", end)
    before = (source / "sites.csv").read_bytes()
    add_new_sites.main(source, tmp_path / "copy")
    assert (source / "sites.csv").read_bytes() == before                               # the original untouched
    with open(tmp_path / "copy" / "sites.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert [r["site_id"] for r in rows] == ["BH-CAP-0001", "BH-CAP-8901", "BH-NOR-8902", "BH-SOU-8903"]
    for row in rows[1:]:                                       # what the blocking rules ask (VR-01, 02, 07, 08)
        assert all(row[f] for f in ("site_name", "region", "latitude", "longitude", "site_type", "status",
                                    "num_sectors", "last_updated"))
        assert 25.5 < float(row["latitude"]) < 26.4 and 50.3 < float(row["longitude"]) < 50.9
        assert row["num_sectors"] == "1" and row["status"] == "Planned"          # the official data takes 1 to 4
    assert sorted(p.name for p in (tmp_path / "copy").iterdir()) == sorted(f"{t}.csv" for t in TABLES)


def test_nothing_is_made_when_a_new_id_is_there_already_or_a_file_is_missing(tmp_path):
    source = month(tmp_path / "month")
    add_new_sites.main(source, tmp_path / "copy")
    with pytest.raises(SystemExit, match="in the file already"):
        add_new_sites.main(tmp_path / "copy", tmp_path / "again")
    assert not (tmp_path / "again").exists()
    (source / "cells.csv").unlink()
    with pytest.raises(SystemExit, match="cells.csv"):
        add_new_sites.main(source, tmp_path / "other")
    with pytest.raises(SystemExit, match="exists already"):
        add_new_sites.main(tmp_path / "copy", tmp_path / "copy")
    assert len({s["site_id"] for s in NEW_SITES}) == 3
