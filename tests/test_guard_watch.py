"""RAN Guard's Downloads watcher: which files it scans, and when (guard/watch.py)."""
import os

from guard.watch import Tracker, is_candidate, snapshot


def test_browser_temporary_names_are_not_scanned():
    for name in ("report.xlsx.crdownload", "report.xlsx.part", "setup.exe.opdownload", "a.TMP"):
        assert not is_candidate(name)
    assert not is_candidate("~$report.xlsx")            # Office's lock file of an open document
    assert not is_candidate("desktop.ini")
    assert is_candidate("report.xlsx") and is_candidate("invoice.pdf.exe")


def test_files_there_at_the_start_are_left_alone():
    tracker = Tracker({"old.xlsx": (100, 1)})
    assert tracker.update({"old.xlsx": (100, 1)}) == []
    assert tracker.update({"old.xlsx": (100, 1)}) == []


def test_new_file_is_scanned_once_when_it_stops_changing():
    tracker = Tracker({})
    assert tracker.update({"new.xlsx": (100, 1)}) == []          # first look: may still be growing
    assert tracker.update({"new.xlsx": (100, 1)}) == ["new.xlsx"]  # unchanged: finished
    assert tracker.update({"new.xlsx": (100, 1)}) == []          # never twice


def test_growing_file_waits_until_finished():
    tracker = Tracker({})
    assert tracker.update({"big.zip": (10, 1)}) == []
    assert tracker.update({"big.zip": (20, 2)}) == []
    assert tracker.update({"big.zip": (30, 3)}) == []
    assert tracker.update({"big.zip": (30, 3)}) == ["big.zip"]


def test_file_downloaded_again_is_scanned_again():
    tracker = Tracker({"a.xlsx": (100, 1)})
    assert tracker.update({"a.xlsx": (200, 2)}) == []
    assert tracker.update({"a.xlsx": (200, 2)}) == ["a.xlsx"]


def test_deleted_file_is_forgotten():
    tracker = Tracker({"a.xlsx": (100, 1)})
    tracker.update({})
    assert tracker.done == {} and tracker.waiting == {}
    assert tracker.update({"a.xlsx": (100, 1)}) == []            # back again: treated as new
    assert tracker.update({"a.xlsx": (100, 1)}) == ["a.xlsx"]


def test_snapshot_sees_only_finished_files(tmp_path):
    (tmp_path / "done.xlsx").write_bytes(b"PK\x03\x04data")
    (tmp_path / "busy.xlsx.crdownload").write_bytes(b"PK")
    (tmp_path / "empty.pdf").write_bytes(b"")
    (tmp_path / "folder").mkdir()
    files = snapshot(tmp_path)
    assert list(files) == ["done.xlsx"]
    size, changed = files["done.xlsx"]
    assert size == 8 and changed == os.stat(tmp_path / "done.xlsx").st_mtime_ns


def test_snapshot_of_missing_folder_is_none(tmp_path):
    assert snapshot(tmp_path / "missing") is None                # not {}: no file looks new afterwards
