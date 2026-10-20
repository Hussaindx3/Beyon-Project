"""RAN Guard's content rules (backend/guard/rules/workbook.yar, guard/content.py), with the harmless
samples of tools/make_guard_samples.py."""
import re
import typing
import zipfile
from pathlib import Path

import pytest

yara = pytest.importorskip("yara")

from guard import content  # noqa: E402
from tools.make_guard_samples import clean_workbook, samples  # noqa: E402

EXPECTED = {   # sample -> reason codes the rules must give (and no others)
    "clean.xlsx": set(),
    "external_link.xlsx": {"external_link"},
    "dde_link.xlsx": {"dde_link", "external_link"},       # a DDE link is stored as an external link
    "unc_link.xlsx": {"unc_link"},
    "excel4_macros.xlsx": {"excel4_macros"},
    "embedded_object.xlsx": {"embedded_object"},
    "activex.xlsx": {"activex"},
}


@pytest.fixture
def folder(tmp_path):
    for name, data in samples().items():
        (tmp_path / name).write_bytes(data)
    return tmp_path


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_each_rule_finds_its_sample_and_nothing_else(folder, name):
    result = content.check_content(folder / name)
    assert {hit.code for hit in result.hits} == EXPECTED[name]
    assert not result.unchecked


def test_blocking_rules_come_first(folder):
    hits = content.check_content(folder / "dde_link.xlsx").hits
    assert [hit.severity for hit in hits] == ["block", "warn"]


def test_ordinary_web_link_is_not_a_network_share(tmp_path):
    path = tmp_path / "web_link.xlsx"
    path.write_bytes(clean_workbook(link="https://www.example.com/report"))
    assert content.check_content(path).hits == []


def test_every_rule_says_what_to_do(folder):
    for rule in content.compiled_rules():
        meta = rule.meta
        assert meta["severity"] in ("block", "warn"), rule.identifier
        assert re.fullmatch(r"[a-z0-9_]+", meta["code"]), rule.identifier
        assert meta["description"] and re.fullmatch(r"T-\d+", meta["threat"]), rule.identifier


def test_unpacking_stops_at_the_limit(folder, monkeypatch):
    monkeypatch.setattr(content, "MAX_TOTAL", 100)        # a zip bomb, simulated by a tiny limit
    assert content.check_content(folder / "clean.xlsx").unchecked


def test_too_many_parts_is_not_fully_checked(folder, monkeypatch):
    monkeypatch.setattr(content, "MAX_PARTS", 2)
    assert content.check_content(folder / "clean.xlsx").unchecked


def test_damaged_package_is_not_fully_checked(folder, tmp_path):
    data = (folder / "clean.xlsx").read_bytes()
    damaged = tmp_path / "damaged.xlsx"
    damaged.write_bytes(data[: len(data) // 2])                 # cut in half: no central directory
    assert content.check_content(damaged).unchecked


def test_a_part_larger_than_the_limit_is_not_read_to_the_end(folder, monkeypatch):
    monkeypatch.setattr(content, "MAX_PART", 10)
    with zipfile.ZipFile(folder / "clean.xlsx") as package:
        biggest = max(package.infolist(), key=lambda info: info.file_size)
        assert content._read_part(package, biggest, budget=10 ** 6) is None


def test_every_reason_code_ran_guard_sends_is_accepted_by_the_framework():
    """A code the API does not know would be refused: the dashboard would never see that file."""
    from app.guard_reports import Reason
    from dashboard.logic import GUARD_REASONS
    scan_source = Path(content.__file__).with_name("scan.py").read_text(encoding="utf-8")
    sent = set(re.findall(r'"([a-z0-9_]+)"\)\)', scan_source))           # Check(..., "code"))
    sent |= {rule.meta["code"] for rule in content.compiled_rules()} | {"other"}
    assert sent <= set(typing.get_args(Reason))
    assert sent <= set(GUARD_REASONS)                                       # and the dashboard names it


def test_scan_gives_the_verdict(folder, monkeypatch):
    pytest.importorskip("oletools")
    from guard import scan
    from guard.antivirus import AvResult
    monkeypatch.setattr(scan, "scan_with_defender", lambda path: AvResult("clean", "No threat found"))
    monkeypatch.setattr(scan, "report_async", lambda report: None)
    assert scan.scan_file(folder / "clean.xlsx").verdict == "CLEAN"
    assert scan.scan_file(folder / "embedded_object.xlsx").verdict == "WARNING"
    blocked = scan.scan_file(folder / "unc_link.xlsx")
    assert blocked.verdict == "BLOCKED"
    assert [check.code for check in blocked.checks if check.status == "block"] == ["unc_link"]


def test_the_em12_measurement_counts_stopped_and_clean_files(tmp_path, monkeypatch):
    pytest.importorskip("oletools")
    from guard import scan
    from guard.antivirus import AvResult
    from tools import make_guard_samples, measure_guard
    monkeypatch.setattr(make_guard_samples, "OUT", tmp_path / "samples")
    monkeypatch.setattr(measure_guard, "OUT", tmp_path / "samples")
    monkeypatch.setattr(scan, "scan_with_defender", lambda path: AvResult("clean", "No threat found"))
    monkeypatch.setattr(scan, "report_async", lambda report: None)
    extra = tmp_path / "web_link.xlsx"
    extra.write_bytes(clean_workbook(link="https://www.example.com/report"))
    result = measure_guard.run(stop=[tmp_path / "samples" / "dde_link.xlsx"], clean=[extra])
    assert (result["risky"], result["stopped"], result["blocked"], result["warned"]) == (7, 7, 4, 3)
    assert (result["clean"], result["clean_blocked"], result["clean_warned"]) == (2, 0, 0)
    assert result["exact"]
