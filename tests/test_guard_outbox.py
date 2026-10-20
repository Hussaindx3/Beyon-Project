"""RAN Guard's outbox (guard/report.py): reports wait while the framework is unreachable, and a
report the framework refuses for good does not block the ones behind it."""
import json
from urllib.error import HTTPError

import pytest

from guard import report


@pytest.fixture
def outbox(tmp_path, monkeypatch):
    monkeypatch.setattr(report, "OUTBOX", tmp_path / "outbox.jsonl")
    lines = []
    monkeypatch.setattr("guard.app.log", lines.append)
    return lines


def waiting():
    return [json.loads(line) for line in report.OUTBOX.read_text(encoding="utf-8").splitlines()]


def test_refused_report_is_dropped_not_kept_for_ever(outbox, monkeypatch):
    sent = []

    def post(body):
        if body["n"] == 1:
            raise HTTPError("https://lab/guard/reports", 422, "Unprocessable", None, None)
        sent.append(body["n"])
    monkeypatch.setattr(report, "_post", post)
    report.OUTBOX.write_text('{"n": 1}\n', encoding="utf-8")
    report._send_all({"n": 2})
    assert sent == [2] and waiting() == []
    assert outbox[-1] == "report sent=1 waiting=0 dropped=1"


@pytest.mark.parametrize("problem", [OSError("unreachable"),
                                     HTTPError("https://lab/guard/reports", 401, "Unauthorized", None, None),
                                     HTTPError("https://lab/guard/reports", 503, "Unavailable", None, None)])
def test_reports_wait_while_the_framework_cannot_take_them(outbox, monkeypatch, problem):
    def post(body):
        raise problem
    monkeypatch.setattr(report, "_post", post)
    report.OUTBOX.write_text('{"n": 1}\n', encoding="utf-8")
    report._send_all({"n": 2})
    assert waiting() == [{"n": 1}, {"n": 2}]
    assert outbox[-1] == "report sent=0 waiting=2 dropped=0"
