"""Phase 5: an Isolation Forest beside the behaviour rules, on the simulated month (tools/behaviour_ml.py)."""
from datetime import datetime, timezone

import pytest

from app.behaviour import analyse, load_rules, to_events
from tools import behaviour_ml
from tools.evaluate import simulated_month

pytest.importorskip("sklearn")


@pytest.fixture(scope="module")
def month():
    rows, expected, scenarios = simulated_month()
    findings = analyse(to_events(rows), load_rules())
    return rows, expected, scenarios, findings, behaviour_ml.compare(rows, scenarios, findings)


def test_the_rules_find_their_four_attacks_and_stay_silent_below_their_thresholds(month):
    rows, expected, scenarios, findings, result = month
    assert {(f.detector_id, f.subject) for f in findings} == expected                  # nothing else
    assert result["rules"] == {s.name: s.rules_should_find for s in scenarios}
    assert result["rule_false_alarms"] == 0


def test_the_forest_finds_every_scenario_at_two_percent_and_the_answer_does_not_hang_on_one_seed(month):
    *_, result = month
    assert result["chosen"]["share"] == 0.02 and all(result["chosen"]["found"].values())
    assert result["chosen"]["false_alarms"] == 0 and result["recall"] == 1.0 and result["precision"] == 1.0
    assert all(s["found"] == 6 and s["false_alarms"] == 0 for s in result["stability"])


def test_the_share_flagged_is_the_price_of_the_method(month):
    *_, result = month
    by_share = {r["share"]: r for r in result["by_share"]}
    assert not all(by_share[0.01]["found"].values())                  # too few flagged: attacks missed
    assert by_share[0.03]["false_alarms"] > 0                          # too many: normal work flagged


def test_only_counts_of_people_are_used(month):
    rows, *_ = month
    at = datetime(2026, 9, 2, 7, 15, tzinfo=timezone.utc)
    extra = [{"occurred_at": at, "username": "system:jobs", "event_type": "job_finished", "message": "x"},
             {"occurred_at": at, "username": "system:ids", "event_type": "ids_alert", "message": "x"}]
    keys, table = behaviour_ml.user_hours(rows + extra)
    assert not any(user.startswith("system:") for user, _ in keys)
    assert all(len(row) == len(behaviour_ml.FEATURES) and all(isinstance(v, (int, float)) for v in row)
               for row in table)


def test_the_report_names_the_operating_point_and_its_limit(month):
    *_, result = month
    text = "\n".join(behaviour_ml.report_lines(result))
    assert "| 4 large exports in 20 minutes | not found | found | found | found |" in text
    assert "chosen knowing how many scenarios were planted" in text and "control of record" in text
