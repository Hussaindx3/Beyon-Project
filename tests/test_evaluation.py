"""The evaluation report (W8): the figures the thesis will quote are measured, not typed by hand."""
import logging

from tools import evaluate


def test_the_quick_evaluation_measures_every_control(tmp_path):
    out = tmp_path / "evaluation.md"
    try:
        assert evaluate.main(["--quick", "--out", str(out)]) == 0
    finally:
        logging.getLogger("ran_security").disabled = False        # the tool silences it for its own run
    results = evaluate.main.results
    assert results["rules"]["detected"] == results["rules"]["injected"] == 461 and results["rules"]["false_alarms"] == 0
    quality = results["quality"]
    assert quality["after"]["completeness"] == 100.0 and quality["after"]["duplicates"] == 0
    assert quality["after"]["blocking"] == 0 < quality["before"]["blocking"]
    assert results["anomalies"]["scores"] == {"injected": 82, "detected": 82, "false_alarms": 0}
    assert results["anomalies"]["normal_flagged"] == 0
    assert results["behaviour"]["found"] == results["behaviour"]["expected"] == 4
    assert results["behaviour"]["false_alarms"] == 0
    assert results["integrity"]["found"] == results["integrity"]["expected"]
    assert results["integrity"]["untouched_flagged"] == 0
    assert all(case["detected"] for case in results["audit"])
    assert results["performance"]["seconds"] < 120                    # NFR-01
    api = results["api"]                                                # EM-06: every sensitive action logged
    assert api["logged"] == api["actions"] >= 19 and api["chain_valid"] and api["passwords_in_log"] == 0
    assert all(r["p95"] < evaluate.LATENCY_TARGET_MS for r in api["latency"])           # EM-10
    assert results["anomalies"]["prf"]["recall"] == results["behaviour"]["prf"]["recall"] == 1.0   # EM-09
    assert results["quality"]["rules_tested"] == results["quality"]["rules_total"] == 14            # EM-03
    text = out.read_text(encoding="utf-8")
    assert text.startswith("# Evaluation report") and "| **All** | **461** | **461** |" in text
    summary = text.split("## Results against the targets", 1)[1].split("## 1.", 1)[0]
    assert [f"EM-{n:02d}" in summary for n in range(1, 12)] == [True] * 11
    assert "| EM-06 | Auditability |" in summary and "**No**" not in summary
    assert "## 12. Research questions" in text and all(f"| RQ{n} |" in text for n in range(1, 6))


def test_usability_ratings_are_summarised_against_the_target(tmp_path, monkeypatch):
    sheet = tmp_path / "uat_results.csv"
    sheet.write_text("participant,role,date,q1_clear,q2_actionable,q3_locate,q4_review,q5_no_disruption,"
                     "q6_would_use,comment\n"
                     "P1,RAN Engineer,2026-11-05,5,4,4,4,4,5,Row numbers help\n"
                     "P2,RAN Engineer,2026-11-05,4,3,5,3,5,4,\n", encoding="utf-8")
    monkeypatch.setattr(evaluate, "UAT_RESULTS", sheet)
    lines, results = [], {}
    evaluate.usability(lines, results)
    assert results["usability"]["participants"] == 2 and results["usability"]["clear_and_actionable"] == 1
    assert results["usability"]["means"]["q5_no_disruption"] == 4.5
    assert "* Row numbers help" in lines                               # comments, never names
    monkeypatch.setattr(evaluate, "UAT_RESULTS", tmp_path / "missing.csv")
    evaluate.usability(lines := [], results)
    assert results["usability"] is None and "Not measured yet" in lines[2]


def test_the_results_file_has_the_columns_the_plan_describes():
    header = evaluate.UAT_RESULTS.read_text(encoding="utf-8").splitlines()[0]
    assert header == ("participant,role,date,q1_clear,q2_actionable,q3_locate,q4_review,q5_no_disruption,"
                      "q6_would_use,comment")
    plan = (evaluate.ROOT / "docs" / "uat_plan.md").read_text(encoding="utf-8")
    assert header in plan and "never by name" in plan                  # PDPL: participants as P1, P2
