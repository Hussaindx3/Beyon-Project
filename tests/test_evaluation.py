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
    text = out.read_text(encoding="utf-8")
    assert text.startswith("# Evaluation report") and "| **All** | **461** | **461** |" in text
