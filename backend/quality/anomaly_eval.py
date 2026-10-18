"""Measure the anomaly detectors against an answer key (precision, recall, F1).

Runs the detectors on an upload (for example data/next/, made with
data_generator.drift) against the trusted export (for example data/), and
compares the findings with anomaly_truth.csv:

* true positive  - a finding that matches an injected anomaly (same detector, table and record);
* false positive - a finding with no injected anomaly behind it;
* false negative - an injected anomaly that no finding matched.

The answer key also lists normal, everyday changes (expected detector "none":
survey corrections, go-lives, routine updates, capacity upgrades, small
re-aiming). A finding on one of them is a false positive on real work, the kind
that wastes engineers' time, and is reported separately.

Usage (from the project folder):
    python -m quality.anomaly_eval --trusted data --upload data/next

Writes anomaly_report.md and anomaly_report.json into the upload folder.
"""
import argparse
import json
from collections import Counter
from pathlib import Path

from data_generator.drift import read_csv, read_dataset
from quality.anomalies import detect, load_anomaly_catalogue, site_risks


def key(detector, table, record_id) -> tuple:
    return (detector, table, record_id)


def evaluate(findings: list, truth: list) -> dict:
    """{detector: {tp, fp, fn, precision, recall, f1}} plus "overall"."""
    found = {key(f.detector_id, f.table, f.record_id) for f in findings}
    expected = {key(t["expected_detector"], t["table"], t["record_id"]) for t in truth
                if t["expected_detector"] != "none"}
    counts = {}
    for name, items in (("tp", found & expected), ("fp", found - expected), ("fn", expected - found)):
        for detector, _, _ in items:
            counts.setdefault(detector, Counter())[name] += 1
    result = {}
    for detector in sorted(counts) + ["overall"]:
        c = (sum((counts[d] for d in counts), Counter()) if detector == "overall" else counts[detector])
        tp, fp, fn = c["tp"], c["fp"], c["fn"]
        precision = tp / (tp + fp) if tp + fp else 1.0
        recall = tp / (tp + fn) if tp + fn else 1.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        result[detector] = {"tp": tp, "fp": fp, "fn": fn, "precision": round(precision, 4),
                            "recall": round(recall, 4), "f1": round(f1, 4)}
    return result


def benign_false_alarms(findings: list, truth: list) -> tuple:
    """(normal changes in the answer key, how many of them were flagged anyway)."""
    benign = {(t["table"], t["record_id"]) for t in truth if t["expected_detector"] == "none"}
    flagged = {(f.table, f.record_id) for f in findings} & benign
    return len(benign), len(flagged)


def report_markdown(scores: dict, catalogue, high_risk_sites: int, benign: tuple = (0, 0)) -> str:
    lines = ["# Anomaly detection: evaluation against the answer key", "",
             f"Catalogue {catalogue.version} (SHA-256 `{catalogue.sha256[:16]}...`)", "",
             "| Detector | TP | FP | FN | Precision | Recall | F1 |", "|---|---|---|---|---|---|---|"]
    names = {d.id: d.name for d in catalogue.detectors}
    for detector, s in scores.items():
        label = "**Overall**" if detector == "overall" else f"{detector} {names.get(detector, '')}"
        lines.append(f"| {label} | {s['tp']} | {s['fp']} | {s['fn']} | {s['precision']:.2%} | "
                     f"{s['recall']:.2%} | {s['f1']:.2%} |")
    lines += ["", f"Normal changes in the upload: {benign[0]}, flagged by mistake: {benign[1]}",
              f"Sites at high risk: {high_risk_sites}", ""]
    return "\n".join(lines)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Evaluate the anomaly detectors against an answer key.")
    parser.add_argument("--trusted", default="data", help="the published export (default: data)")
    parser.add_argument("--upload", default="data/next", help="the new export to check (default: data/next)")
    parser.add_argument("--truth", default=None, help="answer key (default: <upload>/anomaly_truth.csv)")
    args = parser.parse_args(argv)

    upload = Path(args.upload)
    catalogue = load_anomaly_catalogue()
    findings = detect(read_dataset(upload), read_dataset(Path(args.trusted)), catalogue)
    truth = read_csv(Path(args.truth) if args.truth else upload / "anomaly_truth.csv")
    scores = evaluate(findings, truth)
    high = sum(1 for r in site_risks(findings, catalogue) if r["level"] == "High")
    benign = benign_false_alarms(findings, truth)

    (upload / "anomaly_report.json").write_text(json.dumps(
        {"catalogue_version": catalogue.version, "catalogue_sha256": catalogue.sha256, "scores": scores,
         "normal_changes": benign[0], "normal_changes_flagged": benign[1],
         "findings": [f.as_dict() for f in findings], "high_risk_sites": high}, indent=2), encoding="utf-8")
    text = report_markdown(scores, catalogue, high, benign)
    (upload / "anomaly_report.md").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
