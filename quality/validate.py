"""Run the validation rules on the RAN CSV files and write a report.

Usage (from the project folder):
    python -m quality.validate --data data
    python -m quality.validate --data data --catalogue quality/rule_catalogue.yaml --as-of 2026-09-29

Writes data/validation_report.json (every issue) and data/validation_report.md
(summary per rule). If data/ground_truth.csv exists, the report also shows how
many injected errors each rule found (recall) and how many false alarms it raised.
"""
import argparse
import json
from collections import Counter
from datetime import date
from pathlib import Path

from quality.engine import DEFAULT_CATALOGUE, CatalogueError, load_catalogue, validate
from quality.evaluate import evaluate, read_ground_truth
from quality.profile import load


def pct(value) -> str:
    return "–" if value is None else f"{value * 100:.1f}%"


def to_markdown(catalogue, issues, evaluation, as_of, label) -> str:
    counts = Counter(issue.rule_id for issue in issues)
    lines = ["# Validation Report", "",
             f"Dataset: {label} · Checked: {as_of.isoformat()} · Rule catalogue v{catalogue.version} "
             f"(SHA-256 {catalogue.sha256[:12]}…)", "",
             "| Rule | Name | Severity | Issues |" + (" Injected | Detected | Recall | False alarms | Precision |" if evaluation else ""),
             "|---|---|---|---:|" + ("---:|---:|---:|---:|---:|" if evaluation else "")]
    for rule in catalogue.rules:
        row = f"| {rule.id} | {rule.name}{'' if rule.enabled else ' (off)'} | {rule.severity} | {counts.get(rule.id, 0):,} |"
        if evaluation:
            e = evaluation["rules"].get(rule.id, {})
            row += (f" {e.get('injected', 0)} | {e.get('detected', 0)} | {pct(e.get('recall'))} |"
                    f" {e.get('false_alarms', 0)} | {pct(e.get('precision'))} |")
        lines.append(row)
    total = f"| **Total** | | | **{len(issues):,}** |"
    if evaluation:
        t = evaluation["totals"]
        total += (f" **{t['injected']}** | **{t['detected']}** | **{pct(t['recall'])}** |"
                  f" **{t['false_alarms']}** | **{pct(t['precision'])}** |")
    lines.append(total)
    by_severity = Counter(issue.severity for issue in issues)
    lines += ["", "Issues by severity: " + ", ".join(f"{s} {by_severity.get(s, 0):,}" for s in ("High", "Medium", "Low"))]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate the RAN CSV files with the rule catalogue.")
    parser.add_argument("--data", default="data", help="folder with the CSV files (default: data)")
    parser.add_argument("--catalogue", default=str(DEFAULT_CATALOGUE), help="rule catalogue file")
    parser.add_argument("--as-of", default=None, help="reference date YYYY-MM-DD (default: today)")
    args = parser.parse_args()

    data_dir = Path(args.data)
    as_of = date.fromisoformat(args.as_of) if args.as_of else date.today()
    try:
        catalogue = load_catalogue(Path(args.catalogue))
    except CatalogueError as error:
        raise SystemExit(f"Validation not run: {error}")

    issues = validate(load(data_dir), catalogue, as_of)
    truth_file = data_dir / "ground_truth.csv"
    evaluation = evaluate(issues, read_ground_truth(truth_file)) if truth_file.exists() else None

    report = {"as_of": as_of.isoformat(), "catalogue_version": catalogue.version,
              "catalogue_sha256": catalogue.sha256, "issue_count": len(issues),
              "evaluation": evaluation, "issues": [issue.as_dict() for issue in issues]}
    (data_dir / "validation_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    markdown = to_markdown(catalogue, issues, evaluation, as_of, f"'{data_dir}'")
    (data_dir / "validation_report.md").write_text(markdown, encoding="utf-8")
    print(markdown)
    print(f"Saved: {data_dir / 'validation_report.json'} and {data_dir / 'validation_report.md'}")


if __name__ == "__main__":
    main()
