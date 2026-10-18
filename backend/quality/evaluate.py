"""Compare validation results with the generator's answer key (ground_truth.csv).

Because every error in the synthetic dataset was injected on purpose, we can
measure exactly how well each rule works:

* recall    = injected errors the rule found / injected errors it should find
* precision = flagged records that really have an error / all flagged records

A record counts as correctly flagged if the answer key expects that rule for it,
either as the main rule or as a known side effect ("also_flagged_by"; for
example a duplicate site has no sectors of its own, so VR-05 also flags it).
An error can also make a rule flag ANOTHER record ("side_effects", rule:record;
for example a 4G cell broken by E3 leaves the 5G cell on its sector without its
anchor, so VR-14 flags the 5G cell).
"""
import csv
from pathlib import Path


def read_ground_truth(path: Path) -> list:
    with Path(path).open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def evaluate(issues: list, ground_truth: list) -> dict:
    primary, secondary = set(), set()
    for row in ground_truth:
        primary.add((row["expected_rule"], row["record_id"]))
        for rule in filter(None, (row.get("also_flagged_by") or "").split(",")):
            secondary.add((rule.strip(), row["record_id"]))
        for effect in filter(None, (row.get("side_effects") or "").split(";")):
            rule, _, other = effect.partition(":")
            secondary.add((rule.strip(), other.strip()))

    flagged = {}                                    # (rule, record) -> other record of a pair, if any
    for issue in issues:
        flagged.setdefault((issue.rule_id, issue.record_id), issue.related_id)

    rules = sorted({rule for rule, _ in primary} | {rule for rule, _ in flagged})
    result = {"rules": {}, "totals": {}}
    total_injected = total_found = total_flagged = total_false = 0
    for rule in rules:
        expected = {rec for r, rec in primary if r == rule}
        mine = {rec: related for (r, rec), related in flagged.items() if r == rule}
        found = {rec for rec in expected if rec in mine or rec in mine.values()}
        false_alarms = [rec for rec, related in mine.items()
                        if (rule, rec) not in primary and (rule, rec) not in secondary
                        and not (related and (rule, related) in primary)]
        result["rules"][rule] = {
            "injected": len(expected), "detected": len(found),
            "flagged_records": len(mine), "false_alarms": len(false_alarms),
            "recall": round(len(found) / len(expected), 4) if expected else None,
            "precision": round(1 - len(false_alarms) / len(mine), 4) if mine else None,
        }
        total_injected += len(expected)
        total_found += len(found)
        total_flagged += len(mine)
        total_false += len(false_alarms)
    result["totals"] = {
        "injected": total_injected, "detected": total_found,
        "flagged_records": total_flagged, "false_alarms": total_false,
        "recall": round(total_found / total_injected, 4) if total_injected else None,
        "precision": round(1 - total_false / total_flagged, 4) if total_flagged else None,
    }
    return result
