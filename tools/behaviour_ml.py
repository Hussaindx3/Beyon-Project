"""Machine learning next to the behaviour rules: an Isolation Forest on the audit log (phase 5 of
docs/cyber_tools_plan.md; EM-09 "ML reported if built").

    python -m tools.behaviour_ml          the comparison on the simulated month of tools/evaluate.py

The rules (backend/app/behaviour_rules.yaml, SB-01 to SB-11) stay the control of record: they are
explainable, versioned and reviewed. This tool asks one question: does a learned detector find
something the rules miss, and at what cost in false alarms?

* Each row is one person in one hour in which they did anything (a "user-hour"), described by seven
  numbers: events, failed sign-ins, refused requests, exports, rows exported (thousands), sensitive
  actions (approvals, publications, admin actions, exports) and whether the hour is outside
  06:00-22:00 Bahrain time. The system's own accounts (system:jobs, system:ids) are left out.
* Isolation Forest (scikit-learn) isolates rows that are easy to separate from the rest; it learns from
  the data alone, with no labels. A fixed random seed makes every run give the same answer.
* It must be told what share of user-hours to flag. That share is the price of the method: too low
  and it misses attacks, too high and it raises false alarms. The report shows several shares.

Only counts are used: no message text, no record content and no address leaves the audit log.
"""
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta

FEATURES = ["events", "failed sign-ins", "refused requests", "exports", "rows exported (thousands)",
            "sensitive actions", "out of hours"]
SENSITIVE = {"correction_approved", "publication", "admin_action", "data_exported"}
SHARES = (0.01, 0.02, 0.03)                     # share of user-hours flagged
CHOSEN = 0.02                                    # the operating point reported in EM-09
SEEDS = (42, 7, 99, 2026, 11)                    # the forest's seeds, to show the answer does not depend on one
UTC_OFFSET = 3                                   # Bahrain


@dataclass(frozen=True)
class Scenario:
    name: str
    user: str
    first: object                                # datetime (UTC) of its first event
    last: object
    rules_should_find: bool                      # False: planted just below a rule's threshold


def _rows_exported(message: str) -> int:
    for part in (message or "").split():
        if part.startswith("rows=") and part[5:].isdigit():
            return int(part[5:])
    return 0


def user_hours(rows) -> tuple[list, list]:
    """(keys, feature rows): one (user, hour) per person and hour with any event."""
    groups = defaultdict(list)
    for row in rows:
        user = row["username"] or ""
        if not user or user.startswith("system:"):
            continue
        groups[(user, row["occurred_at"].replace(minute=0, second=0, microsecond=0))].append(row)
    keys = sorted(groups, key=lambda key: (key[1], key[0]))
    table = []
    for user, hour in keys:
        events = groups[(user, hour)]
        local = (hour + timedelta(hours=UTC_OFFSET)).hour
        exports = [e for e in events if e["event_type"] == "data_exported"]
        table.append([len(events),
                      sum(e["event_type"] == "login_failed" for e in events),
                      sum(e["event_type"] == "access_denied" for e in events),
                      len(exports),
                      sum(_rows_exported(e["message"]) for e in exports) / 1000,
                      sum(e["event_type"] in SENSITIVE for e in events),
                      int(not 6 <= local < 22)])
    return keys, table


def flag(table, share: float, seed: int = 42) -> list[bool]:
    from sklearn.ensemble import IsolationForest
    model = IsolationForest(n_estimators=300, contamination=share, random_state=seed).fit(table)
    return [label == -1 for label in model.predict(table)]


def _hits(scenario: Scenario, key) -> bool:
    user, hour = key
    return user == scenario.user and scenario.first - timedelta(hours=1) < hour <= scenario.last


def compare(rows, scenarios: list[Scenario], findings) -> dict:
    """The rules' findings and the forest's flags against the planted scenarios."""
    keys, table = user_hours(rows)
    def explained(finding, scenario):
        return finding.subject == scenario.user and scenario.first <= finding.occurred_at <= scenario.last + \
            timedelta(hours=1)
    rule_found = {s.name: any(explained(f, s) for f in findings) for s in scenarios}
    rule_false_alarms = sum(1 for f in findings if not any(explained(f, s) for s in scenarios))
    by_share = []
    for share in SHARES:
        flags = flag(table, share)
        flagged = [key for key, hit in zip(keys, flags) if hit]
        found = {s.name: any(_hits(s, key) for key in flagged) for s in scenarios}
        false_alarms = sum(1 for key in flagged if not any(_hits(s, key) for s in scenarios))
        by_share.append({"share": share, "flagged": len(flagged), "found": found, "false_alarms": false_alarms})
    stability = []
    for seed in SEEDS:
        flags = flag(table, CHOSEN, seed)
        flagged = [key for key, hit in zip(keys, flags) if hit]
        stability.append({"seed": seed, "found": sum(any(_hits(s, k) for k in flagged) for s in scenarios),
                          "false_alarms": sum(1 for k in flagged if not any(_hits(s, k) for s in scenarios))})
    chosen = next(r for r in by_share if r["share"] == CHOSEN)
    planted = len(scenarios)
    true_flags = chosen["flagged"] - chosen["false_alarms"]
    return {"user_hours": len(keys), "scenarios": scenarios, "rules": rule_found,
            "rule_false_alarms": rule_false_alarms, "by_share": by_share,
            "stability": stability, "chosen": chosen,
            "recall": sum(chosen["found"].values()) / planted if planted else 0.0,
            "precision": true_flags / chosen["flagged"] if chosen["flagged"] else 0.0}


def report_lines(result: dict) -> list[str]:
    """The comparison as Markdown, for docs/evaluation.md (section 4) and this tool's output."""
    shares = result["by_share"]
    lines = [f"**Machine learning next to the rules (phase 5).** An Isolation Forest (scikit-learn, 300 trees, "
             f"fixed seed) on {result['user_hours']:,} user-hours of the same month, each described by "
             f"{len(FEATURES)} counts ({', '.join(FEATURES)}). Two more scenarios were planted just below the "
             "rules' thresholds, where the rules stay silent by design.", "",
             "| Scenario | Rules | " + " | ".join(f"Forest, {s['share']:.0%} flagged" for s in shares) + " |",
             "|---|---|" + "---|" * len(shares)]
    for scenario in result["scenarios"]:
        rule = "found" if result["rules"][scenario.name] else "not found"
        lines.append(f"| {scenario.name} | {rule} | "
                     + " | ".join("found" if s["found"][scenario.name] else "missed" for s in shares) + " |")
    lines.append(f"| False alarms (normal work flagged) | {result['rule_false_alarms']} | "
                 + " | ".join(str(s["false_alarms"]) for s in shares) + " |")
    seeds = result["stability"]

    def spread(key):
        low, high = min(s[key] for s in seeds), max(s[key] for s in seeds)
        return str(low) if low == high else f"{low} to {high}"
    lines += ["", f"At {CHOSEN:.0%} the forest found {sum(result['chosen']['found'].values())} of "
              f"{len(result['scenarios'])} scenarios with {result['chosen']['false_alarms']} false alarms "
              f"(recall {result['recall']:.0%}, precision {result['precision']:.0%}); with {len(seeds)} different "
              f"seeds of the forest ({', '.join(str(s['seed']) for s in seeds)}) it found {spread('found')} with "
              f"{spread('false_alarms')} false alarms. "
              f"The share of {CHOSEN:.0%} was chosen knowing how many scenarios were planted, so this is the "
              "forest at its best: on real data the share has to be set without that knowledge, and the "
              "column at 3% shows the false alarms that follow. The forest also says only that an hour is "
              "unusual, not why; the rules say which pattern and what to do. Result: the rules stay the control "
              "of record, and the forest is worth running beside them as a second opinion on activity just "
              "below the thresholds, each flag reviewed by an Auditor like a finding.", ""]
    return lines


def main() -> int:
    try:
        import sklearn  # noqa: F401
    except ImportError:
        print("scikit-learn is not installed: pip install -r requirements-dev.txt")
        return 2
    from app.behaviour import analyse, load_rules, to_events
    from tools.evaluate import simulated_month
    rows, _, scenarios = simulated_month()
    result = compare(rows, scenarios, analyse(to_events(rows), load_rules()))
    print("\n".join(report_lines(result)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
