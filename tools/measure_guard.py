"""Measure RAN Guard against EM-12: every risky test file stopped, no clean file blocked.

    python -m tools.measure_guard                                  the generated samples only
    python -m tools.measure_guard --stop <file>... --clean <file>...

* the harmless samples of tools/make_guard_samples.py (made again if missing) must get exactly
  their expected verdict;
* every file after --stop (for example your own harmless macro workbook) must be BLOCKED or WARNING;
* every file after --clean (for example the department's dummy sheet) must be CLEAN.

Every check of RAN Guard runs, Windows Defender included (run it on Windows). Nothing is reported to
the framework, so a measurement leaves no event in the audit chain. File names are printed on screen
only, never saved.
"""
import argparse
import statistics
import sys
import time
from pathlib import Path

from guard import scan
from tools.make_guard_samples import OUT, samples

EXPECTED = {   # generated sample -> verdict (codes: tests/test_guard_content.py)
    "clean.xlsx": "CLEAN",
    "external_link.xlsx": "WARNING",
    "embedded_object.xlsx": "WARNING",
    "activex.xlsx": "WARNING",
    "dde_link.xlsx": "BLOCKED",
    "unc_link.xlsx": "BLOCKED",
    "excel4_macros.xlsx": "BLOCKED",
}


def measure(path: Path) -> tuple[str, list[str], float]:
    started = time.perf_counter()
    report = scan.scan_file(path)
    seconds = time.perf_counter() - started
    codes = sorted({check.code for check in report.checks if check.status != "ok" and check.code})
    return report.verdict, codes, seconds


def run(stop: list[Path], clean: list[Path]) -> dict:
    scan.report_async = lambda report: None          # a measurement is not an incident: report nothing
    if not all((OUT / name).exists() for name in EXPECTED):
        OUT.mkdir(parents=True, exist_ok=True)
        for name, content in samples().items():
            (OUT / name).write_bytes(content)
    cases = [(OUT / name, verdict) for name, verdict in EXPECTED.items()]
    cases += [(Path(path), "STOP") for path in stop] + [(Path(path), "CLEAN") for path in clean]

    rows, times = [], []
    for path, expected in cases:
        verdict, codes, seconds = measure(path)
        times.append(seconds)
        ok = verdict != "CLEAN" if expected == "STOP" else verdict == expected
        rows.append((path.name, expected, verdict, codes, seconds, ok))

    risky = [row for row in rows if row[1] != "CLEAN"]
    harmless = [row for row in rows if row[1] == "CLEAN"]
    return {
        "rows": rows,
        "risky": len(risky), "stopped": sum(row[2] != "CLEAN" for row in risky),
        "blocked": sum(row[2] == "BLOCKED" for row in risky), "warned": sum(row[2] == "WARNING" for row in risky),
        "clean": len(harmless), "clean_blocked": sum(row[2] == "BLOCKED" for row in harmless),
        "clean_warned": sum(row[2] == "WARNING" for row in harmless),
        "exact": all(row[5] for row in rows),
        "median": statistics.median(times), "max": max(times),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure RAN Guard against EM-12")
    parser.add_argument("--stop", nargs="*", default=[], help="files that must be blocked or warned")
    parser.add_argument("--clean", nargs="*", default=[], help="files that must be clean")
    args = parser.parse_args()
    missing = [path for path in args.stop + args.clean if not Path(path).is_file()]
    if missing:
        print("File not found: " + ", ".join(missing))
        return 2
    result = run(args.stop, args.clean)

    print(f"{'file':<34} {'expected':<9} {'verdict':<8} {'seconds':>7}  reasons")
    for name, expected, verdict, codes, seconds, ok in result["rows"]:
        mark = "" if ok else "   <-- not as expected"
        print(f"{name[:34]:<34} {expected:<9} {verdict:<8} {seconds:>7.2f}  {', '.join(codes) or '-'}{mark}")
    met = result["stopped"] == result["risky"] and result["clean_blocked"] == 0
    print()
    print(f"Risky files stopped : {result['stopped']} of {result['risky']} "
          f"(blocked {result['blocked']}, warned {result['warned']})   target: all")
    print(f"Clean files blocked : {result['clean_blocked']} of {result['clean']}   target: 0 "
          f"(warned: {result['clean_warned']})")
    print(f"Every verdict as expected: {'yes' if result['exact'] else 'no'}")
    print(f"Scan time           : median {result['median']:.2f} s, longest {result['max']:.2f} s")
    print(f"EM-12               : {'MET' if met else 'NOT MET'}")
    return 0 if met else 1


if __name__ == "__main__":
    sys.exit(main())
