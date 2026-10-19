"""python -m guard <file>: scan a file from the command line (the window: python -m guard.window <file>)."""
import sys
from pathlib import Path

from guard.scan import scan_file

report = scan_file(Path(sys.argv[1]))
print("file     :", report.path.name)
print("type     :", report.kind)
print("sha256   :", report.sha256)
for check in report.checks:
    print(f"{check.name:<9}: [{check.status}] {check.detail}")
print("verdict  :", report.verdict)
