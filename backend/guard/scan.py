"""One call that runs every check on a file and gives the verdict.

Used by the command line (python -m guard) and by the window (python -m guard.window), so both
always show the same result.
"""
from dataclasses import dataclass, field
from pathlib import Path

from guard.identify import real_type, sha256_of
from guard.antivirus import scan_with_defender
from guard.content import check_content
from guard.macros import check_macros
from guard.report import report_async

PROGRAM_NAMES = {".exe", ".dll"}      # a program is expected to carry one of these names
TYPE_NAMES = {
    "zip": "ZIP package (Office file or archive)", "ole": "Older Office file", "exe": "Windows program",
    "pdf": "PDF document", "png": "PNG image", "text": "Text", "empty": "Empty file",
    "unknown": "Unknown binary file",
}


@dataclass
class Check:
    name: str          # what was checked
    status: str        # "ok", "warn" or "block"
    detail: str        # the result in plain words
    code: str = ""     # reason code sent to the framework (app/guard_reports.py), never free text


@dataclass
class ScanReport:
    path: Path
    size: int
    sha256: str
    kind: str
    checks: list[Check] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        statuses = {check.status for check in self.checks}
        if "block" in statuses:
            return "BLOCKED"
        return "WARNING" if "warn" in statuses else "CLEAN"


def scan_file(path: Path) -> ScanReport:
    path = Path(path)
    kind = real_type(path)
    report = ScanReport(path, path.stat().st_size, sha256_of(path), kind)

    # 1. What the file really is, against what its name says
    if kind == "exe" and path.suffix.lower() not in PROGRAM_NAMES:
        report.checks.append(Check("Real type", "block",
                                   f"A Windows program disguised as '{path.suffix or 'no extension'}'",
                                   "disguised_program"))
    elif kind == "exe":
        report.checks.append(Check("Real type", "warn",
                                   "A Windows program: run it only if you trust where it came from", "program"))
    else:
        report.checks.append(Check("Real type", "ok", TYPE_NAMES.get(kind, kind)))

    # 2. Macros (Office files are ZIP or OLE packages)
    if kind in ("zip", "ole"):
        macros = check_macros(path)
        if macros.unreadable:
            report.checks.append(Check("Macros", "block",
                                       "The Office file is damaged and could not be checked safely",
                                       "damaged_office"))
        elif macros.has_macros:
            why = "; ".join(macros.reasons) or "it does not start by itself"
            report.checks.append(Check("Macros", "block",
                                       f"Contains macros, not allowed by company policy. {why}", "macros"))
        else:
            report.checks.append(Check("Macros", "ok", "None"))

    # 3. Content rules (YARA, guard/rules): risky parts that are not macros, inside ZIP packages
    if kind == "zip":
        content = check_content(path)
        for hit in content.hits:
            report.checks.append(Check("Content rules", hit.severity, hit.description, hit.code))
        if content.unchecked:
            report.checks.append(Check("Content rules", "block",
                                       "Could not be fully checked: too large to unpack safely, damaged, "
                                       "or protected by a password", "content_unchecked"))
        if not content.hits and not content.unchecked:
            report.checks.append(Check("Content rules", "ok", f"Nothing found ({content.rule_count} rules)"))

    # 4. Antivirus (Windows Defender), for every file type
    av = scan_with_defender(path)
    if av.status == "threat":
        report.checks.append(Check("Antivirus", "block", av.detail, "malware"))
    elif av.status == "unavailable":
        report.checks.append(Check("Antivirus", "warn", av.detail, "antivirus_unavailable"))
    else:
        report.checks.append(Check("Antivirus", "ok", av.detail))

    # 5. Tell the framework about blocked and suspicious files (in the background, if connected)
    report_async(report)
    return report
