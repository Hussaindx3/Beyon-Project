"""One call that runs every check on a file and gives the verdict.

Used by the command line (python -m guard), by the window (python -m guard.window) and, without the
antivirus and the report, by the dashboard's "Check a file" page on the server (app/file_scan.py), so
all of them always show the same result for the same file.
"""
from dataclasses import dataclass, field
from pathlib import Path

from guard.identify import PROGRAM_NAMES, RUNS_CODE, TYPE_NAMES, real_type, sha256_of
from guard.antivirus import scan_with_defender
from guard.content import check_content
from guard.documents import check_pdf, check_rtf
from guard.macros import check_macros
from guard.officelinks import OfficeLink, internet_shortcut
from guard.report import report_async
from quality.links import check_link


# BLOCKED only because the file could not be fully checked (too large to unpack within the limits, damaged, or
# protected by a password): nothing harmful was found, the check simply could not finish. The user may open such a
# file anyway after typing a confirmation, and the Admin is told (DC-52). Every other reason to block (malware, a
# disguised program, macros, a dangerous link, a launch action ...) is final.
OPEN_ANYWAY = {"content_unchecked"}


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

    @property
    def can_open_anyway(self) -> bool:
        """BLOCKED only because it could not be fully checked (OPEN_ANYWAY), for no other reason."""
        blocking = {check.code for check in self.checks if check.status == "block"}
        return self.verdict == "BLOCKED" and bool(blocking) and blocking <= OPEN_ANYWAY


def judge_links(links: list[OfficeLink], shares_reported: bool) -> tuple[list, list]:
    """(blocked, to check): the reason text of each risky link, judged on its text alone
    (quality/links.py). A link the file loads by itself from the internet as soon as it opens is
    blocked: no click is needed (a remote template, MITRE ATT&CK T1221)."""
    blocked, to_check = [], []
    for link in links:
        result = check_link(link.target)
        if shares_reported and {r.code for r in result.reasons} <= {"network_share"}:
            continue                                   # the content rule has already blocked it
        if link.kind == "loads" and result.verdict != "BLOCK" and result.host:
            blocked.append(f"loads content from {result.host} as soon as it opens (a remote template or object)")
        elif result.verdict == "BLOCK":
            blocked.append(f"{result.host + ': ' if result.host else ''}{result.text}")
        elif result.verdict == "WARN":
            to_check.append(f"{result.host + ': ' if result.host else ''}{result.text}")
    return blocked, to_check


def link_summary(count: int, first: str) -> str:
    return f"{count} link{'s' if count > 1 else ''}. First: {first}"


def plural(count: int, word: str, many: str | None = None) -> str:
    """'1 link', '2 links'; a phrase whose plural is not word + s gives it: plural(n, 'program or script',
    'programs or scripts')."""
    return f"{count} {word if count == 1 else many or word + 's'}"


def link_checks(report: ScanReport, links: list[OfficeLink], shares_reported: bool = False) -> None:
    blocked, to_check = judge_links(links, shares_reported)
    if blocked:
        report.checks.append(Check("Links", "block", "Must not be opened: " + link_summary(len(blocked), blocked[0]),
                                   "dangerous_link"))
    if to_check:
        report.checks.append(Check("Links", "warn", "Check before opening: " + link_summary(len(to_check),
                                                                                            to_check[0]),
                                   "link_to_check"))
    if not blocked and not to_check:
        report.checks.append(Check("Links", "ok", f"{plural(len(links), 'link')}, none risky" if links
                                   else "No link found"))


def inside_checks(report: ScanReport, content) -> None:
    """Programs, scripts and archives inside a ZIP package (by extension, never by name)."""
    if content.disguised:
        report.checks.append(Check("Inside the package", "block",
                                   f"A Windows program disguised as '{content.disguised[0]}' inside the package",
                                   "disguised_program"))
    if content.programs:
        kinds = ", ".join(sorted(set(content.programs))[:5])
        report.checks.append(Check("Inside the package", "warn",
                                   f"Holds {plural(len(content.programs), 'program or script', 'programs or scripts')} "
                                   f"({kinds}): they run "
                                   "code when opened. Open them only if you expected them", "program_inside"))
    if content.archives:
        report.checks.append(Check("Inside the package", "warn",
                                   f"Holds {plural(content.archives, 'archive')} that RAN Guard does not open in "
                                   "turn: what is inside them was not checked", "archive_unchecked"))
    if not content.office and not (content.disguised or content.programs or content.archives):
        report.checks.append(Check("Inside the package", "ok", "No program, script or archive inside"))


def pdf_checks(report: ScanReport, path: Path) -> None:
    found = check_pdf(path)
    if found.launch:
        report.checks.append(Check("Active content", "block", "Can start a program or open another file on the "
                                   "computer (a Launch action)", "pdf_launch"))
    if found.javascript:
        report.checks.append(Check("Active content", "warn", "Holds JavaScript, code the PDF reader runs, possibly as "
                                   "soon as it opens. Open it only if you expected an interactive form",
                                   "pdf_javascript"))
    if found.embedded:
        report.checks.append(Check("Active content", "warn", "Another file is embedded inside: do not open it "
                                   "unless you expected it", "embedded_object"))
    if found.encrypted:
        report.checks.append(Check("Active content", "warn", "Encrypted: its links, and code packed inside it, could "
                                   "not be read", "pdf_encrypted"))
    if found.unchecked:
        report.checks.append(Check("Active content", "warn", "Not fully checked: too large to unpack safely",
                                   "pdf_unchecked"))
    if not (found.launch or found.javascript or found.embedded or found.encrypted or found.unchecked):
        report.checks.append(Check("Active content", "ok", "No script, launch action or embedded file"))
    if not found.encrypted:
        link_checks(report, found.links)


def rtf_checks(report: ScanReport, path: Path) -> None:
    found = check_rtf(path)
    if found.embedded:
        report.checks.append(Check("Active content", "warn", "An object is embedded in the document (a way RTF "
                                   "files carry programs): do not open it unless you expected it", "embedded_object"))
    else:
        report.checks.append(Check("Active content", "ok", "No embedded object"))
    link_checks(report, found.links)


def scan_file(path: Path, antivirus: bool = True, report_to_framework: bool = True) -> ScanReport:
    """Every check on one file. On a computer: with Windows Defender, and blocked or suspicious files are
    reported to the framework. On the server (app/file_scan.py) both are off: there is no Defender
    there, and the API logs the result itself."""
    path = Path(path)
    kind = real_type(path)
    suffix = path.suffix.lower()
    report = ScanReport(path, path.stat().st_size, sha256_of(path), kind)

    # 1. What the file really is, against what its name says
    if kind == "exe" and suffix not in PROGRAM_NAMES:
        report.checks.append(Check("Real type", "block",
                                   f"A Windows program disguised as '{path.suffix or 'no extension'}'",
                                   "disguised_program"))
    elif kind == "exe":
        report.checks.append(Check("Real type", "warn",
                                   "A Windows program: run it only if you trust where it came from", "program"))
    elif suffix in RUNS_CODE:
        report.checks.append(Check("Real type", "warn",
                                   f"A '{suffix}' file runs code or installs something when opened: open it only if "
                                   "you expected it from someone you trust", "runs_code"))
    elif kind == "archive":
        report.checks.append(Check("Real type", "warn",
                                   "A compressed archive that RAN Guard cannot open: what is inside was not checked",
                                   "archive_unchecked"))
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

    # 3. Content rules (YARA, guard/rules): risky parts that are not macros, inside ZIP packages, and the
    #    programs, scripts and archives a plain archive carries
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
        inside_checks(report, content)

    # 4. Links inside the file, or the target of an Internet shortcut (.url), never opened
    if kind == "zip" and not content.unchecked:
        link_checks(report, content.links, any(hit.code == "unc_link" for hit in content.hits))
    elif suffix == ".url":
        target = None
        if kind == "text":
            with path.open("rb") as shortcut:             # a shortcut is a few lines: read 64 KB at most
                text = shortcut.read(65536).decode("utf-8", errors="replace")
            target = internet_shortcut(text)
        link_checks(report, [OfficeLink(target, "hyperlink")] if target else [])

    # 5. What a PDF or an RTF document could do when it opens: scripts, launch actions, embedded files, links
    if kind == "pdf":
        pdf_checks(report, path)
    elif kind == "rtf":
        rtf_checks(report, path)

    # 6. Antivirus (Windows Defender), for every file type
    if antivirus:
        av = scan_with_defender(path)
        if av.status == "threat":
            report.checks.append(Check("Antivirus", "block", av.detail, "malware"))
        elif av.status == "unavailable":
            report.checks.append(Check("Antivirus", "warn", av.detail, "antivirus_unavailable"))
        else:
            report.checks.append(Check("Antivirus", "ok", av.detail))

    # 7. Tell the framework about blocked and suspicious files (in the background, if connected)
    if report_to_framework:
        report_async(report)
    return report
