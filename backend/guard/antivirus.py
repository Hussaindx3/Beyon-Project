"""Scan a file with Windows Defender (MpCmdRun), the antivirus already on every Windows PC.

RAN Guard does not store or ship any virus signatures of its own: it asks Defender, which every
Windows computer already has and updates daily. If Defender is missing, switched off or fails, the
file is reported as "could not be scanned", never as clean (a warning is safer than silence).

Two lessons from testing (20 Oct 2026):
* MpCmdRun needs a full path. With a relative one it answers "file not found" (exit code 2).
* Exit code 2 means "threat found" but also "the scan failed", so the verdict is read from
  Defender's own words ("found no threats", "found 1 threats"), not from the exit code alone.
"""
import os
import re
# Only Windows Defender's own program is run, never a shell (Bandit B404 reviewed 20 Oct)
import subprocess  # nosec B404
from dataclasses import dataclass
from pathlib import Path

TIMEOUT = 120          # seconds; a scan should never take longer than this


def defender_path() -> Path | None:
    """Where MpCmdRun.exe lives, or None if Defender is not installed."""
    tool = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Windows Defender" / "MpCmdRun.exe"
    return tool if tool.exists() else None


@dataclass
class AvResult:
    status: str        # "clean", "threat" or "unavailable"
    detail: str


def scan_with_defender(path: Path) -> AvResult:
    tool = defender_path()
    if tool is None:
        return AvResult("unavailable", "Windows Defender is not installed on this computer")
    target = Path(path).resolve()                      # full path, see the lesson above
    try:
        # -DisableRemediation: only report, do not delete, so the verdict is ours to act on
        # A fixed program with its full path; the file is one separate argument (Bandit B603 reviewed 20 Oct)
        proc = subprocess.run(  # nosec B603
            [str(tool), "-Scan", "-ScanType", "3", "-File", str(target), "-DisableRemediation"],
            capture_output=True, text=True, timeout=TIMEOUT, check=False)
    except OSError as error:
        return AvResult("unavailable", f"Windows Defender could not be run ({type(error).__name__})")
    except subprocess.TimeoutExpired:
        return AvResult("unavailable", "The antivirus scan took too long and was stopped")

    output = f"{proc.stdout}\n{proc.stderr}"
    if "found no threats" in output:
        return AvResult("clean", "No known malware (Windows Defender)")
    found = re.search(r"found (\d+) threats?", output)
    if found and int(found.group(1)) > 0:
        name = _threat_name(output)
        return AvResult("threat", f"Windows Defender detected malware{f': {name}' if name else ''}")
    failed = re.search(r"Failed with hr = (0x[0-9A-Fa-f]+)", output)
    reason = f"error {failed.group(1)}" if failed else f"code {proc.returncode}"
    return AvResult("unavailable", f"Windows Defender could not scan the file ({reason})")


def _threat_name(output: str) -> str:
    """The threat name from Defender's report line 'Threat     : <name>'."""
    for line in output.splitlines():
        if line.strip().startswith("Threat ") and ":" in line:
            return line.split(":", 1)[1].strip()
    return ""
