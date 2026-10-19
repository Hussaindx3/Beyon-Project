"""Let RAN Guard open file types, so that a double-click scans the file first.

    python -m guard.assoc install .xlsx .docx      (or: install all)
    python -m guard.assoc uninstall .xlsx          (or: uninstall all)

Windows protects the default program of every file type: no program may make itself the default.
So "install" only registers RAN Guard as a program that can open the type, and remembers which
program opened it before (Excel, for example). The user then picks RAN Guard once, in
"Open with > Choose another app > Always". RAN Guard opens a clean file with the remembered
program (guard/launch.py), never through the default again, so it cannot call itself in a loop.
Program files (.exe) are left alone: changing how Windows starts programs would be dangerous.
Only this user's part of the registry (HKEY_CURRENT_USER) is changed.
"""
import contextlib
import sys
import winreg
from pathlib import Path

PROGID = "RANGuard.ScanFirst"
CLASSES = r"Software\Classes"
ORIGINALS = r"Software\RANGuard\OriginalProgIds"       # file type -> program class that opened it before
FILE_EXTS = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{}"
HKCU = winreg.HKEY_CURRENT_USER
# Types that arrive by e-mail or download and can carry macros or hidden content
RISKY = [".xlsx", ".xlsm", ".xls", ".docx", ".docm", ".doc", ".pptx", ".pptm", ".ppt", ".pdf", ".zip"]


def current_progid(ext: str) -> str | None:
    """The program class that opens this type now: the user's own choice first, else the system's."""
    for choice in ("UserChoiceLatest", "UserChoice"):   # newer Windows 11 versions use UserChoiceLatest
        with contextlib.suppress(FileNotFoundError):
            with winreg.OpenKey(HKCU, FILE_EXTS.format(ext) + "\\" + choice) as key:
                return winreg.QueryValueEx(key, "ProgId")[0]
    with contextlib.suppress(FileNotFoundError):
        with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, ext) as key:
            return winreg.QueryValueEx(key, "")[0] or None
    return None


def original_progid(ext: str) -> str | None:
    """The program class remembered at install time for this type."""
    with contextlib.suppress(FileNotFoundError):
        with winreg.OpenKey(HKCU, ORIGINALS) as key:
            return winreg.QueryValueEx(key, ext)[0]
    return None


def install(ext: str) -> None:
    before = current_progid(ext)
    if before and before != PROGID:                    # never remember RAN Guard as the original
        with winreg.CreateKey(HKCU, ORIGINALS) as key:
            winreg.SetValueEx(key, ext, 0, winreg.REG_SZ, before)
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    with winreg.CreateKey(HKCU, rf"{CLASSES}\{PROGID}") as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, "File scanned by RAN Guard before opening")
    with winreg.CreateKey(HKCU, rf"{CLASSES}\{PROGID}\shell\open\command") as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, f'"{pythonw}" -m guard.app "%1"')
    with winreg.CreateKey(HKCU, rf"{CLASSES}\{ext}\OpenWithProgids") as key:
        winreg.SetValueEx(key, PROGID, 0, winreg.REG_NONE, b"")
    print(f"{ext}: RAN Guard can open it now (before: {before or 'nothing'})")


def uninstall(ext: str) -> None:
    with contextlib.suppress(FileNotFoundError):
        with winreg.OpenKey(HKCU, rf"{CLASSES}\{ext}\OpenWithProgids", 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, PROGID)
    with contextlib.suppress(FileNotFoundError):
        with winreg.OpenKey(HKCU, ORIGINALS, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, ext)
    print(f"{ext}: RAN Guard removed. Pick the usual program again in Open with > Always.")


if __name__ == "__main__":
    actions = {"install": install, "uninstall": uninstall}
    if len(sys.argv) < 3 or sys.argv[1] not in actions:
        print("Usage: python -m guard.assoc install|uninstall .xlsx [.docx ...] | all")
        sys.exit(2)
    types = RISKY if sys.argv[2:] == ["all"] else [t.lower() for t in sys.argv[2:]]
    for file_type in types:
        if not file_type.startswith(".") or file_type in (".exe", ".dll", ".bat", ".cmd", ".com"):
            print(f"{file_type}: skipped (not a document type)")
            continue
        actions[sys.argv[1]](file_type)
