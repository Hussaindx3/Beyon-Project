"""Let RAN Guard open file types, so that a double-click scans the file first.

    python -m guard.assoc install .xlsx .docx      (or: install all)
    python -m guard.assoc uninstall .xlsx          (or: uninstall all)

Windows protects the default program of every file type: no program may make itself the default.
So "install" registers RAN Guard as a program that can open the type, remembers which program
opened it before (Excel, for example), and lists RAN Guard in Settings > Apps > Default apps, where
the user turns it on once for every type. RAN Guard opens a clean file with the remembered program
(guard/launch.py), never through the default again, so it cannot call itself in a loop.
Program files (.exe) are left alone: changing how Windows starts programs would be dangerous.
Only this user's part of the registry (HKEY_CURRENT_USER) is changed.
"""
import contextlib
import sys
import winreg

from guard.entry import command, icon_value

PROGID = "RANGuard.ScanFirst"
APP_NAME = "RAN Guard"
CLASSES = r"Software\Classes"
ORIGINALS = r"Software\RANGuard\OriginalProgIds"       # file type -> program class that opened it before
CAPABILITIES = r"Software\RANGuard\Capabilities"       # what Settings > Default apps shows for RAN Guard
REGISTERED = r"Software\RegisteredApplications"
FILE_EXTS = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{}"
HKCU = winreg.HKEY_CURRENT_USER
# Types that arrive by e-mail or download and can carry macros or hidden content
RISKY = [".xlsx", ".xlsm", ".xls", ".docx", ".docm", ".doc", ".pptx", ".pptm", ".ppt", ".pdf", ".zip"]
NEVER = {".exe", ".dll", ".bat", ".cmd", ".com", ".msi", ".lnk"}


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


def _delete_tree(root, path: str) -> None:
    """Delete a registry key and everything under it (winreg can only delete empty keys)."""
    with contextlib.suppress(FileNotFoundError):
        with winreg.OpenKey(root, path) as key:
            children = []
            with contextlib.suppress(OSError):
                for index in range(1024):
                    children.append(winreg.EnumKey(key, index))
        for child in children:
            _delete_tree(root, path + "\\" + child)
        winreg.DeleteKey(root, path)


def _register_class() -> None:
    with winreg.CreateKey(HKCU, rf"{CLASSES}\{PROGID}") as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, "File scanned by RAN Guard before opening")
    if icon_value():
        with winreg.CreateKey(HKCU, rf"{CLASSES}\{PROGID}\DefaultIcon") as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, icon_value())
    with winreg.CreateKey(HKCU, rf"{CLASSES}\{PROGID}\shell\open\command") as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, command())


def install(ext: str) -> None:
    before = current_progid(ext)
    if before and before != PROGID:                    # never remember RAN Guard as the original
        with winreg.CreateKey(HKCU, ORIGINALS) as key:
            winreg.SetValueEx(key, ext, 0, winreg.REG_SZ, before)
    _register_class()
    with winreg.CreateKey(HKCU, rf"{CLASSES}\{ext}\OpenWithProgids") as key:
        winreg.SetValueEx(key, PROGID, 0, winreg.REG_NONE, b"")
    with winreg.CreateKey(HKCU, CAPABILITIES + r"\FileAssociations") as key:
        winreg.SetValueEx(key, ext, 0, winreg.REG_SZ, PROGID)
    print(f"{ext}: RAN Guard can open it now (before: {before or 'nothing'})")


def uninstall(ext: str) -> None:
    for path, name in ((rf"{CLASSES}\{ext}\OpenWithProgids", PROGID), (ORIGINALS, ext),
                       (CAPABILITIES + r"\FileAssociations", ext)):
        with contextlib.suppress(FileNotFoundError):
            with winreg.OpenKey(HKCU, path, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, name)
    print(f"{ext}: RAN Guard removed. Pick the usual program again in Open with > Always.")


def register_app() -> None:
    """List RAN Guard in Settings > Apps > Default apps, so all types are turned on from one page."""
    with winreg.CreateKey(HKCU, CAPABILITIES) as key:
        winreg.SetValueEx(key, "ApplicationName", 0, winreg.REG_SZ, APP_NAME)
        winreg.SetValueEx(key, "ApplicationDescription", 0, winreg.REG_SZ,
                          "Scans files before they open: real type, macros and Windows Defender")
    with winreg.CreateKey(HKCU, REGISTERED) as key:
        winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, CAPABILITIES)


def install_all() -> None:
    for ext in RISKY:
        install(ext)
    register_app()


def uninstall_all() -> None:
    for ext in RISKY:
        uninstall(ext)
    with contextlib.suppress(FileNotFoundError):
        with winreg.OpenKey(HKCU, REGISTERED, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, APP_NAME)
    _delete_tree(HKCU, r"Software\RANGuard")
    _delete_tree(HKCU, rf"{CLASSES}\{PROGID}")


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in ("install", "uninstall"):
        print("Usage: python -m guard.assoc install|uninstall .xlsx [.docx ...] | all")
        sys.exit(2)
    if sys.argv[2:] == ["all"]:
        install_all() if sys.argv[1] == "install" else uninstall_all()
        sys.exit(0)
    for file_type in (t.lower() for t in sys.argv[2:]):
        if not file_type.startswith(".") or file_type in NEVER:
            print(f"{file_type}: skipped (not a document type)")
            continue
        install(file_type) if sys.argv[1] == "install" else uninstall(file_type)
