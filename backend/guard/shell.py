"""Add or remove "Scan with RAN Guard" in the right-click menu of every file.

    python -m guard.shell install      adds the menu entry
    python -m guard.shell uninstall    removes it again

Only the current user's part of the registry (HKEY_CURRENT_USER) is changed: no administrator
rights are needed, nothing changes for other users, and uninstall leaves nothing behind.
"""
import contextlib
import sys
import winreg
from pathlib import Path

KEY = r"Software\Classes\*\shell\RANGuard"
LABEL = "Scan with RAN Guard"


def command() -> str:
    """The command Windows runs. Both paths are in quotes: an unquoted path with spaces is a
    known Windows weakness (another program could be run in its place)."""
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    return f'"{pythonw}" -m guard.window "%1"'


def install() -> None:
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, KEY) as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, LABEL)
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, KEY + r"\command") as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, command())
    print(f'Added "{LABEL}" to the right-click menu.')
    print("Command:", command())


def uninstall() -> None:
    for sub_key in (KEY + r"\command", KEY):       # a key can only be deleted once it is empty
        with contextlib.suppress(FileNotFoundError):
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub_key)
    print(f'Removed "{LABEL}" from the right-click menu.')


if __name__ == "__main__":
    actions = {"install": install, "uninstall": uninstall}
    if len(sys.argv) != 2 or sys.argv[1] not in actions:
        print("Usage: python -m guard.shell install | uninstall")
        sys.exit(2)
    actions[sys.argv[1]]()
