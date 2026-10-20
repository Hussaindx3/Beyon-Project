"""How Windows starts RAN Guard: the built program (RAN Guard.exe) or, in the lab, Python."""
import sys
from pathlib import Path

FROZEN = getattr(sys, "frozen", False)       # True inside RAN Guard.exe (built with PyInstaller)


def command(argument: str = '"%1"') -> str:
    """The command line written into the registry. Every path is quoted (unquoted paths are a known
    Windows weakness)."""
    if FROZEN:
        return f'"{sys.executable}" {argument}'
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    return f'"{pythonw}" -m guard.app {argument}'


def icon_value() -> str:
    """Icon shown for files that RAN Guard opens: the program's own icon once it is built."""
    return f'"{sys.executable}",0' if FROZEN else ""


def resource(name: str) -> Path:
    """A file shipped with RAN Guard (the icon): inside the built program, or next to this module."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
    return base / name
