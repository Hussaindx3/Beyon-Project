"""What Windows runs on a double-click or on "Scan with RAN Guard": the window, never a silent failure.

pythonw (Python without a console) hides every error, so a crash looks like "nothing happens".
Here every start and every error is written to %LOCALAPPDATA%\\RANGuard\\guard.log, and an error
is also shown in a message box.
"""
import ctypes
import os
import runpy
import sys
import traceback
from datetime import datetime
from pathlib import Path

LOG = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "RANGuard" / "guard.log"
MB_ICONERROR = 0x10


def log(line: str) -> None:
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {line}\n")


def main() -> None:
    log(f"start {sys.argv[1:]}")
    # pythonw has no console: sys.stdout and sys.stderr are None, and a library that writes to them
    # (oletools sets up coloured console output, for example) would crash before the window opens.
    # Give them somewhere to write: output is dropped, warnings and errors go to the log.
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = LOG.open("a", encoding="utf-8")
    try:
        runpy.run_module("guard.window", run_name="__main__", alter_sys=True)
    except SystemExit:
        raise
    except BaseException:
        log("error\n" + traceback.format_exc())
        ctypes.windll.user32.MessageBoxW(None, f"RAN Guard could not start.\nDetails: {LOG}",
                                         "RAN Guard", MB_ICONERROR)


if __name__ == "__main__":
    main()
