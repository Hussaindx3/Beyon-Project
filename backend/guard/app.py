"""RAN Guard's front door: what Windows runs on a double-click or "Scan with RAN Guard", and what the
installer runs.

    RAN Guard.exe <file>          scan the file and show the window
    RAN Guard.exe --install       add the right-click entry, the file types and the Downloads
                                  watcher at sign-in (installer)
    RAN Guard.exe --uninstall     remove everything again (uninstaller)
    RAN Guard.exe --watch         watch the Downloads folder (started at sign-in, guard/watch.py)
    RAN Guard.exe --link [<link>] check a link without opening it (Start menu: "Check a link")
    RAN Guard.exe --connect <server> <token-file> <certificate-file|system> [<access-file>]
                                  send blocked files to the framework's dashboard (guard/report.py)
    RAN Guard.exe                 short help, with a button to the Default apps settings

pythonw and the built program have no console, so every error would be invisible. Every start and
every error is written to %LOCALAPPDATA%\\RANGuard\\guard.log, and an error is shown in a message box.
"""
import contextlib
import ctypes
import os
import runpy
import sys
import traceback
from datetime import datetime
from pathlib import Path

from guard.entry import resource

LOG = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "RANGuard" / "guard.log"
MB_ICONERROR, MB_ICONINFO, MB_YESNO, IDYES = 0x10, 0x40, 0x04, 6
DEFAULT_APPS = "ms-settings:defaultapps"          # Settings > Apps > Default apps
HELP = ("RAN Guard scans files before they open.\n\n"
        "Right-click any file and choose \"Scan with RAN Guard\".\n"
        "To scan Office, PDF and ZIP files on every double-click, turn RAN Guard on in "
        "Settings > Apps > Default apps > RAN Guard.\n\nOpen those settings now?")


def log(line: str) -> None:
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {line}\n")


def message(text: str, flags: int) -> int:
    return ctypes.windll.user32.MessageBoxW(None, text, "RAN Guard", flags)


def use_our_icon() -> None:
    """Every RAN Guard window shows the shield icon, without changing window.py."""
    ico = resource("ran_guard.ico")
    if not ico.exists():
        return
    import tkinter
    original = tkinter.Tk.__init__

    def init(self, *args, **kwargs):
        original(self, *args, **kwargs)
        with contextlib.suppress(tkinter.TclError):
            self.iconbitmap(default=str(ico))
    tkinter.Tk.__init__ = init


def main() -> None:
    args = sys.argv[1:]
    log(f"start {args}")
    # No console: sys.stdout and sys.stderr are None, and a library that writes to them (oletools
    # sets up coloured console output) would crash. Output is dropped, warnings go to the log.
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = LOG.open("a", encoding="utf-8")
    try:
        if args in (["--install"], ["--uninstall"]):
            from guard import assoc, shell, watch
            if args == ["--install"]:
                shell.install()
                assoc.install_all()
                watch.install_autostart()
            else:
                shell.uninstall()
                assoc.uninstall_all()
                watch.uninstall_autostart()
            log(f"done {args[0]}")
        elif args == ["--watch"]:
            use_our_icon()
            from guard import watch
            watch.run()                          # returns at once when a watcher already runs
        elif args[:1] == ["--link"] and len(args) <= 2:
            use_our_icon()
            from guard.window import link_main
            link_main(args[1] if len(args) == 2 else "")
            log("link_checked")                     # never the link itself: it can hold names or tokens
        elif len(args) in (4, 5) and args[0] == "--connect":
            from guard.report import SYSTEM, connect
            try:
                connect(args[1], Path(args[2]), SYSTEM if args[3].lower() == SYSTEM else Path(args[3]),
                        Path(args[4]) if len(args) == 5 else None)
            except (ValueError, OSError) as problem:           # a wrong file or address: say what to fix
                log(f"connect_failed {type(problem).__name__}")
                message(f"RAN Guard is not connected.\n\n{problem}", MB_ICONERROR)
                return
            log(f"connected server={args[1]}")
            message(f"RAN Guard now reports blocked files to {args[1]}.\n\n"
                    "Delete the device token file (and the access file) now: RAN Guard keeps its own encrypted "
                    "copy.", MB_ICONINFO)
        elif not args:
            if message(HELP, MB_ICONINFO | MB_YESNO) == IDYES:
                # A fixed address of a Windows settings page, not a program (Bandit B606 reviewed 20 Oct)
                os.startfile(DEFAULT_APPS)  # nosec B606
        else:
            use_our_icon()
            import guard.window as window      # a plain import, so the build tool packs it in
            if hasattr(window, "main"):
                window.main()
            else:
                runpy.run_module("guard.window", run_name="__main__", alter_sys=True)
    except SystemExit:
        raise
    except BaseException:
        log("error\n" + traceback.format_exc())
        message(f"RAN Guard could not finish.\nDetails: {LOG}", MB_ICONERROR)


if __name__ == "__main__":
    main()
