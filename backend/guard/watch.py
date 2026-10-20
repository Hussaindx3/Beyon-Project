"""RAN Guard watches the Downloads folder: every new file is scanned as soon as it has finished
downloading, before anyone opens it. A blocked or suspicious file brings up the RAN Guard window at
once, so the warning comes before the double-click, and the framework's dashboard is told (as for
every scan, guard/report.py).

    RAN Guard.exe --watch            started by Windows at every sign-in (added by --install)
    python -m guard.watch [folder]   in the lab (default: this user's Downloads folder)

How it works, and why:
* the folder is looked at every 2 seconds (polling): simple, needs no extra library, and a scan
  takes longer than that anyway;
* a file is scanned only when it is finished: its name is not a browser's temporary name
  (.crdownload, .part ...) and its size and time did not change between two looks;
* files already in the folder when watching starts are not scanned (a double-click still scans
  them); a file downloaded again under the same name is scanned again;
* one watcher per user (a named mutex), so the same file never pops up twice;
* clean files stay quiet: a window for every clean file would teach users to click windows away
  without reading them (alert fatigue). Only BLOCKED and WARNING open the window;
* the watcher only reads: it never moves, renames or deletes a user's file.
"""
import contextlib
import ctypes
import os
import queue
import sys
import threading
import uuid
from pathlib import Path

POLL_MS = 2000
# Names a browser gives a file while it is still downloading: Chrome and Edge (.crdownload),
# Firefox (.part), Opera (.opdownload), Safari (.download), older browsers (.partial, .tmp)
PARTIAL = {".crdownload", ".part", ".opdownload", ".download", ".partial", ".tmp"}
SKIP = {"desktop.ini", "thumbs.db"}                  # Windows' own folder files
MUTEX = "Local\\RANGuardWatch"                       # Local\ = this user's session only
ERROR_ALREADY_EXISTS = 183
DOWNLOADS = uuid.UUID("374DE290-123F-4565-9164-39C4925E467B")    # Windows' ID of the Downloads folder
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"       # programs started at sign-in
RUN_VALUE = "RAN Guard"


def is_candidate(name: str) -> bool:
    """False for names that are never a finished download."""
    lower = name.lower()
    if lower in SKIP or lower.startswith("~$"):      # ~$ = Office's lock file of an open document
        return False
    return Path(lower).suffix not in PARTIAL


def snapshot(folder: Path) -> dict[str, tuple[int, int]] | None:
    """Every finished-looking file in the folder: name -> (size, last change). None when the folder
    cannot be read right now, so a short outage does not make every file look new."""
    files = {}
    try:
        with os.scandir(folder) as entries:
            for entry in entries:
                if not is_candidate(entry.name):
                    continue
                with contextlib.suppress(OSError):    # the file vanished between listing and looking
                    if entry.is_file(follow_symlinks=False):
                        info = entry.stat(follow_symlinks=False)
                        if info.st_size:              # an empty file cannot carry anything
                            files[entry.name] = (info.st_size, info.st_mtime_ns)
    except OSError:
        return None
    return files


class Tracker:
    """Decides which files are new and finished. Pure logic (no disk), so it is tested on its own."""

    def __init__(self, existing: dict[str, tuple[int, int]]):
        self.done = dict(existing)    # name -> state already scanned, or there when watching started
        self.waiting = {}             # name -> state seen once, not yet confirmed unchanged

    def update(self, now: dict[str, tuple[int, int]]) -> list[str]:
        """The names to scan now: new or changed files whose state is the same as at the last look."""
        ready = []
        for name, state in now.items():
            if self.done.get(name) == state:
                continue
            if self.waiting.get(name) == state:      # unchanged for one look: the download finished
                ready.append(name)
                self.done[name] = state
                del self.waiting[name]
            else:                                    # new, or still growing: look again next time
                self.waiting[name] = state
        for table in (self.done, self.waiting):     # forget files that were deleted or renamed
            for name in [name for name in table if name not in now]:
                del table[name]
        return ready


def downloads_folder() -> Path:
    """This user's Downloads folder, also when it was moved (to another drive, for example)."""
    with contextlib.suppress(AttributeError, OSError):
        guid = (ctypes.c_ubyte * 16).from_buffer_copy(DOWNLOADS.bytes_le)
        path = ctypes.c_wchar_p()
        if ctypes.windll.shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(path)) == 0:
            try:
                return Path(path.value)
            finally:
                ctypes.windll.ole32.CoTaskMemFree(path)
    return Path.home() / "Downloads"


def only_one():
    """Hold a named mutex while the watcher runs: a second watcher finds it and stops. Returns the
    handle (keep it), or None when a watcher already runs."""
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    handle = kernel32.CreateMutexW(None, False, MUTEX)
    if not handle or ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
        return None
    return handle


def install_autostart() -> None:
    """Start the watcher at every sign-in of this user (HKEY_CURRENT_USER: no admin rights)."""
    import winreg
    from guard.entry import command
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
        winreg.SetValueEx(key, RUN_VALUE, 0, winreg.REG_SZ, command("--watch"))


def uninstall_autostart() -> None:
    import winreg
    with contextlib.suppress(FileNotFoundError):
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, RUN_VALUE)


def run(folder: Path | None = None, verbose: bool = False) -> bool:
    """Watch the folder until the user signs out. False when a watcher already runs."""
    import tkinter as tk
    from guard.app import log
    from guard.scan import scan_file
    from guard.window import GuardWindow, centre

    class AlertWindow(GuardWindow):
        """The usual RAN Guard window, showing the scan the watcher already made: the file is
        scanned and reported once, not twice."""

        def __init__(self, window, report):
            self.ready = report
            super().__init__(window, report.path)

        def _scan(self):                             # GuardWindow calls this in its background thread
            self.root.after(0, self._show, self.ready)

    folder = Path(folder) if folder else downloads_folder()
    handle = only_one()
    if handle is None:
        log("watch already_running")
        return False
    with contextlib.suppress(AttributeError, OSError):   # sharp text on scaled screens (as window.py)
        ctypes.windll.shcore.SetProcessDpiAwareness(1)

    root = tk.Tk()
    root.withdraw()                                  # the watcher itself has no window
    tracker = Tracker(snapshot(folder) or {})
    todo, alerts = queue.Queue(), queue.Queue()
    log(f"watch start files={len(tracker.done)}")
    if verbose:
        print(f"Watching {folder} (close this window to stop)")

    def worker():
        """Scans one file at a time, in the background, so the folder is still looked at meanwhile."""
        while True:
            path = todo.get()
            try:
                report = scan_file(path)
            except OSError:                          # deleted or locked before the scan
                continue
            except Exception as problem:             # one bad file must not stop the watcher
                log(f"watch scan_error {type(problem).__name__}")
                continue
            log(f"watch {report.verdict} kind={report.kind} sha256={report.sha256[:12]}")
            if verbose:
                print(f"{report.verdict:8} {path.name}")
            if report.verdict != "CLEAN":
                alerts.put(report)

    def alert(report):
        window = tk.Toplevel(root)
        AlertWindow(window, report)
        window.title("RAN Guard: new download")
        centre(window)
        # On top when it appears, so the warning is not missed, then a normal window again
        window.attributes("-topmost", True)
        window.after(1000, lambda: window.attributes("-topmost", False))

    def tick():
        now = snapshot(folder)
        if now is not None:
            for name in tracker.update(now):
                todo.put(folder / name)
        while not alerts.empty():
            alert(alerts.get())
        root.after(POLL_MS, tick)

    threading.Thread(target=worker, daemon=True).start()
    root.after(POLL_MS, tick)
    root.mainloop()
    return True


if __name__ == "__main__":
    if not run(sys.argv[1] if len(sys.argv) > 1 else None, verbose=True):
        print("RAN Guard is already watching (only one watcher runs at a time).")
