"""python -m guard.window <file>: the RAN Guard window. Scans the file, shows every check and the
verdict, and opens the file only when it is safe to.
"""
import os
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox

from guard.identify import sha256_of
from guard.scan import ScanReport, scan_file

FONT = "Segoe UI"
COLOURS = {   # status: (text colour, background colour)
    "ok": ("#3B6D11", "#EAF3DE"), "warn": ("#854F0B", "#FAEEDA"), "block": ("#A32D2D", "#FCEBEB"),
}
ICONS = {"ok": "✓", "warn": "!", "block": "✕"}
VERDICTS = {  # verdict: (status colour, title, message)
    "CLEAN": ("ok", "Clean", "No problem found. The file can be opened."),
    "WARNING": ("warn", "Be careful", "Open it only if you trust where it came from."),
    "BLOCKED": ("block", "Blocked", "This file was not opened, to protect your computer."),
}


def size_text(size: int) -> str:
    if size < 1024:
        return f"{size:,} bytes"
    return f"{size / 1024:,.0f} KB" if size < 1024 ** 2 else f"{size / 1024 ** 2:,.1f} MB"


class GuardWindow:
    def __init__(self, root: tk.Tk, path: Path):
        self.root, self.path, self.report = root, path, None
        root.title("RAN Guard")
        root.configure(bg="white", padx=18, pady=14)
        root.resizable(False, False)
        tk.Label(root, text="RAN Guard · scanned before opening", font=(FONT, 9),
                 fg="#5F5E5A", bg="white").pack(anchor="w")
        tk.Label(root, text=path.name, font=(FONT, 13, "bold"), bg="white").pack(anchor="w", pady=(6, 0))
        self.meta = tk.Label(root, text="Scanning…", font=("Consolas", 9), fg="#5F5E5A", bg="white")
        self.meta.pack(anchor="w")
        self.body = tk.Frame(root, bg="white")
        self.body.pack(fill="x", pady=10)
        # The scan runs in the background so the window appears at once
        threading.Thread(target=self._scan, daemon=True).start()

    def _scan(self):
        try:
            report = scan_file(self.path)
        except OSError as error:                       # the file vanished or cannot be read
            self.root.after(0, self._failed, error)
            return
        self.root.after(0, self._show, report)

    def _failed(self, error: OSError):
        self.meta.config(text=f"The file could not be read ({type(error).__name__}).")
        tk.Button(self.root, text="Close", width=12, command=self.root.destroy).pack(anchor="e")

    def _show(self, report: ScanReport):
        self.report = report
        sha = report.sha256
        self.meta.config(text=f"SHA-256 {sha[:8]}\u2026{sha[-8:]} \u00b7 {size_text(report.size)}")
        for check in report.checks:
            row = tk.Frame(self.body, bg="white")
            row.pack(fill="x", pady=2)
            colour = COLOURS[check.status][0]
            tk.Label(row, text=ICONS[check.status], font=(FONT, 11, "bold"), fg=colour, bg="white",
                     width=2).pack(side="left", anchor="n")
            tk.Label(row, text=check.name, font=(FONT, 10), width=10, anchor="w",
                     bg="white").pack(side="left", anchor="n")
            tk.Label(row, text=check.detail, font=(FONT, 10), fg=colour if check.status != "ok" else "#444441",
                     bg="white", wraplength=330, justify="left").pack(side="left", anchor="w")

        status, title, message = VERDICTS[report.verdict]
        text_colour, bg_colour = COLOURS[status]
        banner = tk.Frame(self.root, bg=bg_colour, padx=12, pady=8)
        banner.pack(fill="x", pady=(4, 12))
        tk.Label(banner, text=title, font=(FONT, 11, "bold"), fg=text_colour, bg=bg_colour).pack(anchor="w")
        tk.Label(banner, text=message, font=(FONT, 10), fg=text_colour, bg=bg_colour).pack(anchor="w")

        buttons = tk.Frame(self.root, bg="white")
        buttons.pack(fill="x")
        tk.Button(buttons, text="Close", width=12, command=self.root.destroy).pack(side="right")
        if report.verdict == "CLEAN":
            tk.Button(buttons, text="Open", width=12, command=self._open).pack(side="right", padx=6)
        elif report.verdict == "WARNING":
            tk.Button(buttons, text="Open anyway", width=12, command=self._open).pack(side="right", padx=6)

    def _open(self):
        # The file must still be the one that was scanned: it could have been swapped in the meantime
        if sha256_of(self.path) != self.report.sha256:
            messagebox.showerror("RAN Guard", "The file changed after the scan. Scan it again.")
            return
        if hasattr(os, "startfile"):                   # Windows: open with the file's usual program
            os.startfile(self.path)                    # nosec B606 - opened only after a clean scan
        self.root.destroy()


def main():
    if len(sys.argv) != 2:
        print("Usage: python -m guard.window <file>")
        sys.exit(2)
    root = tk.Tk()
    GuardWindow(root, Path(sys.argv[1]))
    root.mainloop()


if __name__ == "__main__":
    main()
