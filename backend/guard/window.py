"""python -m guard.window <file>: the RAN Guard window. Scans the file, shows every check and the
verdict, and opens the file only when it is safe to.

python -m guard.window --link [<link>]: the "Check a link" window. The link is judged on its text
alone (quality/links.py) and is never opened: the window has no Open button.
"""
import ctypes
import os
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

from guard.identify import sha256_of
from guard.scan import ScanReport, scan_file
from guard.launch import open_file
from guard.report import report_async
from quality.links import check_link


FONT = "Segoe UI"
# The dashboard's colours, so the tool looks like part of the same system (all pass WCAG AA contrast)
INK, MUTED, LINE, PAGE, TEAL, TEAL_DARK = "#12293b", "#4a5a68", "#dce3e7", "#f6f8f9", "#0b7a8c", "#08606e"
STATUS = {   # status: (text, background, accent). Accents are too light for text, hence a text colour
    "ok": ("#1f6236", "#e8f4ec", "#2f8a4c"),
    "warn": ("#7a5300", "#fdf4df", "#c98a04"),
    "block": ("#9b2a21", "#fbeceb", "#c2362b"),
}
ICONS = {"ok": "✓", "warn": "!", "block": "✕"}
LINK_VERDICTS = {  # link verdict: (status, title, what the user should do next)
    "ALLOW": ("ok", "Nothing risky found", "It is an encrypted web link to a normal name. Open it only if you "
                                          "expected it."),
    "WARN": ("warn", "Check it before opening", "Ask the sender, or type the address you know yourself."),
    "BLOCK": ("block", "Do not open it", "This link can run something on your computer or leak your sign-in. "
                                         "Report it to IT security."),
}
VERDICTS = {  # verdict: (status, title, what the user should do next)
    "CLEAN": ("ok", "Clean", "No problem found. You can open it."),
    "WARNING": ("warn", "Be careful", "Open it only if you trust where it came from."),
    "BLOCKED": ("block", "Blocked",
                "Not opened. If you expected this file, ask the sender for a clean copy."),
}


CONFIRM_WORD = "OPEN"                 # typed to open a file RAN Guard could not fully check (DC-52)
OPEN_ANYWAY_TEXT = (
    "RAN Guard found nothing harmful, but it could not check everything inside this file. Files are sometimes "
    "made very large, damaged or locked with a password on purpose, to hide something from scanners.",
    "Open it only if you know where it came from and you expected it. Your administrator will see that you "
    "opened it (its fingerprint, never its name).",
)


def confirmed(text: str) -> bool:
    """The confirmation word, typed by the person (spaces and capitals do not matter)."""
    return text.strip().upper() == CONFIRM_WORD


def size_text(size: int) -> str:
    if size < 1024:
        return f"{size:,} bytes"
    return f"{size / 1024:,.0f} KB" if size < 1024 ** 2 else f"{size / 1024 ** 2:,.1f} MB"


def button(parent: tk.Widget, text: str, command, primary: bool) -> tk.Button:
    """The coloured (primary) button is always the safe choice: a user in a hurry clicks it."""
    normal, hover = (TEAL, TEAL_DARK) if primary else ("white", PAGE)
    frame = tk.Frame(parent, bg=normal if primary else LINE, padx=1, pady=1)   # 1px border on secondary
    frame.pack(side="right", padx=(8, 0))
    widget = tk.Button(frame, text=text, command=command, font=(FONT, 10, "bold" if primary else "normal"),
                       bg=normal, fg="white" if primary else INK, activebackground=hover,
                       activeforeground="white" if primary else INK, relief="flat", bd=0,
                       cursor="hand2", padx=16, pady=6)
    widget.pack()
    widget.bind("<Enter>", lambda e: widget.config(bg=hover))
    widget.bind("<Leave>", lambda e: widget.config(bg=normal))
    return widget


def centre(root: tk.Tk) -> None:
    root.update_idletasks()
    x = (root.winfo_screenwidth() - root.winfo_reqwidth()) // 2
    y = (root.winfo_screenheight() - root.winfo_reqheight()) // 3
    root.geometry(f"+{x}+{y}")


class GuardWindow:
    def __init__(self, root: tk.Tk, path: Path):
        self.root, self.path, self.report = root, path, None
        root.title("RAN Guard")
        root.configure(bg="white", padx=20, pady=16)
        root.resizable(False, False)
        root.bind("<Escape>", lambda e: root.destroy())
        tk.Label(root, text="RAN Guard · scanned before opening", font=(FONT, 9),
                 fg=MUTED, bg="white").pack(anchor="w")
        tk.Label(root, text=path.name, font=(FONT, 13, "bold"), fg=INK,
                 bg="white").pack(anchor="w", pady=(4, 0))
        self.meta = tk.Label(root, text="Scanning…", font=("Consolas", 9), fg=MUTED, bg="white")
        self.meta.pack(anchor="w")
        self.body = tk.Frame(root, bg="white")
        self.body.pack(fill="x", pady=12)
        # A moving bar while the scan runs, so the window never looks frozen
        self.progress = ttk.Progressbar(self.body, mode="indeterminate", length=420)
        self.progress.pack(fill="x")
        self.progress.start(12)
        # The scan runs in the background so the window appears at once
        threading.Thread(target=self._scan, daemon=True).start()

    def _scan(self):
        try:
            report = scan_file(self.path)
        except OSError as error:                       # the file vanished or cannot be read
            self.root.after(0, self._failed, error)
            return
        self.root.after(0, self._show, report)

    def _stop_progress(self):
        self.progress.stop()
        self.progress.destroy()

    def _failed(self, error: OSError):
        self._stop_progress()
        self.meta.config(text=f"The file could not be read ({type(error).__name__}).")
        buttons = tk.Frame(self.root, bg="white")
        buttons.pack(fill="x")
        self._keys(button(buttons, "Close", self.root.destroy, primary=True))

    def _show(self, report: ScanReport):
        self._stop_progress()
        self.report = report
        sha = report.sha256
        self.meta.config(text=f"SHA-256 {sha[:8]}…{sha[-8:]} · {size_text(report.size)}")

        # One row per check: icon, name and detail each in their own column, so the rows line up
        self.body.columnconfigure(2, weight=1)
        for row, check in enumerate(report.checks):
            text, _, accent = STATUS[check.status]
            tk.Label(self.body, text=ICONS[check.status], font=(FONT, 11, "bold"), fg=accent,
                     bg="white").grid(row=row, column=0, sticky="nw", padx=(0, 8), pady=3)
            tk.Label(self.body, text=check.name, font=(FONT, 10), fg=INK,
                     bg="white").grid(row=row, column=1, sticky="nw", padx=(0, 16), pady=3)
            tk.Label(self.body, text=check.detail, font=(FONT, 10), bg="white",
                     fg=text if check.status != "ok" else MUTED, wraplength=300,
                     justify="left").grid(row=row, column=2, sticky="nw", pady=3)

        # The verdict: a coloured stripe, a title and the next step, readable at a glance
        status, title, message = VERDICTS[report.verdict]
        if report.can_open_anyway:
            message = ("Not opened: RAN Guard could not check all of it. Ask the sender for a smaller or unlocked "
                       "copy, or open it anyway if you know this file.")
        text, background, accent = STATUS[status]
        banner = tk.Frame(self.root, bg=background)
        banner.pack(fill="x", pady=(0, 14))
        tk.Frame(banner, bg=accent, width=4).pack(side="left", fill="y")
        words = tk.Frame(banner, bg=background, padx=12, pady=8)
        words.pack(side="left", fill="x")
        tk.Label(words, text=f"{ICONS[status]}  {title}", font=(FONT, 11, "bold"), fg=text,
                 bg=background).pack(anchor="w")
        tk.Label(words, text=message, font=(FONT, 10), fg=text, bg=background, wraplength=420,
                 justify="left").pack(anchor="w")

        # The coloured button is always the safe choice (packed right to left)
        buttons = tk.Frame(self.root, bg="white")
        buttons.pack(fill="x")
        if report.verdict == "CLEAN":
            primary = button(buttons, "Open", self._open, primary=True)
            button(buttons, "Close", self.root.destroy, primary=False)
        elif report.verdict == "WARNING":
            primary = button(buttons, "Close", self.root.destroy, primary=True)
            button(buttons, "Open anyway", self._open, primary=False)
        else:
            primary = button(buttons, "Close", self.root.destroy, primary=True)
            if report.can_open_anyway:                 # could not be fully checked: nothing else was wrong
                button(buttons, "Open anyway…", self._confirm_open, primary=False)
        self._keys(primary)
        centre(self.root)

    def _confirm_open(self):
        """A file blocked only because it could not be fully checked opens after the person types OPEN; the safe
        choice (Cancel) stays the coloured button, and Enter presses it."""
        dialog = self.dialog = tk.Toplevel(self.root)
        dialog.title("RAN Guard")
        dialog.configure(bg="white", padx=20, pady=16)
        dialog.resizable(False, False)
        dialog.transient(self.root)
        tk.Label(dialog, text="Open a file RAN Guard could not fully check?", font=(FONT, 12, "bold"), fg=INK,
                 bg="white").pack(anchor="w")
        for line in OPEN_ANYWAY_TEXT:
            tk.Label(dialog, text=line, font=(FONT, 10), fg=INK, bg="white", wraplength=420,
                     justify="left").pack(anchor="w", pady=(6, 0))
        tk.Label(dialog, text=f"Type {CONFIRM_WORD} to confirm", font=(FONT, 10, "bold"), fg=INK,
                 bg="white").pack(anchor="w", pady=(10, 2))
        self.confirm_text = tk.StringVar(dialog)
        entry = self.confirm_entry = tk.Entry(dialog, textvariable=self.confirm_text, font=("Consolas", 11),
                                              width=12, relief="solid", bd=1)
        entry.pack(anchor="w", ipady=3)
        buttons = tk.Frame(dialog, bg="white")
        buttons.pack(fill="x", pady=(14, 0))
        cancel = button(buttons, "Cancel", dialog.destroy, primary=True)
        go = self.confirm_button = button(buttons, "Open", self._open_anyway, primary=False)
        go.config(state="disabled")
        self.confirm_text.trace_add("write", lambda *_: self._update_confirm())   # typed or pasted
        dialog.bind("<Return>", lambda e: cancel.invoke())
        dialog.bind("<Escape>", lambda e: dialog.destroy())
        centre(dialog)
        entry.focus_set()
        dialog.after(50, self._hold_focus)

    def _update_confirm(self):
        self.confirm_button.config(state="normal" if confirmed(self.confirm_text.get()) else "disabled")

    def _hold_focus(self):
        try:                                          # the confirmation keeps the focus until it is answered
            self.dialog.grab_set()
        except tk.TclError:                           # not on screen yet, or already closed
            pass

    def _open_anyway(self):
        if not confirmed(self.confirm_text.get()):
            return
        self.dialog.destroy()
        self._open(opened_anyway=True)

    def _keys(self, primary: tk.Button):
        """Enter presses the safe button, Escape closes."""
        self.root.bind("<Return>", lambda e: primary.invoke())
        primary.focus_set()

    def _open(self, opened_anyway: bool = False):
        # The file must still be the one that was scanned: it could have been swapped in the meantime
        if sha256_of(self.path) != self.report.sha256:
            messagebox.showerror("RAN Guard", "The file changed after the scan. Scan it again.")
            return
        if opened_anyway:                              # recorded on this computer and reported to the Admin
            from guard.app import log                  # late import: guard.app starts this window
            log(f"opened_anyway kind={self.report.kind} sha256={self.report.sha256[:12]}")
            report_async(self.report, opened_anyway=True)
        if hasattr(os, "startfile"):                   # Windows: open with the file's usual program
            # Opened only after a scan that allowed it, or that the person confirmed for a file that could not
            # be fully checked (DC-52), and only if the file is unchanged since (Bandit B606 reviewed 3 Nov)
            open_file(self.path)                    # nosec B606
        self.root.destroy()


class LinkWindow:
    """Paste a link, see the verdict. The link is never opened, fetched or stored."""

    def __init__(self, root: tk.Tk, link: str = ""):
        self.root = root
        root.title("RAN Guard · check a link")
        root.configure(bg="white", padx=20, pady=16)
        root.resizable(False, False)
        root.bind("<Escape>", lambda e: root.destroy())
        tk.Label(root, text="RAN Guard · checked without opening it", font=(FONT, 9), fg=MUTED,
                 bg="white").pack(anchor="w")
        tk.Label(root, text="Paste the link you were sent", font=(FONT, 13, "bold"), fg=INK,
                 bg="white").pack(anchor="w", pady=(4, 8))
        self.entry = tk.Entry(root, font=("Consolas", 10), width=60, relief="solid", bd=1)
        self.entry.pack(fill="x", ipady=4)
        self.entry.insert(0, link)
        self.result = tk.Frame(root, bg="white")
        self.result.pack(fill="x", pady=12)
        buttons = tk.Frame(root, bg="white")
        buttons.pack(fill="x")
        check = button(buttons, "Check", self.check, primary=True)
        button(buttons, "Close", root.destroy, primary=False)
        root.bind("<Return>", lambda e: check.invoke())
        self.entry.focus_set()
        if link:
            self.check()

    def check(self):
        for widget in self.result.winfo_children():
            widget.destroy()
        link = self.entry.get().strip()
        if not link:
            return
        result = check_link(link)
        status, title, advice = LINK_VERDICTS[result.verdict]
        text, background, accent = STATUS[status]
        banner = tk.Frame(self.result, bg=background)
        banner.pack(fill="x")
        tk.Frame(banner, bg=accent, width=4).pack(side="left", fill="y")
        words = tk.Frame(banner, bg=background, padx=12, pady=8)
        words.pack(side="left", fill="x")
        tk.Label(words, text=f"{ICONS[status]}  {title}", font=(FONT, 11, "bold"), fg=text,
                 bg=background).pack(anchor="w")
        if result.host:
            tk.Label(words, text=f"Goes to: {result.host}", font=("Consolas", 9), fg=text,
                     bg=background).pack(anchor="w")
        for reason in result.reasons:
            tk.Label(words, text=f"• {reason.message}", font=(FONT, 10), fg=text, bg=background, wraplength=440,
                     justify="left").pack(anchor="w")
        tk.Label(words, text=advice, font=(FONT, 10, "bold"), fg=text, bg=background, wraplength=440,
                 justify="left").pack(anchor="w", pady=(4, 0))


def _sharp_text():
    try:   # sharp text on scaled screens: tell Windows the window handles DPI scaling itself
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass                                           # not Windows, or an old Windows


def link_main(link: str = ""):
    _sharp_text()
    root = tk.Tk()
    LinkWindow(root, link)
    centre(root)
    root.mainloop()


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "--link":
        link_main(sys.argv[2] if len(sys.argv) > 2 else "")
        return
    if len(sys.argv) != 2:
        print("Usage: python -m guard.window <file>   or   python -m guard.window --link [<link>]")
        sys.exit(2)
    _sharp_text()
    root = tk.Tk()
    GuardWindow(root, Path(sys.argv[1]))
    centre(root)
    # On top of other windows when it opens, so the warning is not missed, then a normal window again
    root.attributes("-topmost", True)
    root.after(1000, lambda: root.attributes("-topmost", False))
    root.mainloop()


if __name__ == "__main__":
    main()
