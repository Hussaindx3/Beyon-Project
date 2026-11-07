"""Open anyway (DC-52): a file RAN Guard blocked only because it could not be fully checked (content_unchecked:
too large to unpack, damaged or locked with a password) opens after the person types OPEN, and the Admin sees it
on the Blocked files page (reason user_override). Every other reason to block stays final.

Asked for on 3 Nov, when a large ZIP the student knew (825 MB, more than RAN Guard unpacks) was blocked."""
import os
import sys
import types
from pathlib import Path

import pytest

from guard import report as reporting
from guard.scan import Check, ScanReport
from tests.test_auth import client, db  # noqa: F401  (shared fixtures)
from tests.test_rbac import people  # noqa: F401

SHA = "2ae8788e" + "0" * 48 + "4085a1ff"
UNCHECKED = Check("Content rules", "block", "Could not be fully checked: too large to unpack safely, damaged, or "
                                            "protected by a password", "content_unchecked")


def scan(*checks, name="big.zip") -> ScanReport:
    return ScanReport(Path(name), 825 * 1024 ** 2, SHA, "zip",
                      [Check("Real type", "ok", "ZIP package"), *checks])


@pytest.mark.parametrize("checks, allowed", [
    ((UNCHECKED,), True),                                                        # nothing else was wrong
    ((UNCHECKED, Check("Links", "warn", "Check before opening", "link_to_check")), True),
    ((UNCHECKED, Check("Macros", "block", "Contains macros", "macros")), False),  # a real reason too
    ((Check("Antivirus", "block", "Found Trojan:Test", "malware"),), False),
    ((Check("Real type", "block", "A Windows program disguised as '.pdf'", "disguised_program"),), False),
    ((Check("Macros", "block", "The Office file is damaged", "damaged_office"),), False),
    ((Check("Links", "warn", "Check before opening", "link_to_check"),), False),  # a warning opens anyway already
    ((), False),                                                                  # clean
])
def test_only_a_file_that_could_not_be_fully_checked_may_be_opened_anyway(checks, allowed):
    assert scan(*checks).can_open_anyway is allowed


def test_a_real_archive_too_large_to_unpack_may_be_opened_anyway(tmp_path, monkeypatch):
    pytest.importorskip("yara")
    pytest.importorskip("oletools")
    from guard import content, scan as scanning
    from tools.make_guard_samples import file_samples
    monkeypatch.setattr(content, "MAX_TOTAL", 10)                    # as if it were 825 MB
    path = tmp_path / "program_inside.zip"
    path.write_bytes(file_samples()["program_inside.zip"])
    result = scanning.scan_file(path, antivirus=False, report_to_framework=False)
    assert result.verdict == "BLOCKED" and result.can_open_anyway


def test_opening_anyway_is_reported_with_its_own_reason():
    body = reporting.payload(scan(UNCHECKED), opened_anyway=True)
    assert body["verdict"] == "BLOCKED" and body["reasons"] == ["content_unchecked", "user_override"]
    assert reporting.payload(scan(UNCHECKED))["reasons"] == ["content_unchecked"]   # the scan itself, as before


def test_the_admin_sees_who_opened_a_blocked_file_anyway(client, db, people):
    from dashboard import logic
    from tests.test_dashboard import signed_in
    from tests.test_guard_reports import enrol
    token = enrol(client, "admin1", device="BTC-LT-0412")["token"]
    body = reporting.payload(scan(UNCHECKED), opened_anyway=True)
    assert client.post("/guard/reports", json=body, headers={"Authorization": f"Bearer {token}"}).status_code == 202
    [row] = logic.guard_view(signed_in(db, "auditor1"))["reports"]
    assert (row["computer"], row["verdict"]) == ("BTC-LT-0412", "BLOCKED")
    assert row["reasons"] == "Could not be fully checked; Opened anyway by the user"


# --------------------------------------------------------------------------- the window (needs a screen)

@pytest.fixture(scope="module")
def screen():
    """One hidden Tk for every window test: a second Tk in the same process can fail on Windows ("Can't find a
    usable init.tcl", seen 4 Nov), so each test opens its window as a Toplevel of this one, as the watcher does."""
    # Skipped where Tk itself is missing: on Linux `import tkinter` can fail because the system's Tk library is not
    # installed (an ImportError, which pytest 9 no longer skips by default). Windows' Python always has Tk.
    tk = pytest.importorskip("tkinter", exc_type=ImportError)
    patch = pytest.MonkeyPatch()
    if os.name != "nt":
        if not os.environ.get("DISPLAY"):
            pytest.skip("no screen for the RAN Guard window")
        registry = types.ModuleType("winreg")                     # file types are Windows only (guard/assoc.py)
        registry.HKEY_CURRENT_USER = registry.HKEY_CLASSES_ROOT = 0
        patch.setitem(sys.modules, "winreg", registry)
    root = tk.Tk()
    root.withdraw()
    yield tk, root
    root.destroy()
    patch.undo()


@pytest.fixture
def window(screen, monkeypatch, tmp_path):
    tk, root = screen
    from guard import window as guard_window
    opened, reported, logged = [], [], []
    monkeypatch.setattr(guard_window, "sha256_of", lambda path: SHA)
    monkeypatch.setattr(guard_window, "open_file", opened.append)
    monkeypatch.setattr(guard_window.os, "startfile", lambda path: None, raising=False)
    monkeypatch.setattr(guard_window, "report_async", lambda report, opened_anyway=False: reported.append(
        opened_anyway))
    monkeypatch.setattr("guard.app.log", logged.append)
    windows = []

    def show(*checks):
        top = tk.Toplevel(root)
        top.withdraw()
        windows.append(top)
        ready = scan(*checks, name=str(tmp_path / "big.zip"))

        class Shown(guard_window.GuardWindow):                     # the scan is already made (as for a download)
            def _scan(self):
                pass

        shown = Shown(top, ready.path)
        shown._show(ready)                                        # what the window does when the scan ends
        top.update()
        return top, shown
    yield show, opened, reported, logged
    for top in windows:                                           # closed by the test, or still open
        try:
            top.destroy()
        except tk.TclError:
            pass


def buttons(widget) -> dict:
    found = {}
    for child in widget.winfo_children():
        if child.winfo_class() == "Button":
            found[child.cget("text")] = child
        found.update(buttons(child))
    return found


def labels(widget) -> list:
    found = [child for child in widget.winfo_children() if child.winfo_class() == "Label"]
    for child in widget.winfo_children():
        found += labels(child)
    return found


def test_the_window_opens_it_only_after_open_is_typed(window):
    show, opened, reported, logged = window
    root, shown = show(UNCHECKED)
    assert set(buttons(root)) == {"Close", "Open anyway…"}
    assert any("open it anyway if you know this file" in label.cget("text") for label in labels(root))
    buttons(root)["Open anyway…"].invoke()
    shown.dialog.withdraw()
    assert shown.confirm_button.cget("state") == "disabled"
    shown.confirm_entry.insert(0, "OPE")
    assert shown.confirm_button.cget("state") == "disabled"
    shown.confirm_entry.insert("end", "n ")                       # typed or pasted, any capitals
    assert shown.confirm_button.cget("state") == "normal"
    shown.confirm_button.invoke()
    assert opened == [shown.path] and reported == [True]
    assert logged == [f"opened_anyway kind=zip sha256={SHA[:12]}"]                  # and the window closed


def test_a_wrong_word_or_cancel_opens_nothing(window):
    show, opened, reported, logged = window
    root, shown = show(UNCHECKED)
    buttons(root)["Open anyway…"].invoke()
    shown.dialog.withdraw()
    shown.confirm_entry.insert(0, "yes")
    shown._open_anyway()                                          # even if the button were pressed
    assert opened == [] and reported == [] and logged == []
    buttons(shown.dialog)["Cancel"].invoke()
    assert opened == []


def test_a_final_block_has_no_open_anyway(window):
    show, *_ = window
    root, _ = show(Check("Antivirus", "block", "Found Trojan:Test", "malware"))
    assert set(buttons(root)) == {"Close"}
    assert any("ask the sender for a clean copy" in label.cget("text") for label in labels(root))
