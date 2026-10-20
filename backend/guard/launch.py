"""Open a file that passed the scan.

When RAN Guard is the default program for a type, asking Windows to "open" the file would start
RAN Guard again, in a loop. So the program class remembered at install time (Excel, for example)
is named explicitly, with ShellExecuteEx and its lpClass field.
"""
import ctypes
import os
from ctypes import wintypes
from pathlib import Path

from guard.assoc import original_progid

SEE_MASK_CLASSNAME = 0x00000001      # use lpClass instead of the default program of the type
SW_SHOWNORMAL = 1


class SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD), ("fMask", wintypes.ULONG), ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD), ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE),
    ]


def open_file(path: Path) -> None:
    path = Path(path)
    progid = original_progid(path.suffix.lower())
    if not progid:                                   # RAN Guard is not the default for this type
        # Opened only after a clean scan, with the file's usual program (Bandit B606 reviewed 20 Oct)
        os.startfile(path)  # nosec B606
        return
    info = SHELLEXECUTEINFOW(cbSize=ctypes.sizeof(SHELLEXECUTEINFOW), fMask=SEE_MASK_CLASSNAME,
                             lpVerb="open", lpFile=str(path), lpClass=progid, nShow=SW_SHOWNORMAL)
    if not ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(info)):
        raise ctypes.WinError()
