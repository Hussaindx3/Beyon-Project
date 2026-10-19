"""python -m guard <file>: what the file really is, its fingerprint and its macros, then a verdict."""
import sys
from pathlib import Path

from guard.identify import real_type, sha256_of
from guard.macros import check_macros

PROGRAM_NAMES = {".exe", ".dll"}      # a program is expected to carry one of these names

path = Path(sys.argv[1])
kind = real_type(path)
print("file    :", path.name)
print("type    :", kind)
print("sha256  :", sha256_of(path))

blocked, warnings = [], []
if kind == "exe":
    if path.suffix.lower() in PROGRAM_NAMES:
        warnings.append("A Windows program: run it only if you trust where it came from")
    else:
        blocked.append(f"A Windows program disguised as '{path.suffix or 'no extension'}'")
if kind in ("zip", "ole"):                            # Office files are one of these two
    macros = check_macros(path)
    if macros.unreadable:
        print("macros  : could not be read")
        blocked.append("The Office file is damaged and could not be checked safely")
    else:
        print("macros  :", "YES" if macros.has_macros else "none")
    for reason in macros.reasons:
        print("          -", reason)
    if macros.has_macros:
        blocked.append("The file contains macros (company policy: no macros)")

verdict = "BLOCKED" if blocked else "WARNING" if warnings else "CLEAN"
print("verdict :", verdict)
for reason in blocked + warnings:
    print("          -", reason)
