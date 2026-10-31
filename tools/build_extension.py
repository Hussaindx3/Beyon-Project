"""Writes the data of the link rules into the browser extension (extension/rules.js), from the Python check.

    python -m tools.build_extension            rewrite extension/rules.js
    python -m tools.build_extension --check    exit 1 if extension/rules.js is not what the Python rules say

The extension (DC-49) judges each website with the same rules as quality/links.py: the same allowed schemes,
link shorteners, length limit and block list. Its logic is written again in JavaScript (extension/links.js),
because a browser runs JavaScript, but its lists are never typed twice: they come from here, and a test fails
if the extension's copy differs (tests/test_browser_guard.py).
"""
import json
import sys
from pathlib import Path

from quality import links

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "extension" / "rules.js"


def rules() -> dict:
    return {"allowedSchemes": sorted(links.ALLOWED_SCHEMES), "scriptSchemes": sorted(links.SCRIPT_SCHEMES),
            "shorteners": sorted(links.SHORTENERS), "maxLength": links.MAX_LENGTH, "maxText": links.MAX_TEXT,
            "blocklist": sorted(links._blocklist(links.BLOCKLIST_FILE))}


def text() -> str:
    return ("// Written by `python -m tools.build_extension` from backend/quality/links.py and link_blocklist.txt.\n"
            "// Do not edit by hand: change the Python rules or the block list, then run the command again.\n"
            f"export const RULES = Object.freeze({json.dumps(rules(), indent=2)});\n")


def main(argv: list[str]) -> int:
    if argv == ["--check"]:
        same = TARGET.exists() and TARGET.read_text(encoding="utf-8") == text()
        print("extension/rules.js matches the Python rules" if same else
              "extension/rules.js is out of date: run python -m tools.build_extension")
        return 0 if same else 1
    TARGET.write_text(text(), encoding="utf-8", newline="\n")
    print(f"Wrote {TARGET.relative_to(ROOT)}: {len(rules()['shorteners'])} shorteners, "
          f"{len(rules()['blocklist'])} blocked names")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
