"""Macros inside Office files, read with oletools (olevba) without ever running them.

Policy (decided 19 Oct 2026): any macro blocks the file, because the company handles critical data.
The reasons tell the user, in plain words, what the macro would do.
"""
from dataclasses import dataclass, field
from pathlib import Path

from oletools.olevba import VBA_Parser

# olevba finding types that say why a macro is dangerous
REASON_TYPES = {"AutoExec", "Suspicious", "IOC"}
# Proven false positive (Excel puts its own GUIDs in every macro file): never a reason on its own
IGNORED_KEYWORDS = {"Hex Strings"}


@dataclass
class MacroResult:
    has_macros: bool
    reasons: list[str] = field(default_factory=list)
    unreadable: bool = False      # the file could not be checked safely


def check_macros(path: Path) -> MacroResult:
    """Does the Office file hold macros (VBA or old Excel 4.0), and what would they do?"""
    parser = None
    try:
        parser = VBA_Parser(str(path))
        if not parser.detect_macros():                # VBA and Excel 4.0 (XLM) macros
            return MacroResult(has_macros=False)
        reasons = [f"{kind}: {keyword} ({description})"
                   for kind, keyword, description in parser.analyze_macros()
                   if kind in REASON_TYPES and keyword not in IGNORED_KEYWORDS]
        return MacroResult(has_macros=True, reasons=reasons)
    except Exception:
        # A damaged Office file can crash the reader, and attackers use that to hide macros.
        # Fail closed: a file that cannot be checked safely is treated as dangerous.
        return MacroResult(has_macros=False, unreadable=True)
    finally:
        if parser is not None:
            parser.close()
