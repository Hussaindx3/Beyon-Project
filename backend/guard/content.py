"""Content rules: the project's own YARA rules (guard/rules/*.yar) on an Office file and on every
part inside it.

    python -m guard.content <file>       what the rules find, in the lab

The same unpacking also notes, by extension only (never the name), the programs and scripts that a
plain archive carries (guard/identify.py RUNS_CODE), a program hidden under another name, and the
archives packed inside it, which are not opened in turn.

Unpacking is where a scanner can be attacked: a small ZIP can unpack to gigabytes (a "zip bomb")
and stop the computer. So unpacking has hard limits. A package that cannot be fully checked (beyond
the limits, damaged, or protected by a password, a common way to hide malware from scanners) is
reported as unchecked, and the scan fails closed.
"""
import sys
import zipfile
import zlib
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from guard.entry import resource
from guard.identify import EXTENSION, PROGRAM_NAMES, RUNS_CODE, type_of
from guard.officelinks import MAX_LINKS, links_in_part

MAX_PART = 50 * 1024 ** 2          # bytes unpacked from one part
MAX_TOTAL = 200 * 1024 ** 2        # bytes unpacked from the whole file
MAX_PARTS = 5000                   # parts in one package
CHUNK = 1024 ** 2


@dataclass(frozen=True)
class Hit:
    rule: str          # the rule's name, for the lab and the log
    severity: str      # "block" or "warn"
    code: str          # reason code sent to the framework
    description: str   # shown in the window


@dataclass
class ContentResult:
    hits: list[Hit] = field(default_factory=list)
    unchecked: bool = False        # not fully checked: beyond the limits, damaged or password-protected
    rule_count: int = 0
    links: list = field(default_factory=list)      # guard/officelinks.py: every link found in the parts
    programs: list[str] = field(default_factory=list)   # extensions of the programs and scripts inside
    disguised: list[str] = field(default_factory=list)  # extensions a Windows program hides behind
    archives: int = 0                                    # archives inside, not opened in turn
    office: bool = False                                 # an Office file, not a plain archive


def extension_of(name: str) -> str:
    """The extension of a part, as RAN Guard reports extensions (".exe"), or "no extension"."""
    suffix = Path(name).suffix.lower()
    return suffix if EXTENSION.match(suffix) else "no extension"


def note_part(result: ContentResult, name: str, data: bytes) -> None:
    """What a part is, by its first bytes and its extension: a program, a script or an archive."""
    kind, extension = type_of(data), extension_of(name)
    if kind == "exe" and extension not in PROGRAM_NAMES:
        result.disguised.append(extension)
    elif kind == "exe" or extension in RUNS_CODE:
        result.programs.append(extension)
    elif kind in ("zip", "archive") and not (result.office and "/embeddings/" in name.lower()):
        result.archives += 1           # an Office file's embedded workbook is the content rules' (embedded_object)


def rules_folder() -> Path:
    return resource("rules")


@lru_cache(maxsize=1)
def compiled_rules():
    """Every .yar file in the rules folder, compiled once per run of RAN Guard."""
    import yara                                    # yara-python; packed into RAN Guard.exe
    sources = {path.stem: str(path) for path in sorted(rules_folder().glob("*.yar"))}
    if not sources:
        raise FileNotFoundError(f"No rules in {rules_folder()}")
    return yara.compile(filepaths=sources)


def rule_count() -> int:
    return sum(1 for _ in compiled_rules())


def _hits(matches) -> list[Hit]:
    return [Hit(m.rule, m.meta["severity"], m.meta["code"], m.meta["description"]) for m in matches]


def _read_part(package: zipfile.ZipFile, info: zipfile.ZipInfo, budget: int) -> bytes | None:
    """The unpacked part, or None when it is larger than the limits allow. The size written in the
    package is not trusted (it can be a lie): the bytes are counted while they are unpacked."""
    limit = min(MAX_PART, budget)
    data = bytearray()
    with package.open(info) as part:
        while chunk := part.read(CHUNK):
            data += chunk
            if len(data) > limit:
                return None
    return bytes(data)


def check_content(path: Path) -> ContentResult:
    rules = compiled_rules()
    result = ContentResult(rule_count=rule_count())
    found = {hit.rule: hit for hit in _hits(rules.match(str(path)))}      # 1. the file as it is
    try:                                                                  # 2. every part, unpacked
        with zipfile.ZipFile(path) as package:
            parts = [info for info in package.infolist() if not info.is_dir()]
            result.office = any(info.filename == "[Content_Types].xml" for info in parts)
            if len(parts) > MAX_PARTS:
                result.unchecked = True
            budget = MAX_TOTAL
            for info in parts[:MAX_PARTS]:
                data = _read_part(package, info, budget)
                if data is None:
                    result.unchecked = True
                    break
                budget -= len(data)
                for hit in _hits(rules.match(data=data)):
                    found.setdefault(hit.rule, hit)
                note_part(result, info.filename, data)
                if len(result.links) < MAX_LINKS:
                    result.links += links_in_part(info.filename, data)[:MAX_LINKS - len(result.links)]
    except (zipfile.BadZipFile, zlib.error, NotImplementedError, RuntimeError, EOFError, ValueError):
        result.unchecked = True     # damaged, unknown compression, or a part protected by a password
    result.hits = sorted(found.values(), key=lambda hit: (hit.severity != "block", hit.rule))
    return result


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python -m guard.content <file>")
        sys.exit(2)
    outcome = check_content(Path(sys.argv[1]))
    print(f"{outcome.rule_count} rules from {rules_folder()}")
    for hit in outcome.hits:
        print(f"  {hit.severity.upper():5}  {hit.rule:28} {hit.description}")
    if outcome.unchecked:
        print("  BLOCK  could not be fully checked (too large, damaged or password-protected)")
    if not outcome.hits and not outcome.unchecked:
        print("  nothing found")
