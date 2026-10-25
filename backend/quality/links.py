"""Checking a link without ever opening it (phase 4 of docs/cyber_tools_plan.md; T-45, SR-18).

    python -m quality.links <link> [<link> ...]      the verdict of each link and why

The mentor asked that any link is checked before anyone opens it. The check works on the text of the
link only: the system never fetches it. A checker that fetched links could be made to reach internal
addresses for an attacker (server-side request forgery), or to tell the attacker that the link was
opened. Every link gets a verdict:

  BLOCK  a scheme other than https, http or mailto: file:, javascript:, data:, vbscript:, smb:, and the
         Windows program handlers such as ms-msdt: or search-ms: that attackers use to start a program
         (deny by default: an unknown scheme is blocked too); a link to a network share (\\\\server\\share,
         //server/share or file://server/share): opening it can make Windows send the user's sign-in
         hash to that server (forced authentication, MITRE ATT&CK T1187); a name on the block list
  WARN   http (not encrypted); an IP address instead of a name (also written as one number, 2130706433);
         a look-alike name (punycode "xn--" or letters from another alphabet); a user name before "@"
         (https://bank.example@evil.example goes to evil.example); a link shortener, which hides the
         real address; an unusual port; a very long link; a link that cannot be read
  ALLOW  everything else: https or mailto to a plain name

The text is first cleaned the way a browser cleans it (tabs and line breaks removed, "\\" read as "/"),
so "java<tab>script:" and "https:\\\\evil.example" are judged as what they really open. The link's user
name and password, if it has any, are never repeated in a message.
"""
import ipaddress
import re
import sys
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

BLOCKLIST_FILE = Path(__file__).with_name("link_blocklist.txt")
ALLOWED_SCHEMES = {"https", "http", "mailto"}
SCRIPT_SCHEMES = {"javascript", "vbscript", "data"}       # run code (a data: link can carry a whole page)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
              "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id", "lnkd.in", "trib.al"}
MAX_LENGTH = 2000                 # longer links are unusual and often hide something
MAX_TEXT = 32_767                 # the most an Excel cell can hold; nothing longer is read
_INVISIBLE = re.compile(r"[\t\n\r]")
_EDGE = "".join(chr(c) for c in range(0x21)) + "\x7f"    # control characters and spaces at either end

# Links inside free text (a cell, a note): only what certainly is a link, so "Owner:Batelco" is not one
FIND = re.compile(r"""(?ix)
      \b(?:https?|ftp|file|smb):[/\\][^\s"'<>]+
    | \b(?:javascript|vbscript):[^\s"'<>]+
    | \bdata:[a-z]+/[a-z0-9.+-]+[;,][^\s"'<>]*
    | \b(?:search-ms|ms-[a-z-]{2,30}):[^\s"'<>]+
    | \bwww\.[a-z0-9-]+\.[^\s"'<>]+
    | \\\\[a-z0-9_.$-]+\\[^\s"'<>]*
""")


@dataclass(frozen=True)
class Reason:
    code: str              # for the log, the report and the dashboard
    severity: str          # "block" or "warn"
    message: str           # for people; never repeats the link's user name or password


@dataclass
class LinkResult:
    verdict: str                                  # BLOCK, WARN or ALLOW
    host: str = ""
    reasons: list = field(default_factory=list)

    @property
    def text(self) -> str:
        return "; ".join(r.message for r in self.reasons) or "nothing found"


@lru_cache(maxsize=4)
def _blocklist(path: Path = BLOCKLIST_FILE) -> frozenset:
    """Names on the local block list: one per line, "#" starts a comment."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return frozenset()
    return frozenset(line.split("#", 1)[0].strip().lower().rstrip(".") for line in lines
                     if line.split("#", 1)[0].strip())


def _covers(names, host: str) -> bool:
    """The host is one of the names or a subdomain of one."""
    return any(host == name or host.endswith("." + name) for name in names)


def _numeric_address(host: str) -> bool:
    """An IPv4 address in any form a browser accepts: 10.0.0.1, 2130706433, 0x7f.1, 0177.0.0.1."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    parts = host.split(".")
    return 0 < len(parts) <= 4 and all(re.fullmatch(r"0x[0-9a-f]+|\d+", p) for p in parts if p) and any(parts)


def clean(link: str) -> str:
    """The link as a browser reads it."""
    text = _INVISIBLE.sub("", str(link)[:MAX_TEXT]).strip(_EDGE)
    return text.replace("\\", "/")


def check_link(link: str, blocklist: frozenset | None = None) -> LinkResult:
    """The verdict on one link, from its text alone."""
    blocklist = _blocklist() if blocklist is None else blocklist
    original = str(link)
    text = clean(original)
    reasons: list[Reason] = []

    def add(code, severity, message):
        reasons.append(Reason(code, severity, message))

    if text.startswith("//"):                                      # \\server\share or //server/share
        share = text[2:].split("/", 1)[0].lower()
        add("network_share", "block", f"link to a network share on {share or 'another computer'}: opening it can "
                                      "send the Windows sign-in hash to that computer")
        return LinkResult("BLOCK", share, reasons)
    if text.lower().startswith("www."):
        text = "https://" + text               # no scheme written: the name is judged, not the missing https
    try:
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
    except ValueError:
        add("unreadable", "warn", "cannot be read as a link")
        return LinkResult("WARN", "", reasons)

    if not scheme:
        add("unreadable", "warn", "not a complete link (no https:// at the start)")
        return LinkResult("WARN", host, reasons)
    if scheme == "file":
        if host and host != "localhost":
            add("network_share", "block", f"link to a network share on {host}: opening it can send the Windows "
                                          "sign-in hash to that computer")
        else:
            add("local_file", "block", "opens a file on the computer itself (file:)")
        return LinkResult("BLOCK", host, reasons)
    if scheme == "smb":
        add("network_share", "block", f"link to a network share on {host or 'another computer'}: opening it can "
                                      "send the Windows sign-in hash to that computer")
        return LinkResult("BLOCK", host, reasons)
    if scheme not in ALLOWED_SCHEMES:
        if scheme in SCRIPT_SCHEMES:
            why = "it runs code instead of opening a web page"
        elif scheme.startswith("ms-") or scheme.endswith("-ms"):
            why = "it starts a Windows program instead of opening a web page"
        else:
            why = "only https, http and mailto links are allowed"
        add("dangerous_scheme", "block", f"'{scheme}:' link: {why}")
        return LinkResult("BLOCK", host, reasons)
    if scheme == "mailto":
        return LinkResult("ALLOW", "", reasons)

    if not host:
        add("unreadable", "warn", "a web link without a name")
        return LinkResult("WARN", "", reasons)
    if _covers(blocklist, host):
        add("blocklisted", "block", f"{host} is on the block list")
    if scheme == "http":
        add("not_encrypted", "warn", "http: not encrypted, anyone on the network can read or change it")
    if "@" in parts.netloc:
        add("user_before_at", "warn", f"has a user name before '@': it really goes to {host}")
    if _numeric_address(host):
        add("ip_address", "warn", f"an IP address ({host}) instead of a name")
    elif not host.isascii() or any(label.startswith("xn--") for label in host.split(".")):
        add("look_alike", "warn", "the name uses letters from another alphabet (a look-alike name)")
    if _covers(SHORTENERS, host):
        add("shortener", "warn", f"a link shortener ({host}) hides the real address")
    if port not in (None, 80, 443):
        add("unusual_port", "warn", f"an unusual port ({port})")
    if len(original) > MAX_LENGTH:
        add("very_long", "warn", f"a very long link ({len(original):,} characters)")
    verdict = "BLOCK" if any(r.severity == "block" for r in reasons) else "WARN" if reasons else "ALLOW"
    return LinkResult(verdict, host, reasons)


def find_links(text) -> list[str]:
    """The links written inside a piece of text (a cell or a note), in order."""
    if not isinstance(text, str) or not text:
        return []
    return [match.group(0).rstrip(".,;:)]}") for match in FIND.finditer(text[:MAX_TEXT])]


def hyperlink_target(formula) -> str | None:
    """The target of =HYPERLINK("target", ...) when it is written as text; "" when the target is built
    by the formula (a cell reference or a calculation: it cannot be checked without running the formula,
    which is never done); None when the text is not a HYPERLINK formula."""
    if not isinstance(formula, str):
        return None
    found = re.match(r'\s*=\s*(?:_xlfn\.)?HYPERLINK\s*\(\s*(.*)', formula, re.IGNORECASE | re.DOTALL)
    if not found:
        return None
    literal = re.match(r'"((?:[^"]|"")*)"\s*[,)]', found.group(1))
    return literal.group(1).replace('""', '"') if literal else ""


def main(argv: list[str]) -> int:
    if not argv:
        print("Usage: python -m quality.links <link> [<link> ...]   (put a link with & or spaces in quotes)")
        return 2
    worst = 0
    for link in argv:
        result = check_link(link)
        worst = max(worst, {"ALLOW": 0, "WARN": 1, "BLOCK": 2}[result.verdict])
        print(f"{result.verdict:<5}  {result.host or '-':<30}  {result.text}")
    return worst


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
