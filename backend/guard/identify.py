"""Find what a file really is, from its first bytes, not from its name."""
import codecs
import hashlib
import re
from pathlib import Path

# The first bytes ("magic bytes") of the file types we care about
MAGIC = {
    b"PK\x03\x04": "zip",                         # .xlsx .docx .pptx are ZIP packages
    b"PK\x05\x06": "zip",                         # an empty ZIP package
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1": "ole",   # old Office files (.xls .doc), can hold macros
    b"MZ": "exe",                                 # Windows programs (.exe .dll)
    b"%PDF-": "pdf",
    b"{\\rtf": "rtf",                             # Rich Text, which Word also opens under a .doc name
    b"\x89\x50\x4e\x47\x0d\x0a\x1a\x0a": "png",   # PNG images
    b"\xff\xd8\xff": "jpeg",                      # JPEG photos
    b"GIF87a": "gif",
    b"GIF89a": "gif",
    # Compressed archives that RAN Guard cannot open (Windows Defender can, on the computer)
    b"Rar!\x1a\x07": "archive",                   # RAR
    b"7z\xbc\xaf\x27\x1c": "archive",             # 7-Zip
    b"\x1f\x8b": "archive",                       # gzip (.gz, .tgz)
    b"\xfd7zXZ\x00": "archive",                   # xz
    b"MSCF\x00\x00\x00\x00": "archive",           # Windows cabinet (.cab)
}

TYPE_NAMES = {                        # each real type in plain words, as the window and the dashboard show it
    "zip": "ZIP package (Office file or archive)", "ole": "Older Office file", "exe": "Windows program",
    "pdf": "PDF document", "rtf": "Rich Text document", "png": "PNG image", "jpeg": "JPEG image",
    "gif": "GIF image", "archive": "Compressed archive", "text": "Text", "empty": "Empty file",
    "unknown": "Unknown binary file",
}
EXTENSION = re.compile(r"^\.[a-z0-9][a-z0-9-]{0,19}$")   # an extension as RAN Guard reads it (".docx")
PROGRAM_NAMES = {".exe", ".dll"}      # a program is expected to carry one of these names
# Types that run code, install something or start a program when opened (programs by their name, scripts,
# installers, shortcuts, disk images), in the spirit of the attachment types Outlook blocks. ".url" is left
# out: an Internet shortcut is judged by the link it opens (guard/scan.py).
RUNS_CODE = {
    ".exe", ".dll", ".com", ".scr", ".pif", ".cpl", ".sys", ".drv", ".ocx",               # programs
    ".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".wsc", ".hta", ".sct", ".py", ".pyw", ".jar",                                        # scripts
    ".msi", ".msp", ".msu", ".msix", ".appx", ".appinstaller", ".application", ".gadget",  # installers
    ".lnk", ".scf", ".reg", ".inf", ".chm", ".xll", ".settingcontent-ms", ".library-ms",  # shortcuts, settings
    ".iso", ".img", ".vhd", ".vhdx",          # disk images: the files inside lose Windows' download warning
}

CHUNK = 1024 * 1024   # read 1 MB at a time
HEAD = 4096           # bytes looked at to decide the type


def sha256_of(path: Path) -> str:
    """The file's fingerprint, read 1 MB at a time so a huge file never fills the memory."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            piece = f.read(CHUNK)
            if not piece:
                break
            digest.update(piece)
    return digest.hexdigest()


def real_type(path: Path) -> str:
    """'zip', 'ole', 'exe', 'pdf', 'rtf', 'png', 'jpeg', 'gif', 'archive', 'text', 'empty' or
    'unknown', from the first bytes."""
    with open(path, "rb") as f:
        return type_of(f.read(HEAD))


def type_of(head: bytes) -> str:
    """The same, from the first bytes themselves (a part inside a ZIP package, say)."""
    head = head[:HEAD]
    if not head:
        return "empty"
    for magic, name in MAGIC.items():
        if head.startswith(magic):
            return name
    try:
        # final=False: a letter cut in two at byte 4096 is not counted as an error
        codecs.getincrementaldecoder("utf-8")().decode(head, final=False)
        return "text"
    except UnicodeDecodeError:
        return "unknown"