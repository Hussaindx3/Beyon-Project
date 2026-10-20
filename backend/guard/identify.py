"""Find what a file really is, from its first bytes, not from its name."""
import codecs
import hashlib
from pathlib import Path

# The first bytes ("magic bytes") of the file types we care about
MAGIC = {
    b"PK\x03\x04": "zip",                         # .xlsx .docx .pptx are ZIP packages
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1": "ole",   # old Office files (.xls .doc), can hold macros
    b"MZ": "exe",                                 # Windows programs (.exe .dll)
    b"%PDF-": "pdf",
    b"\x89\x50\x4e\x47\x0d\x0a\x1a\x0a": "png",   # PNG images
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
    """'zip', 'ole', 'exe', 'pdf', 'text', 'empty' or 'unknown', from the first bytes."""
    with open(path, "rb") as f:
        head = f.read(HEAD)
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