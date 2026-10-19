"""python -m guard <file>: what the file really is, and its fingerprint."""
import sys
from pathlib import Path

from guard.identify import real_type, sha256_of

path = Path(sys.argv[1])
print("file   :", path.name)
print("type   :", real_type(path))
print("sha256 :", sha256_of(path))