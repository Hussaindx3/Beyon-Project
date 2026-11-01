"""The worker process of POST /files/scan (app/file_scan.py): RAN Guard's checks on one file, printed as
one line of JSON.

    python -m app.file_worker <file>

The API starts one worker per file, so a scanner library (oletools, YARA, zlib) that crashes, loops or
asks for too much memory on a hostile file stops only this process, never the API. Before anything is
read, the worker limits itself: CPU time, memory, size of any file it writes (Linux; the laptop's tests
on Windows run without them). The API also stops it after a time limit (TIMEOUT there).

No antivirus runs here (there is no Windows Defender on the server) and nothing is reported to the
framework: the API logs the result itself.
"""
import contextlib
import json
import sys
from pathlib import Path

try:
    import resource
except ImportError:                    # Windows: the limits are the API's time limit only
    resource = None

CPU_SECONDS = 30
MEMORY_BYTES = 1024 ** 3               # address space; the API container has 1 GB in all
WRITTEN_BYTES = 64 * 1024 ** 2         # oletools may write a decrypted copy of an Office file
OPEN_FILES = 64


def limit_myself() -> None:
    if resource is None:
        return
    for name, value in (("RLIMIT_CPU", CPU_SECONDS), ("RLIMIT_AS", MEMORY_BYTES),
                        ("RLIMIT_FSIZE", WRITTEN_BYTES), ("RLIMIT_NOFILE", OPEN_FILES), ("RLIMIT_CORE", 0)):
        limit = getattr(resource, name)
        hard = resource.getrlimit(limit)[1]
        value = value if hard == resource.RLIM_INFINITY else min(value, hard)
        resource.setrlimit(limit, (value, value))


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("Usage: python -m app.file_worker <file>", file=sys.stderr)
        return 2
    limit_myself()
    with contextlib.redirect_stdout(sys.stderr):        # only the result goes to the API, nothing a library prints
        from guard.scan import scan_file
        report = scan_file(Path(argv[0]), antivirus=False, report_to_framework=False)
    print(json.dumps({"kind": report.kind,
                      "checks": [{"name": c.name, "status": c.status, "detail": c.detail, "code": c.code}
                                 for c in report.checks]}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
