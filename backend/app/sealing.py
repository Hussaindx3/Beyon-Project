"""Integrity seals for trusted records (SR-06, threat model T-08).

A seal is HMAC-SHA256 over a canonical form of one record, made with a secret key
that only the API holds. The database stores the seal but never the key, so
someone who changes a record directly in the database (an administrator, a
restored backup, a stolen database password) cannot produce a matching seal: the
next check shows the record as changed.

Canonical form: the table, the record ID and every business column (plus the
publication that wrote it), as JSON with sorted keys and no spaces. Numbers with
decimals use exactly 6 places and dates use ISO format, so the same record always
gives the same bytes, whichever database driver read it.
"""
import hashlib
import hmac
import json
from datetime import date, datetime
from decimal import Decimal

from app.schema import RAN_COLUMNS
from quality.engine import PRIMARY_KEY

ALGORITHM = "HMAC-SHA256"
FORMAT_VERSION = 1              # change if the canonical form ever changes
# Columns added after records were already sealed: part of the sealed content only when filled in,
# so every seal made before they existed still matches (the record's content did not change).
ADDED_LATER = {"sites": {"access_info", "landlord_name", "landlord_phone"}}


def _canon(value):
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, (Decimal, float)):
        return f"{Decimal(str(value)):.6f}"
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    return str(value)


def canonical(table: str, row) -> bytes:
    """The exact bytes that are sealed for one record."""
    columns = RAN_COLUMNS[table] + ["last_publication_id"]
    later = ADDED_LATER.get(table, set())
    document = {"v": FORMAT_VERSION, "table": table, "id": str(row[PRIMARY_KEY[table]]),
                "data": {column: _canon(row.get(column)) for column in columns
                         if column not in later or row.get(column) is not None}}
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def seal(key: bytes, table: str, row) -> str:
    return hmac.new(key, canonical(table, row), hashlib.sha256).hexdigest()


def matches(key: bytes, table: str, row, digest: str) -> bool:
    """Constant-time comparison, so timing does not reveal how much of a seal is right."""
    return hmac.compare_digest(seal(key, table, row), digest)
