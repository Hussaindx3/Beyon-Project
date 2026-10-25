"""Encryption at rest for sensitive fields (SR-09, threat model T-20, design change DC-14).

Serial numbers are stored encrypted in every table that holds them: the raw
upload (staging), correction requests and the trusted records (core). The API
encrypts before it writes and decrypts after it reads, so the database only
ever sees ciphertext. Which fields are encrypted is set in app/schema.py
(ENCRYPTED_FIELDS), where CHECK constraints also make the database refuse a
clear-text value in those columns.

Why in the application and not with pgcrypto (the original plan): pgcrypto runs
inside the database server, so the key and the clear value would travel to the
server with every query and could show up in its activity view and logs, where
a database administrator can read them (PostgreSQL documentation, pgcrypto,
"Security Limitations"). Here the key never reaches the database.

Design:
* AES-256-GCM, authenticated encryption (NIST SP 800-38D). The 256-bit key is
  derived from DATA_ENCRYPTION_KEY with HKDF-SHA256 (RFC 5869);
* a new random 96-bit nonce for every value, so two equal serial numbers never
  look alike in the database;
* each ciphertext is bound to its place as "associated data": the area, the
  table, the field, the record ID and, for a correction, the batch and whether it
  is the old or the proposed value. Copying a ciphertext to another record or
  swapping two values makes decryption fail instead of silently giving the wrong
  serial number;
* clear text is never accepted where a ciphertext is expected (no silent
  downgrade);
* the key ID is stored in every value, so the key can be rotated later.

Stored form:  enc:v1:<key id>:<base64url(nonce | ciphertext | tag)>
"""
import base64
import binascii
import os
from functools import lru_cache

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import and_, bindparam, select, update

from app.schema import ENCRYPTED_FIELDS, ENCRYPTED_PREFIX, core_tables, correction_request, staging_tables
from quality.engine import PRIMARY_KEY

NONCE_BYTES = 12                                  # 96 bits, the size GCM is designed for
KDF_INFO = b"ran-data-security/field-encryption/v1"


class DecryptionError(Exception):
    """A stored value is not a valid ciphertext for this place and key (changed, moved or clear text)."""


def is_encrypted_field(table: str, field: str) -> bool:
    return field in ENCRYPTED_FIELDS.get(table, ())


def looks_encrypted(value) -> bool:
    return isinstance(value, str) and value.startswith(ENCRYPTED_PREFIX)


def _context(where: tuple) -> bytes:
    return "|".join("" if part is None else str(part) for part in where).encode()


class FieldCipher:
    """Encrypts and decrypts single values with one key."""

    def __init__(self, secret: bytes, key_id: str):
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=KDF_INFO).derive(secret)
        self._aead = AESGCM(key)
        self.key_id = key_id

    def encrypt(self, value, *where) -> str | None:
        """Encrypt one value for the place described by `where` (None stays None)."""
        if value is None:
            return None
        nonce = os.urandom(NONCE_BYTES)
        sealed = self._aead.encrypt(nonce, str(value).encode("utf-8"), _context(where))
        return f"{ENCRYPTED_PREFIX}{self.key_id}:{base64.urlsafe_b64encode(nonce + sealed).decode('ascii')}"

    def decrypt(self, value, *where) -> str | None:
        """Decrypt one value. Raises DecryptionError if it was changed, moved, or is not encrypted at all."""
        if value is None:
            return None
        if not looks_encrypted(value):
            raise DecryptionError("value is not encrypted")
        key_id, _, body = value[len(ENCRYPTED_PREFIX):].partition(":")
        if key_id != self.key_id:
            raise DecryptionError("value was encrypted with another key")
        try:
            raw = base64.urlsafe_b64decode(body.encode("ascii"))
            plain = self._aead.decrypt(raw[:NONCE_BYTES], raw[NONCE_BYTES:], _context(where))
            return plain.decode("utf-8")
        except (InvalidTag, ValueError, binascii.Error):
            raise DecryptionError("value cannot be decrypted for this place") from None


@lru_cache(maxsize=2)
def _cipher(secret: bytes, key_id: str) -> FieldCipher:
    return FieldCipher(secret, key_id)


def cipher() -> FieldCipher:
    """The cipher for this container's key. Fails clearly if the container has no key."""
    from app.config import settings          # imported here so the module can be used without settings
    return _cipher(settings.data_encryption_secret(), settings.data_encryption_key_id)


# --------------------------------------------------------------------------- whole records

def encrypt_row(table: str, row: dict, *scope) -> dict:
    """A copy of one record with its sensitive fields encrypted for the given place.

    scope: ("staging", batch_id) for a raw upload, ("core",) for a trusted record.
    """
    fields = ENCRYPTED_FIELDS.get(table)
    if not fields:
        return row
    c, out = cipher(), dict(row)
    for field in fields:
        out[field] = c.encrypt(row.get(field), *scope, table, field, row.get(PRIMARY_KEY[table]))
    return out


def decrypt_row(table: str, row, *scope) -> dict:
    """A copy of one record with its sensitive fields decrypted. Raises DecryptionError."""
    fields = ENCRYPTED_FIELDS.get(table)
    if not fields:
        return row
    c, out = cipher(), dict(row)
    for field in fields:
        out[field] = c.decrypt(row.get(field), *scope, table, field, row.get(PRIMARY_KEY[table]))
    return out


def _correction_place(row, part: str) -> tuple:
    return ("correction", row["batch_id"], row["table_name"], row["field"], row["record_id"], part)


def encrypt_correction(row: dict) -> dict:
    """old_value and proposed_value of a correction request, encrypted if the field is sensitive."""
    if not is_encrypted_field(row["table_name"], row["field"]):
        return row
    c = cipher()
    return {**row, "old_value": c.encrypt(row.get("old_value"), *_correction_place(row, "old")),
            "proposed_value": c.encrypt(row.get("proposed_value"), *_correction_place(row, "proposed"))}


def decrypt_correction(row) -> dict:
    """A correction request with readable values. Raises DecryptionError."""
    row = dict(row)
    if not is_encrypted_field(row["table_name"], row["field"]):
        return row
    c = cipher()
    return {**row, "old_value": c.decrypt(row.get("old_value"), *_correction_place(row, "old")),
            "proposed_value": c.decrypt(row.get("proposed_value"), *_correction_place(row, "proposed"))}


# --------------------------------------------------------------------------- existing rows (migration 0010)

def convert_existing(conn, encrypt: bool = True, fields: dict | None = None) -> dict:
    """Encrypt (or, for a downgrade, decrypt) the sensitive values already stored.

    Used by migration 0010 to encrypt the serial numbers stored before encryption
    existed. Safe to run twice: values already in the wanted form are skipped.
    The key is only needed if there is something to convert. Returns how many
    values were converted per place (never the values themselves).

    fields: {table: (field, ...)} to convert, ENCRYPTED_FIELDS by default. A migration passes the
    fields that existed at its own revision: on a new, empty database, migration 0010 runs before
    0014 adds the site columns, and reading them there stopped the first installation (F-22).
    """
    def todo(value) -> bool:
        return value is not None and looks_encrypted(value) != encrypt

    def convert(value, *where):
        c = cipher()
        return c.encrypt(value, *where) if encrypt else c.decrypt(value, *where)

    counts = {}
    for table, names in (ENCRYPTED_FIELDS if fields is None else fields).items():
        raw, trusted, key = staging_tables[table], core_tables[table], PRIMARY_KEY[table]
        for field in names:
            # Raw uploads
            rows = conn.execute(select(raw.c.row_id, raw.c.batch_id, raw.c[key], raw.c[field])
                                .where(raw.c[field].is_not(None))).all()
            changes = [{"b_row": r[0], "b_value": convert(r[3], "staging", r[1], table, field, r[2])}
                       for r in rows if todo(r[3])]
            if changes:
                conn.execute(update(raw).where(raw.c.row_id == bindparam("b_row"))
                             .values({field: bindparam("b_value")}), changes)
            counts[f"staging.{table}.{field}"] = len(changes)

            # Correction requests on this field (old and proposed value)
            requests = conn.execute(select(correction_request).where(and_(
                correction_request.c.table_name == table, correction_request.c.field == field))).mappings().all()
            changes = []
            for r in requests:
                if todo(r["old_value"]) or todo(r["proposed_value"]):
                    old, new = r["old_value"], r["proposed_value"]
                    changes.append({
                        "b_id": r["request_id"],
                        "b_old": convert(old, *_correction_place(r, "old")) if todo(old) else old,
                        "b_new": convert(new, *_correction_place(r, "proposed")) if todo(new) else new})
            if changes:
                conn.execute(update(correction_request).where(correction_request.c.request_id == bindparam("b_id"))
                             .values(old_value=bindparam("b_old"), proposed_value=bindparam("b_new")), changes)
            counts[f"app.correction_request.{table}.{field}"] = len(changes)

            # Trusted records (their integrity seals stay valid: a seal covers the content, not the stored form)
            rows = conn.execute(select(trusted.c[key], trusted.c[field])).all()
            changes = [{"b_id": r[0], "b_value": convert(r[1], "core", table, field, r[0])}
                       for r in rows if todo(r[1])]
            if changes:
                conn.execute(update(trusted).where(trusted.c[key] == bindparam("b_id"))
                             .values({field: bindparam("b_value")}), changes)
            counts[f"core.{table}.{field}"] = len(changes)
    return counts
