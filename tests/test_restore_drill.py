"""Backup and restore drill (tools/restore_drill.py, backend/app/restore_check.py; runbook section 7, TC-40)
and the first installation on an empty database (F-22)."""
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest
from sqlalchemy import update

from app import audit
from app.config import settings
from app.field_crypto import convert_existing
from app.restore_check import check
from app.schema import sites
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_corrections import dataset, lab  # noqa: F401
from tests.test_integrity import published  # noqa: F401
from tests.test_rbac import people, token_for  # noqa: F401
from tools import restore_drill as drill

ROOT = Path(__file__).resolve().parent.parent
LIVE = "randb"


# --------------------------------------------------------------------------- comparing the copy with the lab

def test_the_snapshot_is_read_table_by_table():
    text = "app.users|3|aaa\naudit.audit_event|120|bbb\n\n"
    assert drill.parse_snapshot(text) == {"app.users": (3, "aaa"), "audit.audit_event": (120, "bbb")}


def test_the_copy_must_equal_the_lab_except_what_the_lab_changed_meanwhile():
    before = {"app.users": (3, "a"), "audit.audit_event": (10, "e"), "core.sites": (5, "s")}
    after = {"app.users": (3, "a"), "audit.audit_event": (11, "f"), "core.sites": (5, "s")}
    same = drill.compare(before, after, {**after, "audit.audit_event": (10, "e")})
    assert same == {"equal": ["app.users", "core.sites"], "changed": ["audit.audit_event"], "problems": [], "rows": 8}
    differs = drill.compare(before, after, {"app.users": (3, "x"), "audit.audit_event": (10, "e"),
                                            "core.extra": (0, "z")})
    assert differs["problems"] == ["core.sites: missing in the copy", "core.extra: in the copy but not in the lab",
                                   "app.users: 3 rows in the copy, 3 in the lab, or the content differs"]


def test_destructive_steps_only_ever_name_the_scratch_database(monkeypatch):
    monkeypatch.setattr(drill, "docker", lambda: "docker")
    for script in ("create", "restore", "restore_clean", "drop"):
        assert "$POSTGRES_DB" not in drill.SCRIPTS[script] and '"$1"' in drill.SCRIPTS[script]
        assert drill.db_command(script, drill.SCRATCH)[-2:] == ["sh", drill.SCRATCH]
    assert "down" not in " ".join(drill.SCRIPTS.values()) and "-v" not in drill.SCRIPTS["drop"]
    assert drill.check_command()[4:6] == ["-e", f"POSTGRES_DB={drill.SCRATCH}"]
    assert drill.fresh_command()[-3:] == ["-e", f"POSTGRES_DB={drill.FRESH}", "migrate"]


def test_backups_are_ignored_by_git():
    lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "backups/" in lines and "*.dump" in lines


# --------------------------------------------------------------------------- the drill, with Docker replaced

class FakeLab:
    """Answers each command like the lab would; records what was asked."""

    def __init__(self, restore_code=0, check_result=None, fresh_tables=None):
        self.calls, self.restore_code = [], restore_code
        self.check_result = check_result or {"database": drill.SCRATCH, "events_checked": 120, "anchors_checked": 4,
                                             "file_anchors": 2, "chain_valid": True, "chain_problem": None,
                                             "first_bad_event_id": None, "records_checked": 50, "verified": 50,
                                             "mismatch": 0, "unsealed": 0, "missing": 0, "unknown_key": 0}
        self.tables = "public.alembic_version|1|v\napp.users|3|aaa\ncore.sites|50|sss\n"
        self.fresh_tables = fresh_tables or "public.alembic_version|1|v\napp.users|0|e\ncore.sites|0|e\n"

    def __call__(self, command, stdin_file=None, stdout_file=None, input_text=None):
        self.calls.append(command)
        words = " ".join(command)

        def answer(code=0, out=""):
            return subprocess.CompletedProcess(command, code, out, "pg_restore: error: boom" if code else "")
        if "pg_isready" in words:
            return answer(out=LIVE)
        if "chain_anchors.jsonl" in words:
            Path(command[-1]).write_text('{"last_event_id":7,"last_hash":"h"}\n', encoding="utf-8")
            return answer()
        if "pg_dump" in words:
            stdout_file.write_bytes(b"PGDMP backup")
            return answer()
        if "pg_restore" in words:
            return answer(self.restore_code)
        if "app.restore_check" in words:
            return answer(out=json.dumps(self.check_result) + "\n")
        if "psql" in words:
            return answer(out=self.fresh_tables if command[-1] == drill.FRESH else self.tables)
        return answer()                         # createdb, dropdb, migrate


@pytest.fixture
def lab_runner(tmp_path, monkeypatch):
    def make(**kwargs):
        fake = FakeLab(**kwargs)
        monkeypatch.setattr(drill, "run", fake)
        monkeypatch.setattr(drill, "docker", lambda: "docker")
        monkeypatch.setattr(drill, "ROOT", tmp_path)
        monkeypatch.setattr(drill, "BACKUPS", tmp_path / "backups")
        monkeypatch.setattr(drill, "backups_ignored_by_git", lambda: True)
        return fake
    return make


def test_a_good_backup_passes_every_step_and_the_scratch_databases_are_removed(lab_runner, tmp_path, capsys):
    fake = lab_runner()
    assert drill.drill("2026-10-25_1300") == 0
    out = capsys.readouterr().out
    assert "Restore drill: PASS" in out and "[FAIL]" not in out
    assert "every trusted record verified: 50 of 50" in out and "2 from the saved anchor file" in out
    words = [" ".join(c) for c in fake.calls]
    assert next(i for i, w in enumerate(words) if "chain_anchors" in w) < next(i for i, w in enumerate(words)
                                                                               if "pg_dump" in w)  # anchors first
    assert [c[-1] for c in fake.calls if "dropdb" in " ".join(c) and "createdb" not in " ".join(c)] == \
        [drill.SCRATCH, drill.FRESH]
    for command in fake.calls:                  # the live database is never created, restored into or dropped
        if any(word in " ".join(command) for word in ("createdb", "pg_restore", "dropdb")):
            assert LIVE not in command
    backup = tmp_path / "backups" / "randb_2026-10-25_1300.dump"
    assert (tmp_path / "backups" / "randb_2026-10-25_1300.dump.sha256").read_text().startswith(drill.sha256(backup))


def test_a_restore_error_fails_and_still_removes_the_copy(lab_runner, capsys):
    fake = lab_runner(restore_code=1)
    assert drill.drill("x") == 1
    out = capsys.readouterr().out
    assert "[FAIL] restore failed (1): pg_restore: error: boom" in out and "Restore drill: FAIL" in out
    assert fake.calls[-1][-1] == drill.SCRATCH and "dropdb" in " ".join(fake.calls[-1])


def test_a_copy_unreadable_with_the_keys_fails_and_says_why(lab_runner, capsys):
    lab_runner(check_result={**FakeLab().check_result, "chain_valid": False, "chain_problem": "hash_mismatch",
                             "first_bad_event_id": 1, "verified": 0, "mismatch": 50})
    assert drill.drill("x") == 1
    out = capsys.readouterr().out
    assert "[FAIL] audit chain: hash_mismatch at event 1" in out and "[FAIL] trusted records: {'mismatch': 50}" in out
    assert "the copy cannot be read with the keys in the secrets folder" in out


def test_a_new_laptop_must_get_the_same_tables(lab_runner, capsys):
    lab_runner(fresh_tables="public.alembic_version|1|old\napp.users|0|e\n")
    assert drill.drill("x") == 1
    assert "[FAIL] missing ['core.sites'], extra [], schema version the same: False" in capsys.readouterr().out


def test_nothing_is_done_when_backups_would_reach_git_or_the_names_clash(lab_runner, monkeypatch, capsys):
    fake = lab_runner()
    monkeypatch.setattr(drill, "backups_ignored_by_git", lambda: False)
    assert drill.drill("x") == 2 and len(fake.calls) == 1 and "not ignored by Git" in capsys.readouterr().out
    monkeypatch.setattr(drill, "run", lambda command, **_: subprocess.CompletedProcess(command, 0, drill.SCRATCH, ""))
    assert drill.drill("x") == 2 and "the name of a scratch database" in capsys.readouterr().out


# --------------------------------------------------------------------------- the check inside the API container

def anchor_lines(db) -> list[str]:
    with db.connect() as conn:
        audit.verify_and_anchor(conn, "test")
    return Path(settings.audit_anchor_file).read_text(encoding="utf-8").splitlines()


def test_a_faithful_copy_reads_back_with_the_keys(db, published):
    lines = anchor_lines(db)
    with db.connect() as conn:
        result = check(conn, lines)
    assert result["ok"] and result["chain_valid"] and result["file_anchors"] == 1
    assert result["verified"] == result["records_checked"] == published["records_published"]


def test_a_changed_record_or_a_lost_event_is_found(db, published):
    lines = anchor_lines(db)
    with db.begin() as conn:
        conn.execute(update(sites).where(sites.c.site_id == sites.c.site_id).values(site_name="Changed"))
    with db.connect() as conn:
        changed = check(conn, lines)
        assert not changed["ok"] and changed["mismatch"] > 0
        lost = check(conn, lines + ['{"last_event_id": 999999, "last_hash": "x"}'])
        assert lost["chain_problem"] == "truncated" and lost["first_bad_event_id"] == 999999
        assert check(conn, lines + ["\x00\x00"])["chain_problem"] == "anchor_file_damaged"


# --------------------------------------------------------------------------- F-22: a first installation

def test_migration_0010_converts_only_the_fields_of_its_own_revision(db):
    path = ROOT / "backend" / "migrations" / "versions" / "0010_encrypt_serial_numbers.py"
    spec = importlib.util.spec_from_file_location("migration_0010", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.FIELDS == {"equipment": ("serial_number",)}
    assert "fields=FIELDS" in path.read_text(encoding="utf-8")
    with db.begin() as conn:
        assert all(".equipment." in place for place in convert_existing(conn, fields=module.FIELDS))
        assert any(".sites." in place for place in convert_existing(conn))       # today's fields by default
