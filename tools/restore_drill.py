"""Backup and restore drill (runbook section 7, TC-40): makes a backup of the running lab and proves it
can be restored and read back with the lab's keys, without touching the live database.

    python -m tools.restore_drill        in Command Prompt, in the project folder, with the lab running

1. Copies the audit-chain anchor file, then makes the backup the way the runbook does (pg_dump, custom
   format) into backups\\ (ignored by Git), and writes its SHA-256 next to it. The anchors are copied
   first: an anchor written between the two steps would point at an event the backup does not hold.
2. Creates a separate scratch database in the same PostgreSQL, checks the SHA-256 again, restores the
   backup into it and compares every table with the live one (number of rows and a fingerprint of the
   content). A table the lab itself changed while the backup was made (the audit log, for example) is
   named and left to step 3.
3. Checks the restored copy with the lab's own keys, inside the API container (backend/app/restore_check.py):
   the audit chain intact against the anchors saved with the backup, every trusted record's seal
   verified, the encrypted fields readable.
4. Restores the same backup again over the copy with the runbook's own restore command (--clean
   --if-exists), and compares again: the command works over an existing database.
5. A new laptop: runs the migrations on a second, empty scratch database and checks they build the same
   tables and schema version as the lab's (a restore onto a new laptop starts with a first installation;
   finding F-22). The first migration also sets the application account's password to the one in the
   secrets folder, which is the one it already has.
6. Drops both scratch databases, whatever happened before.

The live database is only read (pg_dump and the comparison); no service is stopped and docker compose
down -v is never used. After a code update, run docker compose up --build -d first (runbook section 8):
the check runs in the API and migration images. The backup holds password hashes and encrypted values: keep it offline and
encrypted, next to a copy of the secrets folder (runbook section 7). This report shows counts and the
SHA-256 of the file, never a value.
"""
import hashlib
import json
import shutil
# Docker and Git only, with fixed arguments and no shell on this computer (Bandit B404 reviewed 25 Oct)
import subprocess  # nosec B404
import sys
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKUPS = ROOT / "backups"
SCRATCH = "ran_restore_check"            # the restored copy; never the live database (checked before use)
FRESH = "ran_fresh_check"                # an empty database for the migrations (step 5)

# Exact count and content fingerprint of every table, read as the database administrator inside the db
# container. Each row's text form is hashed and the hashes are sorted, so the order rows are stored in
# does not matter. Table names come from the catalogue and are quoted with %I: nothing is typed in.
SNAPSHOT_SQL = """
SELECT t.table_schema || '.' || t.table_name,
       (xpath('/row/n/text()', x))[1]::text,
       (xpath('/row/h/text()', x))[1]::text
FROM information_schema.tables t,
     LATERAL query_to_xml(format(
       'SELECT count(*) AS n, md5(coalesce(string_agg(md5(r::text), '''' ORDER BY md5(r::text)), '''')) AS h '
       'FROM %I.%I r', t.table_schema, t.table_name), false, true, '') AS x
WHERE t.table_type = 'BASE TABLE' AND t.table_schema NOT IN ('pg_catalog', 'information_schema')
ORDER BY 1;
"""

# Run by sh inside the db container; the database name is passed as $1, never pasted into the script
PSQL = 'psql -U "$POSTGRES_USER" -d "$1" -X -A -t -F "|" -v ON_ERROR_STOP=1'
SCRIPTS = {
    "ready": 'pg_isready -q -U "$POSTGRES_USER" -d "$POSTGRES_DB" && printf %s "$POSTGRES_DB"',
    "snapshot": PSQL,
    "dump": 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc',
    "create": 'dropdb -U "$POSTGRES_USER" --if-exists --force "$1" && createdb -U "$POSTGRES_USER" -T template0 "$1"',
    "restore": 'pg_restore -U "$POSTGRES_USER" -d "$1"',
    "restore_clean": 'pg_restore -U "$POSTGRES_USER" -d "$1" --clean --if-exists',
    "drop": 'dropdb -U "$POSTGRES_USER" --if-exists --force "$1"',
}


def docker() -> str:
    found = shutil.which("docker")
    if not found:
        raise FileNotFoundError("Docker was not found. Start Docker Desktop.")
    return found


def db_command(script: str, *args: str) -> list[str]:
    return [docker(), "compose", "exec", "-T", "db", "sh", "-c", SCRIPTS[script], "sh", *args]


def anchor_copy_command(target: Path) -> list[str]:
    return [docker(), "compose", "cp", "api:/anchors/chain_anchors.jsonl", str(target)]


def fresh_command() -> list[str]:
    """The migration job on the empty scratch database (no dependency started, removed when done)."""
    return [docker(), "compose", "run", "--rm", "--no-deps", "-e", f"POSTGRES_DB={FRESH}", "migrate"]


def check_command() -> list[str]:
    return [docker(), "compose", "exec", "-T", "-e", f"POSTGRES_DB={SCRATCH}", "api",
            "python", "-m", "app.restore_check"]


def run(command: list[str], stdin_file: Path | None = None, stdout_file: Path | None = None,
        input_text: str | None = None) -> subprocess.CompletedProcess:
    """Runs one command in the project folder; its output comes back as text, unless it goes to a file."""
    with ExitStack() as files:
        source = files.enter_context(stdin_file.open("rb")) if stdin_file else None
        target = files.enter_context(stdout_file.open("wb")) if stdout_file else subprocess.PIPE
        data = input_text.encode() if input_text is not None else None
        if source is None and data is None:
            source = subprocess.DEVNULL
        # Docker with the arguments built above (Bandit B603 reviewed 25 Oct)
        proc = subprocess.run(command, stdin=source, input=data, stdout=target, stderr=subprocess.PIPE,  # nosec B603
                              cwd=ROOT, timeout=1800, check=False)
    out = proc.stdout.decode("utf-8", "replace") if proc.stdout else ""
    return subprocess.CompletedProcess(command, proc.returncode, out, proc.stderr.decode("utf-8", "replace"))


def backups_ignored_by_git() -> bool:
    git = shutil.which("git")
    if not git:
        return False
    # Fixed arguments (Bandit B603 reviewed 25 Oct)
    return subprocess.run([git, "check-ignore", "-q", "backups/probe.dump"], cwd=ROOT,  # nosec B603
                          capture_output=True, check=False).returncode == 0


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_snapshot(text: str) -> dict:
    """{schema.table: (rows, fingerprint)} from the psql output of SNAPSHOT_SQL."""
    tables = {}
    for line in text.splitlines():
        if line.strip():
            name, rows, fingerprint = line.strip().split("|")
            tables[name] = (int(rows), fingerprint)
    return tables


def compare(before: dict, after: dict, restored: dict) -> dict:
    """Tables equal in the copy, tables the lab changed during the backup, and every difference."""
    changed = sorted(t for t in before if before[t] != after.get(t))
    problems = [f"{t}: missing in the copy" for t in sorted(after.keys() - restored.keys())]
    problems += [f"{t}: in the copy but not in the lab" for t in sorted(restored.keys() - after.keys())]
    equal = []
    for table in sorted(after.keys() & restored.keys()):
        if table in changed:
            continue
        if restored[table] == after[table]:
            equal.append(table)
        else:
            problems.append(f"{table}: {restored[table][0]} rows in the copy, {after[table][0]} in the lab, "
                            "or the content differs")
    return {"equal": equal, "changed": changed, "problems": problems,
            "rows": sum(after[t][0] for t in equal)}


class Failed(Exception):
    pass


def report(ok: bool, passed: str, failed: str) -> bool:
    print(f"[{'PASS' if ok else 'FAIL'}] {passed if ok else failed}")
    return ok


def step(ok: bool, passed: str, failed: str) -> None:
    if not report(ok, passed, failed):
        raise Failed()                      # already printed


def snapshot(database: str) -> dict:
    proc = run(db_command("snapshot", database), input_text=SNAPSHOT_SQL)
    if proc.returncode != 0:
        raise Failed(f"could not read the tables of {database}: {proc.stderr.strip()[-300:]}")
    return parse_snapshot(proc.stdout)


def restore_and_compare(dump: Path, script: str, before: dict, after: dict, label: str) -> dict:
    proc = run(db_command(script, SCRATCH), stdin_file=dump)
    step(proc.returncode == 0, f"{label}: no error",
         f"{label} failed ({proc.returncode}): {proc.stderr.strip()[-400:]}")
    result = compare(before, after, snapshot(SCRATCH))
    step(not result["problems"], f"{label}: {len(result['equal'])} tables equal to the lab "
         f"({result['rows']:,} rows)", f"{label}: " + "; ".join(result["problems"][:5]))
    return result


def drill(stamp: str) -> int:
    proc = run(db_command("ready"))
    if proc.returncode != 0 or not proc.stdout.strip():
        print("The lab's database is not running. Start it with docker compose up -d and try again.")
        return 2
    live = proc.stdout.strip()
    if live in (SCRATCH, FRESH):
        print(f"The live database is called {live}, the name of a scratch database. Nothing was done.")
        return 2
    if not backups_ignored_by_git():
        print("backups\\ is not ignored by Git (a backup holds password hashes): add backups/ to .gitignore first.")
        return 2

    BACKUPS.mkdir(exist_ok=True)
    dump = BACKUPS / f"randb_{stamp}.dump"
    anchors = BACKUPS / f"chain_anchors_{stamp}.jsonl"
    created = []
    try:
        print(f"Backup of the live database {live} (it is only read)")
        before = snapshot(live)
        proc = run(anchor_copy_command(anchors))
        step(proc.returncode == 0 and anchors.is_file(), f"anchor file saved: {anchors.relative_to(ROOT)}",
             f"could not copy the anchor file: {proc.stderr.strip()[-300:]}")
        proc = run(db_command("dump"), stdout_file=dump)
        size = dump.stat().st_size if dump.is_file() else 0
        step(proc.returncode == 0 and size > 0, f"backup made: {dump.relative_to(ROOT)} ({size / 1e6:.1f} MB)",
             f"pg_dump failed ({proc.returncode}): {proc.stderr.strip()[-300:]}")
        digest = sha256(dump)
        dump.with_name(dump.name + ".sha256").write_text(f"{digest} *{dump.name}\n", encoding="ascii")
        print(f"       SHA-256 {digest} (saved next to it)")
        after = snapshot(live)

        print(f"Restore into the scratch database {SCRATCH}")
        proc = run(db_command("create", SCRATCH))
        created.append(SCRATCH)
        step(proc.returncode == 0, "scratch database created", f"could not create it: {proc.stderr.strip()[-300:]}")
        step(sha256(dump) == digest, "SHA-256 of the backup checked before the restore",
             "the backup changed since it was made")
        first = restore_and_compare(dump, "restore", before, after, "restore")
        if first["changed"]:
            print(f"       changed by the lab while the backup was made, checked in the next step: "
                  f"{', '.join(first['changed'])}")

        print("Restored copy read with the lab's keys (API container)")
        proc = run(check_command(), stdin_file=anchors)
        try:
            result = json.loads(proc.stdout.strip().splitlines()[-1])
        except (IndexError, ValueError):
            raise Failed(f"the check did not answer ({proc.returncode}): {proc.stderr.strip()[-300:]}") from None
        step(result.get("database") == SCRATCH, f"checked the copy ({SCRATCH}), not the live database",
             f"the check read {result.get('database')} instead of {SCRATCH}")
        problems = {p: result[p] for p in ("mismatch", "unsealed", "missing", "unknown_key") if result[p]}
        checks = [report(result["chain_valid"], f"audit chain intact: {result['events_checked']:,} events, "
                         f"{result['anchors_checked']} anchors ({result['file_anchors']} from the saved anchor file)",
                         f"audit chain: {result['chain_problem']} at event {result['first_bad_event_id']}"),
                  report(not problems and result["records_checked"] > 0,
                         f"every trusted record verified: {result['verified']:,} of {result['records_checked']:,} "
                         "(seals and encrypted fields)", f"trusted records: {problems or 'none found in the copy'}")]
        if not all(checks):
            raise Failed("the copy cannot be read with the keys in the secrets folder" if problems or
                         result["chain_problem"] in ("hash_mismatch", "unknown_key") else "")

        print("The runbook's restore command (--clean --if-exists) over the existing copy")
        restore_and_compare(dump, "restore_clean", before, after, "restore again")

        print(f"A new laptop: the migrations on the empty database {FRESH}")
        proc = run(db_command("create", FRESH))
        created.append(FRESH)
        step(proc.returncode == 0, "empty database created", f"could not create it: {proc.stderr.strip()[-300:]}")
        proc = run(fresh_command())
        step(proc.returncode == 0, "migrations ran to the end",
             f"migrations failed ({proc.returncode}): {proc.stderr.strip()[-400:]}")
        fresh = snapshot(FRESH)
        version = "public.alembic_version"
        missing, extra = sorted(after.keys() - fresh.keys()), sorted(fresh.keys() - after.keys())
        step(not missing and not extra and fresh.get(version) == after.get(version),
             f"same {len(fresh)} tables and schema version as the lab",
             f"missing {missing[:5]}, extra {extra[:5]}, schema version the same: "
             f"{fresh.get(version) == after.get(version)}")
        print("Restore drill: PASS")
        print(f"Next: copy {dump.name}, its .sha256 and {anchors.name} to an encrypted offline medium, with the "
              "secrets folder; then delete them from this laptop if they are not needed here.")
        return 0
    except Failed as problem:
        print(f"Restore drill: FAIL ({problem})" if str(problem) else "Restore drill: FAIL")
        return 1
    finally:
        for database in created:
            proc = run(db_command("drop", database))
            print(f"Scratch database {database} removed" if proc.returncode == 0 else
                  f"Could not remove the scratch database {database}: {proc.stderr.strip()[-200:]}")


def main() -> int:
    try:
        return drill(datetime.now().strftime("%Y-%m-%d_%H%M"))
    except FileNotFoundError as missing:
        print(missing)
        return 2
    except subprocess.TimeoutExpired as slow:
        print(f"Restore drill: FAIL (a step took longer than {slow.timeout:.0f} s: {slow.cmd[2:5]})")
        return 1


if __name__ == "__main__":
    sys.exit(main())
