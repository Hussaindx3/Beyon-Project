"""Load RAN CSV files into the staging area of the database.

Used by the command line (files in a folder) and by the upload endpoint (files
sent through the API). Both go through the SAME checks.

Security measures (secure ingestion, trust boundary TB-2):
* every file is checked BEFORE anything is written: exact column headers, UTF-8
  text only, maximum size and maximum number of rows. From a folder the files
  have the table names (sites.csv ...); uploaded files may have any .csv name,
  and each is recognised by its first row, which must be exactly the columns
  of one table (26 Oct: people keep a month's files under their own names);
* error messages never repeat file content or an uploaded file's name (only the
  table, the file's position and the rule broken);
* the whole load runs in ONE transaction: either every file is loaded or nothing is;
* values are inserted as parameters (no SQL is built from file content);
* the load uses the limited application account, which can only add rows to
  staging, never change or delete them;
* sensitive fields (serial numbers) are encrypted before they are stored
  (app/field_crypto.py), so the database never holds them in clear text;
* each load is recorded as a batch (who, when, how many rows).

Usage inside the API container:
    python -m app.loader --data /data
"""
import argparse
import csv
import getpass
import io
from pathlib import Path, PurePath

from sqlalchemy import insert

from app.field_crypto import encrypt_row
from app.schema import RAN_COLUMNS, load_batch, staging_tables

MAX_FILE_BYTES = 50 * 1024 * 1024   # 50 MB per file
MAX_ROWS = 500_000                  # per file
EXPECTED_FILES = tuple(f"{name}.csv" for name in RAN_COLUMNS)


class LoadError(Exception):
    """A file failed a safety check; nothing was loaded."""


def parse_csv(name: str, lines) -> list:
    """Check one table's CSV text and return its rows. Raises LoadError."""
    expected_columns = RAN_COLUMNS[name]
    reader = csv.DictReader(lines)
    if reader.fieldnames != expected_columns:
        raise LoadError(f"{name}.csv has unexpected columns (expected: {', '.join(expected_columns)})")
    rows = []
    for row in reader:
        if len(rows) >= MAX_ROWS:
            raise LoadError(f"{name}.csv has more than {MAX_ROWS:,} rows")
        if None in row:  # a line with more values than columns
            raise LoadError(f"{name}.csv line {reader.line_num} has extra values")
        # Empty text becomes NULL so missing values are easy to find later
        rows.append({col: (row[col] if row[col] not in ("", None) else None) for col in expected_columns})
    return rows


def read_and_check(data_dir: Path) -> dict:
    """Read every expected file from a folder and check it. Raises LoadError on the first problem."""
    data = {}
    for name in RAN_COLUMNS:
        path = data_dir / f"{name}.csv"
        if not path.is_file():
            raise LoadError(f"Missing file: {name}.csv")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise LoadError(f"{name}.csv is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
        with path.open(newline="", encoding="utf-8") as f:
            data[name] = parse_csv(name, f)
    return data


def safe_file_name(file_name: str) -> str:
    """Only the last part of a name counts ('../../x/sites.csv' -> 'sites.csv'). Nothing is ever saved to disk."""
    return PurePath((file_name or "").replace("\\", "/")).name


def table_of(text: str) -> str | None:
    """The table whose exact columns are the first row of this CSV text, or None."""
    first = next(csv.reader(io.StringIO(text, newline="")), None)
    return next((name for name, columns in RAN_COLUMNS.items() if first == columns), None)


def check_uploaded(files: list) -> dict:
    """Check uploaded files given as [(file name, bytes), ...], in any order and under any .csv name: each is
    recognised by its first row. Raises LoadError on the first problem; the message names the table or the
    file's position, never the uploaded name or any content."""
    count, found = len(files), {}
    for position, (file_name, raw) in enumerate(files, start=1):
        which = f"File {position} of {count}"
        if not safe_file_name(file_name).lower().endswith(".csv"):
            raise LoadError(f"{which} is not a CSV file (.csv)")
        if len(raw) > MAX_FILE_BYTES:
            raise LoadError(f"{which} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
        if b"\x00" in raw:
            raise LoadError(f"{which} contains binary data, not text")
        try:
            text = raw.decode("utf-8-sig")            # accepts the byte-order mark Excel adds
        except UnicodeDecodeError:
            raise LoadError(f"{which} is not valid UTF-8 text") from None
        name = table_of(text)
        if name is None:
            raise LoadError(f"{which} has unexpected columns: its first row must be exactly the columns of one "
                            f"table ({', '.join(RAN_COLUMNS)}; docs/data_dictionary.md)")
        if name in found:
            raise LoadError(f"File {found[name][0]} and file {position} of {count} both hold the {name} table")
        found[name] = (position, text)
    data = {}
    for name in RAN_COLUMNS:                          # the tables in their usual order
        if name not in found:
            raise LoadError(f"Missing the {name} table: no file starts with its columns "
                            f"({', '.join(RAN_COLUMNS[name])})")
        data[name] = parse_csv(name, io.StringIO(found[name][1], newline=""))
    return data


def store_batch(conn, data: dict, source: str, loaded_by: str) -> dict:
    """Insert checked data as one batch. The caller commits (all or nothing)."""
    counts = {name: len(rows) for name, rows in data.items()}
    # Staging is insert-only (no UPDATE permission), so totals are recorded up front
    batch_id = conn.execute(
        insert(load_batch)
        .values(source=source, loaded_by=loaded_by, row_count=sum(counts.values()))
        .returning(load_batch.c.batch_id)
    ).scalar_one()
    for name, rows in data.items():
        if rows:
            conn.execute(insert(staging_tables[name]),
                         [{"batch_id": batch_id, **encrypt_row(name, r, "staging", batch_id)} for r in rows])
    return {"batch_id": batch_id, "rows": counts}


def load_directory(data_dir: Path, engine, loaded_by: str) -> dict:
    data = read_and_check(data_dir)           # all checks happen before any write
    with engine.begin() as conn:              # one transaction: all or nothing
        return store_batch(conn, data, source=str(data_dir), loaded_by=loaded_by)


def main() -> None:
    parser = argparse.ArgumentParser(description="Load RAN CSV files into the staging area.")
    parser.add_argument("--data", default="/data", help="folder with the CSV files (default: /data)")
    args = parser.parse_args()

    from app.db import engine  # imported here so the file checks can be tested without a database

    try:
        result = load_directory(Path(args.data), engine, loaded_by=f"cli:{getpass.getuser()}")
    except LoadError as error:
        raise SystemExit(f"Load rejected: {error}")
    print(f"Loaded batch {result['batch_id']} into the staging area:")
    for name, count in result["rows"].items():
        print(f"  {name:<13} {count:>7,} rows")


if __name__ == "__main__":
    main()
