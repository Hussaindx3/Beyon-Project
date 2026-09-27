"""Load RAN CSV files into the staging area of the database.

Security measures (secure ingestion):
* every file is checked BEFORE anything is written: exact column headers,
  maximum file size and maximum number of rows;
* the whole load runs in ONE transaction: either every file is loaded or nothing is;
* values are inserted as parameters (no SQL is built from file content);
* the load uses the limited application account, which can only add rows to
  staging, never change or delete them;
* each load is recorded as a batch (who, when, how many rows).

Usage inside the API container:
    python -m app.loader --data /data
"""
import argparse
import csv
import getpass
from pathlib import Path

from sqlalchemy import insert

from app.schema import RAN_COLUMNS, load_batch, staging_tables

MAX_FILE_BYTES = 50 * 1024 * 1024   # 50 MB per file
MAX_ROWS = 500_000                  # per file


class LoadError(Exception):
    """A file failed a safety check; nothing was loaded."""


def read_and_check(data_dir: Path) -> dict:
    """Read every expected file and check it. Raises LoadError on the first problem."""
    data = {}
    for name, expected_columns in RAN_COLUMNS.items():
        path = data_dir / f"{name}.csv"
        if not path.is_file():
            raise LoadError(f"Missing file: {name}.csv")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise LoadError(f"{name}.csv is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
        with path.open(newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            if reader.fieldnames != expected_columns:
                raise LoadError(f"{name}.csv has unexpected columns: {reader.fieldnames}")
            rows = []
            for row in reader:
                if len(rows) >= MAX_ROWS:
                    raise LoadError(f"{name}.csv has more than {MAX_ROWS:,} rows")
                if None in row:  # a line with more values than columns
                    raise LoadError(f"{name}.csv line {reader.line_num} has extra values")
                # Empty text becomes NULL so missing values are easy to find later
                rows.append({col: (row[col] if row[col] != "" else None) for col in expected_columns})
        data[name] = rows
    return data


def load_directory(data_dir: Path, engine, loaded_by: str) -> dict:
    data = read_and_check(data_dir)           # all checks happen before any write
    counts = {name: len(rows) for name, rows in data.items()}
    with engine.begin() as conn:              # one transaction: all or nothing
        # Staging is insert-only (no UPDATE permission), so totals are recorded up front
        batch_id = conn.execute(
            insert(load_batch)
            .values(source=str(data_dir), loaded_by=loaded_by, row_count=sum(counts.values()))
            .returning(load_batch.c.batch_id)
        ).scalar_one()
        for name, rows in data.items():
            if rows:
                conn.execute(insert(staging_tables[name]), [{"batch_id": batch_id, **r} for r in rows])
    return {"batch_id": batch_id, "rows": counts}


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
