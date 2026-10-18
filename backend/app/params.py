"""Bounds for numeric request parameters (found by the injection test, TC-12, finding F-12).

A record number or a page offset larger than PostgreSQL's 64-bit integers used to reach the
database and fail there (a server error). Every ID and offset now has an upper bound, so such a
value is refused as invalid input (422) before any SQL runs.
"""
from typing import Annotated

from fastapi import Path

MAX_ID = 2**63 - 1              # PostgreSQL BIGINT, the type of every ID column
MAX_OFFSET = 1_000_000          # pages hold at most 100 items; no list comes near this

Id = Annotated[int, Path(gt=0, le=MAX_ID, description="A record number")]
