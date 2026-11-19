"""Dataset upload (FR-01): RAN CSV files sent through the API into the staging area.

Trust boundary TB-2: uploaded files are untrusted. Before anything is stored,
every file goes through the same checks as the command-line loader (headers,
UTF-8 text, size, row count). The six files may have any .csv names: each is
recognised by its first row, the exact columns of one table. The request size
is checked before the body is even read (see UploadSizeLimit), so an oversized
upload cannot fill the server's memory or disk. Nothing is ever written to the
file system.
"""
import logging
from datetime import datetime

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.engine import Connection
from starlette.responses import JSONResponse

from app.auth import AuthContext
from app.authz import require
from app.config import settings
from app.db import get_connection
from app.loader import EXPECTED_FILES, MAX_FILE_BYTES, LoadError, check_uploaded, store_batch
from app.params import Id, MAX_OFFSET
from app.responses import FORBIDDEN, INVALID, NOT_FOUND, UNAUTHORIZED, ErrorMessage
from app.schema import RAN_COLUMNS, load_batch, staging_tables

router = APIRouter(prefix="/datasets", tags=["Datasets"], responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
security_log = logging.getLogger("ran_security")

UPLOAD_PATH = "/datasets/upload"
SHEET_CHECK_PATH = "/sheets/check"
FILE_SCAN_PATH = "/files/scan"
SITE_SHEET_PATH = "/site-sheets"                # one sheet of new sites (app/site_sheets.py, DC-61)
TOO_LARGE = {413: {"model": ErrorMessage, "description": "Upload larger than the allowed size"}}


class BatchSummary(BaseModel):
    batch_id: int
    source: str
    loaded_by: str
    loaded_at: datetime | None = None       # when it was uploaded (UTC); Home shows it in Bahrain time (DC-59)
    row_count: int
    rows: dict[str, int]


class UploadSizeLimit:
    """ASGI middleware: refuse an upload that is too large BEFORE its body is read.

    Without this, the web framework would first save the whole upload to a
    temporary file, and only then could the endpoint notice it was too big.
    """

    def __init__(self, app):
        self.app = app

    @staticmethod
    def limit_mb(path: str) -> int | None:
        """The largest request (in MB) a path accepts: the six RAN files, or one sheet, one file to check or one
        sheet of new sites (20 MB of file plus the multipart framing)."""
        return {UPLOAD_PATH: settings.upload_max_mb, SHEET_CHECK_PATH: 21, FILE_SCAN_PATH: 21,
                SITE_SHEET_PATH: 21}.get(path)

    async def __call__(self, scope, receive, send):
        limit_mb = self.limit_mb(scope["path"]) if scope["type"] == "http" else None
        if limit_mb is not None and scope["method"] == "POST":
            headers = dict(scope["headers"])
            length = headers.get(b"content-length")
            limit = limit_mb * 1024 * 1024
            if length is None or not length.isdigit():
                response = JSONResponse({"detail": "Content-Length is required"}, status_code=411)
                return await response(scope, receive, send)
            if int(length) > limit:
                security_log.warning("upload_rejected reason=too_large bytes=%s", int(length))
                response = JSONResponse({"detail": f"Upload larger than {limit_mb} MB"}, status_code=413)
                return await response(scope, receive, send)
        await self.app(scope, receive, send)


@router.post("/upload", response_model=BatchSummary, status_code=status.HTTP_201_CREATED, responses=TOO_LARGE)
def upload_dataset(files: list[UploadFile] = File(description="The six RAN tables as CSV files, any .csv names, each "
                                                     "recognised by its first row (its exact columns)"),
                   current: AuthContext = Depends(require("datasets:upload")),
                   conn: Connection = Depends(get_connection)) -> BatchSummary:
    """Upload the six RAN CSV files as one batch, under any .csv names. Nothing is stored unless every file
    passes."""
    received = [(upload.filename or "", upload.file.read(MAX_FILE_BYTES + 1))   # never more than the limit
                for upload in files[:len(EXPECTED_FILES) + 1]]
    try:
        if len(files) > len(EXPECTED_FILES):
            raise LoadError(f"Send exactly {len(EXPECTED_FILES)} files, one per table: "
                            f"{', '.join(n.removesuffix('.csv') for n in EXPECTED_FILES)}")
        data = check_uploaded(received)
    except LoadError as error:
        security_log.warning("upload_rejected reason=failed_checks username=%s", current.username)
        raise HTTPException(422, str(error)) from None
    result = store_batch(conn, data, source="api-upload", loaded_by=current.username)
    conn.commit()
    total = sum(result["rows"].values())
    security_log.info("dataset_uploaded batch=%s username=%s rows=%s", result["batch_id"], current.username, total)
    return BatchSummary(batch_id=result["batch_id"], source="api-upload", loaded_by=current.username,
                        row_count=total, rows=result["rows"])


@router.get("", response_model=list[BatchSummary])
def list_datasets(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=MAX_OFFSET),
                  current: AuthContext = Depends(require("validation:read")),
                  conn: Connection = Depends(get_connection)) -> list[BatchSummary]:
    """Uploaded and loaded batches, newest first."""
    rows = conn.execute(select(load_batch).order_by(load_batch.c.batch_id.desc())
                        .limit(limit).offset(offset)).mappings().all()
    return [BatchSummary(batch_id=r["batch_id"], source=r["source"], loaded_by=r["loaded_by"],
                         loaded_at=r["loaded_at"], row_count=r["row_count"], rows={}) for r in rows]


@router.get("/{batch_id}", response_model=BatchSummary, responses=NOT_FOUND)
def get_dataset(batch_id: Id, current: AuthContext = Depends(require("validation:read")),
                conn: Connection = Depends(get_connection)) -> BatchSummary:
    batch = conn.execute(select(load_batch).where(load_batch.c.batch_id == batch_id)).mappings().first()
    if batch is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Dataset not found")
    rows = {name: conn.execute(select(func.count()).select_from(staging_tables[name])
                               .where(staging_tables[name].c.batch_id == batch_id)).scalar_one()
            for name in RAN_COLUMNS}
    return BatchSummary(batch_id=batch_id, source=batch["source"], loaded_by=batch["loaded_by"],
                        loaded_at=batch["loaded_at"], row_count=batch["row_count"], rows=rows)
