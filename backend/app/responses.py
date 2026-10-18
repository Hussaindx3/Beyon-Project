"""Documented error answers, so /docs shows every status code an endpoint can return."""
from pydantic import BaseModel


class ErrorMessage(BaseModel):
    detail: str


class InvalidRequest(BaseModel):
    detail: str
    fields: list[str]


UNAUTHORIZED = {401: {"model": ErrorMessage,
                      "description": "Not signed in, or the token is invalid, expired or revoked"}}
FORBIDDEN = {403: {"model": ErrorMessage,
                   "description": "Your role does not have the required permission, "
                                  "or you must first replace a temporary password"}}
NOT_FOUND = {404: {"model": ErrorMessage, "description": "No such record"}}
CONFLICT = {409: {"model": ErrorMessage, "description": "The record already exists"}}
TAMPERED = {409: {"model": ErrorMessage,
                  "description": "Stored data failed an integrity check (an encrypted value was changed, moved "
                                 "or replaced in the database); nothing was processed and the event was logged"}}
INVALID = {422: {"model": InvalidRequest,
                 "description": "Invalid input: only the names of the wrong fields are returned"}}
RATE_LIMITED = {429: {"model": ErrorMessage, "description": "Too many attempts; wait and try again"}}
UNAVAILABLE = {503: {"model": ErrorMessage, "description": "Database unavailable"}}
