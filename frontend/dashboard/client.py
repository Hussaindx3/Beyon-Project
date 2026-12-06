"""The dashboard's only way to data: the secured API, called with the signed-in user's own token.

The dashboard holds no password, key or database account of its own. Every request
carries the user's token, so the API applies exactly the same permissions,
masking and logging as for any other client; the dashboard can never show more
than the user may see. The token stays on the server (never in a cookie or in the
browser); after a refresh it is found again through the browser's random identifier
(sessions.py), only while the API still accepts it.

The client address that Nginx recorded is passed on, so the API's per-client
login limit still counts each person separately rather than "the dashboard".
"""
import os

import requests

DEFAULT_API_URL = os.environ.get("DASHBOARD_API_URL", "http://api:8000")
TIMEOUT_SECONDS = 15
UPLOAD_TIMEOUT_SECONDS = 90             # checking a large sheet takes longer than reading a page of data
WORK_TIMEOUT_SECONDS = 300              # storing a month's upload, checking it, or publishing it


class ApiError(Exception):
    """The API refused or failed; `detail` is its generic message (never a stack trace)."""

    def __init__(self, status: int, detail: str):
        super().__init__(f"{status}: {detail}")
        self.status, self.detail = status, detail


class SessionExpired(ApiError):
    """401: the token expired or was revoked; the user must sign in again."""


class NotAllowed(ApiError):
    """403: the user's role may not do this (or must change a temporary password first)."""


class Api:
    def __init__(self, base_url: str = DEFAULT_API_URL, http=None, client_ip: str | None = None,
                 timeout: float | None = TIMEOUT_SECONDS):
        self.base_url = base_url.rstrip("/")
        self.http = http or requests.Session()
        self.client_ip = client_ip
        self.timeout = timeout                  # a slow API never freezes the page for long
        self.token: str | None = None
        self.me: dict = {}

    # ------------------------------------------------------------------ low level
    def _headers(self) -> dict:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if self.client_ip:
            headers["X-Forwarded-For"] = self.client_ip
        return headers

    def request(self, method: str, path: str, params: dict | None = None, body: dict | None = None,
                raw: bool = False, files: dict | list | None = None, timeout: float | None = None):
        try:
            extra = {"timeout": timeout or self.timeout} if self.timeout else {}
            if files:
                extra["files"] = files
            response = self.http.request(method, self.base_url + path, params=params, json=body,
                                         headers=self._headers(), **extra)
        except requests.RequestException:
            raise ApiError(503, "The API cannot be reached") from None
        if response.status_code == 204:
            return None
        if raw and response.status_code < 400:
            return response.content                 # a file made by the API (exports)
        try:
            data = response.json()
        except ValueError:
            data = {}
        if response.status_code >= 400:
            detail = data.get("detail") if isinstance(data, dict) else None
            detail = detail if isinstance(detail, str) else "Request refused"
            error = {401: SessionExpired, 403: NotAllowed}.get(response.status_code, ApiError)
            raise error(response.status_code, detail)
        return data

    def get(self, path: str, **params):
        return self.request("GET", path, params={k: v for k, v in params.items() if v is not None})

    def post(self, path: str, body: dict | None = None, timeout: float | None = None):
        return self.request("POST", path, body=body, timeout=timeout)

    def patch(self, path: str, body: dict):
        """A change to one record (an account's role, PATCH /admin/users/{id}/role)."""
        return self.request("PATCH", path, body=body)

    def post_file(self, path: str, filename: str, data: bytes, **params):
        """Send one file to the API exactly as the user chose it. The dashboard never opens or keeps it:
        the API checks its type, size and content (POST /sheets/check). Params go in the address
        (for example the department a sheet comes from)."""
        return self.request("POST", path, params={k: v for k, v in params.items() if v is not None} or None,
                            files={"file": (filename, data, "application/octet-stream")},
                            timeout=UPLOAD_TIMEOUT_SECONDS)

    def post_files(self, path: str, files: list[tuple[str, bytes]]):
        """Send several files as one upload (the month's six RAN files, any .csv names), exactly as the user
        chose them. The API checks their type, size and content, recognises each table by its columns and
        stores them all or none (POST /datasets/upload)."""
        return self.request("POST", path, files=[("files", (name, data, "text/csv")) for name, data in files],
                            timeout=WORK_TIMEOUT_SECONDS)

    def download(self, path: str, **params) -> bytes:
        """A CSV export, exactly as the API made it (masked, formula text neutralised, logged by the API)."""
        return self.request("GET", path, params={k: v for k, v in params.items() if v is not None}, raw=True)

    # ------------------------------------------------------------------ session
    def login(self, username: str, password: str) -> dict:
        result = self.request("POST", "/auth/login", body={"username": username, "password": password})
        self.token = result["access_token"]
        self.me = self.get("/auth/me")
        return result

    def forgot_password(self, username: str) -> str:
        """Tell the Admins that this account's owner forgot the password (DC-68). No sign-in; the API answers the
        same sentence whatever the name."""
        return self.request("POST", "/auth/forgot-password", body={"username": username})["detail"]

    def change_password(self, current: str, new: str) -> None:
        self.request("POST", "/auth/change-password", body={"current_password": current, "new_password": new})

    def logout(self) -> None:
        if self.token:
            try:
                self.request("POST", "/auth/logout")
            except ApiError:
                pass                            # an expired token is already useless
        self.token, self.me = None, {}

    def can(self, permission: str) -> bool:
        return permission in self.me.get("permissions", [])
