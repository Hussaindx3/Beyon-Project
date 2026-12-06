# Small official Python image with a fixed version
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Create a normal user so the app does not run as root inside the container
# /anchors: audit chain anchors (separate volume); /run/ran: the jobs heartbeat, in a folder only
# appuser can write (not the shared /tmp, Bandit B108)
RUN useradd --create-home --uid 10001 appuser \
    && mkdir /anchors /run/ran && chown appuser /anchors /run/ran && chmod 700 /run/ran

COPY requirements.txt .
# While pip downloads, and only then, OpenSSL offers the classic key exchanges X25519 and P-256. The base
# image's OpenSSL 3.5 also offers a post-quantum one by default; from the Azure server, its larger first
# message did not get through to PyPI (6 Dec: "handshake operation timed out", BUILD FAILED), and the same
# download passed with this setting. The certificate check is unchanged and the packages are public. The
# file is removed in the same step, so the running image keeps OpenSSL's defaults (DC-69)
RUN printf 'openssl_conf = i\n[i]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\nGroups = X25519:P-256\n' > /tmp/pip-tls.cnf \
    && OPENSSL_CONF=/tmp/pip-tls.cnf pip install --no-cache-dir -r requirements.txt \
    && rm /tmp/pip-tls.cnf

COPY app ./app
# The validation engine and its rule catalogue
COPY quality ./quality
# RAN Guard's checks, for "Check a file" (POST /files/scan, app/file_scan.py): only the scan runs here,
# never the Windows parts (the window, file types, Windows Defender, reporting)
COPY guard ./guard
COPY alembic.ini .
COPY migrations ./migrations

USER appuser
EXPOSE 8000
# --no-server-header: do not announce "server: uvicorn" to clients (threat model F-03)
# --proxy-headers: take the client address from the X-Forwarded-For header that Nginx SETS
#   (overwrites), so rate limits and logs see the real client. Trusting any sender is safe
#   only because the API is not published: the proxy is the only container that reaches it.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", \
     "--proxy-headers", "--forwarded-allow-ips", "*"]
