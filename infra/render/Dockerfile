# The whole lab in ONE container, for a free cloud web service (HOSTING_OPTIONS.md, section 4).
# Built from the repository's root:   docker build -f infra/render/Dockerfile -t ran-lab-cloud .
#
# A free web service gets one container, one port and about 512 MB, so Nginx, the API, the dashboard and the
# scheduled jobs run side by side under infra/render/run.py. Not here, on purpose: the database (Neon), the audit
# anchors (a second database, Supabase), ClamAV (it needs 1 GB or more: "Check a file" says no antivirus scanned
# the file) and every password and key (the host's secret files, mounted at run time, never in the image).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SECRETS_DIR=/etc/secrets

# Nginx from Debian (with its auth_request module), the only system package added
RUN apt-get update \
    && apt-get install -y --no-install-recommends nginx \
    && rm -rf /var/lib/apt/lists/* \
    && nginx -V 2>&1 | grep -q -- --with-http_auth_request_module \
    && useradd --create-home --uid 10001 appuser \
    && mkdir /run/ran && chown appuser /run/ran && chmod 700 /run/ran

WORKDIR /opt/ran
COPY backend/requirements.txt requirements-api.txt
COPY frontend/dashboard/requirements.txt requirements-dashboard.txt
RUN pip install -r requirements-api.txt -r requirements-dashboard.txt

# The API (as in backend/Dockerfile) and the dashboard (as in frontend/dashboard/Dockerfile)
COPY backend/app backend/app
COPY backend/quality backend/quality
COPY backend/guard backend/guard
COPY backend/alembic.ini backend/alembic.ini
COPY backend/migrations backend/migrations
COPY frontend/dashboard/__init__.py frontend/dashboard/app.py frontend/dashboard/client.py frontend/dashboard/logic.py \
     frontend/dashboard/sessions.py frontend/dashboard/views.py frontend/dashboard/site.svg frontend/dashboard/logo.svg \
     frontend/dashboard/logo_icon.svg frontend/dashboard/
COPY frontend/dashboard/static frontend/dashboard/static
COPY frontend/dashboard/.streamlit frontend/.streamlit
# Nginx: the cloud server block, and the lab's own header snippets unchanged
COPY infra/render/nginx.conf infra/render/run.py ./
COPY infra/nginx/snippets snippets
# Public certificate authorities for the database connections (infra/render/certs/README.md)
COPY infra/render/certs certs

USER appuser
# Render sets PORT (10000 by default); run.py writes it into Nginx's configuration
ENV PORT=10000
EXPOSE 10000
CMD ["python", "/opt/ran/run.py"]
