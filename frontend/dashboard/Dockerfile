# Dashboard image: Streamlit only. It holds no password, key or database driver; it talks to
# the API with each user's own token.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/srv

WORKDIR /srv
RUN useradd --create-home --uid 10002 dashuser

COPY requirements.txt /srv/dashboard/requirements.txt
# While pip downloads, and only then, OpenSSL offers the classic key exchanges X25519 and P-256. The base
# image's OpenSSL 3.5 also offers a post-quantum one by default; from the Azure server, its larger first
# message did not get through to PyPI (6 Dec: "handshake operation timed out", BUILD FAILED), and the same
# download passed with this setting. The certificate check is unchanged and the packages are public. The
# file is removed in the same step, so the running image keeps OpenSSL's defaults (DC-69)
RUN printf 'openssl_conf = i\n[i]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\nGroups = X25519:P-256\n' > /tmp/pip-tls.cnf \
    && OPENSSL_CONF=/tmp/pip-tls.cnf pip install --no-cache-dir -r /srv/dashboard/requirements.txt \
    && rm /tmp/pip-tls.cnf

COPY __init__.py app.py client.py logic.py sessions.py views.py site.svg logo.svg logo_icon.svg batelco_by_beyon.png /srv/dashboard/
# Fonts and the Site map's street map style only (static/README.md); the heading font is copied here on the
# lab laptop. Streamlit serves this folder at /dashboard/app/static/
COPY static /srv/dashboard/static
COPY .streamlit /srv/.streamlit

USER dashuser
EXPOSE 8501
CMD ["streamlit", "run", "dashboard/app.py"]
