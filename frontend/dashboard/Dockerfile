# Dashboard image: Streamlit only. It holds no password, key or database driver; it talks to
# the API with each user's own token.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/srv

WORKDIR /srv
RUN useradd --create-home --uid 10002 dashuser

COPY requirements.txt /srv/dashboard/requirements.txt
RUN pip install --no-cache-dir -r /srv/dashboard/requirements.txt

COPY __init__.py app.py client.py logic.py sessions.py views.py site.svg logo.svg logo_icon.svg /srv/dashboard/
# Fonts only (static/README.md): the heading font is copied here on the lab laptop and served by Streamlit
COPY static /srv/dashboard/static
COPY .streamlit /srv/.streamlit

USER dashuser
EXPOSE 8501
CMD ["streamlit", "run", "dashboard/app.py"]
