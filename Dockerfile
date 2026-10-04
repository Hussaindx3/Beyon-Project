# Small official Python image with a fixed version
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Create a normal user so the app does not run as root inside the container
RUN useradd --create-home --uid 10001 appuser \
    && mkdir /anchors && chown appuser /anchors     # audit chain anchors (separate volume)

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
# The validation engine and its rule catalogue
COPY quality ./quality
COPY alembic.ini .
COPY migrations ./migrations

USER appuser
EXPOSE 8000
# --no-server-header: do not announce "server: uvicorn" to clients (threat model F-03)
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
