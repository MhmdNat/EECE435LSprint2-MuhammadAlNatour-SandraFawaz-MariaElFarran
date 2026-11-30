FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1

RUN useradd --system --create-home --uid 10001 appuser     && mkdir /data && chown appuser:appuser /data

WORKDIR /app/services/service3

# Build context is the repository root (docker build -f services/service3/Dockerfile .).
COPY services/service3/requirements.txt ./requirements.txt
RUN pip install -r requirements.txt

COPY services/shared /app/services/shared
COPY services/service3 /app/services/service3
RUN chown -R appuser:appuser /app

USER appuser

ENV HOST=0.0.0.0 PORT=5003 INCIDENT_DATABASE=/data/service3.sqlite3
EXPOSE 5003
VOLUME /data

# Create missing tables (idempotent, keeps existing data), then start the app.
CMD ["sh", "-c", "python -m flask --app app init-db && exec python app.py"]
