FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv

COPY pyproject.toml .
COPY bulwark_ingest ./bulwark_ingest
RUN pip install --no-cache-dir . \
 && useradd --system --uid 10002 ingest
USER ingest

EXPOSE 8080
HEALTHCHECK --interval=5s --timeout=3s --retries=12 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"
CMD ["uvicorn", "bulwark_ingest.app:_app_factory", "--factory", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"]
