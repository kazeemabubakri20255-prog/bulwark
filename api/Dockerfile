FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv

COPY pyproject.toml .
COPY bulwark_api ./bulwark_api
RUN pip install --no-cache-dir . \
 && useradd --system --uid 10006 api
USER api

EXPOSE 8100
HEALTHCHECK --interval=5s --timeout=3s --retries=12 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8100/healthz', timeout=2)"
CMD ["uvicorn", "bulwark_api.app:_app_factory", "--factory", "--host", "0.0.0.0", "--port", "8100", "--no-access-log"]
