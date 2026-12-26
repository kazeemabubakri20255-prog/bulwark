FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv

COPY pyproject.toml .
COPY bulwark_preblock ./bulwark_preblock
RUN pip install --no-cache-dir . \
 && useradd --system --uid 10006 preblock
USER preblock

HEALTHCHECK --interval=5s --timeout=3s --retries=12 CMD python -c "import os,redis,time; w=int(os.environ.get('PREBLOCK_EVERY_S','600'))+60; r=redis.from_url(os.environ.get('REDIS_URL','redis://redis:6379/0')); t=r.get('bulwark:preblock:heartbeat'); exit(0 if t and time.time()-float(t)<w else 1)"
CMD ["python", "-m", "bulwark_preblock.feeder"]
