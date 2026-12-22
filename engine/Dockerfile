FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv

COPY pyproject.toml .
COPY bulwark_engine ./bulwark_engine
RUN pip install --no-cache-dir . \
 && useradd --system --uid 10003 engine
COPY rules /etc/bulwark/rules
USER engine

# Healthy while the main loop keeps refreshing its heartbeat in Redis.
HEALTHCHECK --interval=5s --timeout=3s --retries=12 CMD python -c "import os,redis,time; r=redis.from_url(os.environ.get('REDIS_URL','redis://redis:6379/0')); t=r.get('bulwark:engine:heartbeat'); exit(0 if t and time.time()-float(t)<15 else 1)"
CMD ["python", "-m", "bulwark_engine.runner"]
