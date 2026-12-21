# AgentMirage local sensor (proxy) and admin page share this image.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin agentmirage \
 && mkdir -p /data && chown agentmirage:agentmirage /data
COPY agentmirage/ agentmirage/

USER agentmirage
EXPOSE 8080 8140
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os, sys, urllib.request; exec('def ok(p):\n try: return urllib.request.urlopen(f\"http://127.0.0.1:{p}/healthz\", timeout=3).status == 200\n except Exception: return False'); ports = [os.environ['AGENTMIRAGE_HEALTH_PORT']] if os.environ.get('AGENTMIRAGE_HEALTH_PORT') else ['8080', '8140']; sys.exit(0 if any(ok(p) for p in ports) else 1)"
CMD ["python", "-m", "agentmirage", "serve", "--config", "/etc/agentmirage/agentmirage.yaml", "--port", "8080"]
