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
  CMD ["python", "-m", "agentmirage", "health"]
CMD ["python", "-m", "agentmirage", "serve", "--config", "/etc/agentmirage/agentmirage.yaml", "--port", "8080"]
