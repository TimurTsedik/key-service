FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

# install deps + package (src layout, hatchling)
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && \
    useradd -r -u 10001 keysvc && \
    mkdir -p /data && chown keysvc:keysvc /data

USER keysvc
# runtime state (master-key file, audit db, control socket) lives here, mounted as a volume
ENV KEYSVC_MASTER_KEY_FILE=/data/master_key.json \
    KEYSVC_AUDIT_DB=/data/audit.db \
    KEYSVC_CONTROL_SOCKET=/data/key-service.sock \
    KEYSVC_BIND_HOST=0.0.0.0
VOLUME ["/data"]
EXPOSE 8081
# CMD (not ENTRYPOINT) so `docker compose run/exec key-service python -m key_service.cli ...`
# (init / unlock / rotate) can override it with an admin command.
CMD ["python", "-m", "key_service"]
