# phi-guard Sentry in a container. Build from the repository root:
#   docker build -f deploy/sentry/Dockerfile -t phi-guard-sentry .
# Run with deploy/sentry/docker-compose.yml (recommended), or:
#   docker run -d --name sentry --network host -v sentry-data:/data \
#     -e SENTRY_HOSTS=10.0.0.2,sentry.clinic.lan phi-guard-sentry
# The first start prints the admin password: docker logs sentry

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PHI_GUARD_SENTRY_CONFIG=/data/sentry.json
# libcap lets the unprivileged user open port 53 without running as root.
RUN apt-get update && apt-get install -y --no-install-recommends libcap2-bin && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10053 --home-dir /data sentry
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install ".[sentry]" && rm -rf /root/.cache \
 && setcap cap_net_bind_service=+ep "$(readlink -f "$(command -v python3)")" \
 && mkdir -p /data && chown sentry:sentry /data && chmod 700 /data
COPY deploy/sentry/entrypoint.sh /usr/local/bin/sentry-entrypoint
RUN chmod 755 /usr/local/bin/sentry-entrypoint
USER sentry
VOLUME ["/data"]
# 53 = DNS (UDP and TCP), 8443 = admin console (HTTPS), 8080 = staff information page
EXPOSE 53/udp 53/tcp 8443 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python3 -c "import socket; socket.create_connection(('127.0.0.1', 8080), 3)"
ENTRYPOINT ["sentry-entrypoint"]
