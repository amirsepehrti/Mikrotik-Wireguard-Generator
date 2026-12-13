# mtagent — WireGuard ⇄ MikroTik web UI + direct-apply agent
# Build:  docker build -t mtagent .
# Run:    docker compose up -d        (see docker-compose.yml and the README "Docker / Proxmox" section)
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# paramiko → SSH transport (REST needs nothing beyond the standard library)
COPY agent/requirements.txt agent/requirements.txt
RUN pip install -r agent/requirements.txt

# static UI + agent package (same layout as the repo, so the default web root works)
COPY index.html ./
COPY assets ./assets
COPY vendor ./vendor
COPY agent/mtagent ./agent/mtagent

RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin mtagent
USER 10001:10001

# inside the container the agent must listen on all interfaces; publish the port on
# 127.0.0.1 of the host (default in docker-compose.yml) or enable TLS for LAN access
ENV PYTHONPATH=/app/agent \
    MTAGENT_HOST=0.0.0.0 \
    MTAGENT_PORT=8765
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import os,ssl,json,urllib.request as u; s='https' if os.environ.get('MTAGENT_TLS_CERT') else 'http'; r=u.urlopen(s+'://127.0.0.1:'+os.environ.get('MTAGENT_PORT','8765')+'/api/health', timeout=4, context=ssl._create_unverified_context()); assert json.load(r)['ok']"]

ENTRYPOINT ["python", "-m", "mtagent"]
CMD ["serve"]
