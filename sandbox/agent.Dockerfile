# agent — the Safeguard control process (orchestrator + control plane).
# It never runs security tools itself; it shells out to the recon/scan runner
# containers via the Docker socket (or a rootless equivalent). Built as
# `safeguard/agent:latest`.
FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        docker.io \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY safeguard ./safeguard
COPY config ./config
COPY tools.yaml settings.example.yaml ./

RUN pip install --no-cache-dir .

# Runs as non-root; ops grants access to the docker socket / rootless daemon.
RUN useradd --create-home --uid 10001 safeguard
USER safeguard

ENTRYPOINT ["safeguard"]
CMD ["--help"]
