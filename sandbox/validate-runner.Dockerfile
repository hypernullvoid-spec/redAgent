# validate-runner — approval-gated, non-destructive confirmation tools.
# Built as `safeguard/validate-runner:latest`.
#
# Hosts the active-validate tools the agent may select AFTER a named approver
# signs off (enforced by the safety pipeline): the governed HTTP prober (curl),
# sqlmap (detection-only SQLi confirmation — forbidden flags block any dump/shell),
# and dalfox (reflected-XSS confirmation). Runs under DockerSandboxRunner with
# --rm --cap-drop ALL --read-only --security-opt no-new-privileges, a writable
# /tmp tmpfs (HOME=/tmp), pinned to the ROE-only egress network.
FROM debian:stable-slim

ARG DALFOX_VERSION=2.9.2

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl \
        ca-certificates \
        tar \
        python3 \
        sqlmap \
    && rm -rf /var/lib/apt/lists/*

# dalfox (reflected-XSS confirmation) — pinned release, same pattern as scan-runner.
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in amd64) a=amd64;; arm64) a=arm64;; *) echo "unsupported arch $arch"; exit 1;; esac; \
    curl -fsSL -o /tmp/dalfox.tar.gz \
      "https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VERSION}/dalfox_${DALFOX_VERSION}_linux_${a}.tar.gz"; \
    tar -xzf /tmp/dalfox.tar.gz -C /usr/local/bin dalfox; \
    rm -f /tmp/dalfox.tar.gz; \
    chmod +x /usr/local/bin/dalfox

# Non-root: the runner also drops caps and mounts a read-only rootfs at run time.
RUN useradd --create-home --uid 10001 runner
USER runner
WORKDIR /home/runner

# No ENTRYPOINT: DockerSandboxRunner passes the full argv (e.g. `sqlmap -u ...`).
