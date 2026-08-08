# recon-runner — active-recon tools (benign probes).
# Built as `safeguard/recon-runner:latest` (see Makefile `sandbox-build`).
#
# Runs under DockerSandboxRunner with: --rm --cap-drop ALL --read-only
# --security-opt no-new-privileges, attached to the ROE-pinned egress network.
# Tools here are declared active-recon in tools.yaml; nothing destructive ships.
FROM debian:stable-slim

ARG HTTPX_VERSION=1.6.9

RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        whatweb \
        gobuster \
        dnsutils \
        whois \
        ca-certificates \
        curl \
        unzip \
    && rm -rf /var/lib/apt/lists/*

# httpx (ProjectDiscovery) is not packaged in apt — install a pinned release.
# NOTE: pin the SHA256 of the release archive in a hardened build before prod.
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in amd64) a=amd64;; arm64) a=arm64;; *) echo "unsupported arch $arch"; exit 1;; esac; \
    curl -fsSL -o /tmp/httpx.zip \
      "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_linux_${a}.zip"; \
    unzip -o /tmp/httpx.zip -d /usr/local/bin httpx; \
    rm -f /tmp/httpx.zip; \
    chmod +x /usr/local/bin/httpx

# Non-root: the runner also drops caps and mounts a read-only rootfs at run time.
RUN useradd --create-home --uid 10001 runner
USER runner
WORKDIR /home/runner

# No ENTRYPOINT: DockerSandboxRunner passes the full argv (e.g. `nmap -sV ...`).
