# scan-runner — vulnerability / SAST / IaC / cloud scanners.
# Built as `safeguard/scan-runner:latest` (see Makefile `sandbox-build`).
#
# Covers: nuclei, nikto (black-box); trivy, semgrep, gitleaks, checkov, prowler
# (gray/white-box). dalfox is here too (active-validate, gated by approval).
# All templates/policies are constrained to non-destructive by the adapters.
FROM debian:stable-slim

ARG NUCLEI_VERSION=3.3.7
ARG DALFOX_VERSION=2.9.2
ARG GITLEAKS_VERSION=8.21.2
ARG TRIVY_VERSION=0.57.1

RUN apt-get update && apt-get install -y --no-install-recommends \
        nikto \
        ca-certificates \
        curl \
        git \
        unzip \
        python3 \
        python3-pip \
        python3-venv \
    && rm -rf /var/lib/apt/lists/*

# Python-based scanners in an isolated venv.
RUN python3 -m venv /opt/py \
    && /opt/py/bin/pip install --no-cache-dir semgrep checkov prowler
ENV PATH="/opt/py/bin:${PATH}"

# Go/ProjectDiscovery + others as pinned prebuilt binaries.
# NOTE: pin SHA256 of each archive in a hardened build before prod.
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in amd64) a=amd64;; arm64) a=arm64;; *) echo "unsupported arch $arch"; exit 1;; esac; \
    curl -fsSL -o /tmp/nuclei.zip \
      "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${a}.zip"; \
    unzip -o /tmp/nuclei.zip -d /usr/local/bin nuclei; \
    curl -fsSL -o /tmp/dalfox.tar.gz \
      "https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VERSION}/dalfox_${DALFOX_VERSION}_linux_${a}.tar.gz"; \
    tar -xzf /tmp/dalfox.tar.gz -C /usr/local/bin dalfox; \
    curl -fsSL -o /tmp/gitleaks.tar.gz \
      "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${a}.tar.gz"; \
    tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks; \
    curl -fsSL -o /tmp/trivy.tar.gz \
      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"; \
    tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy; \
    chmod +x /usr/local/bin/nuclei /usr/local/bin/dalfox /usr/local/bin/gitleaks /usr/local/bin/trivy; \
    rm -f /tmp/*.zip /tmp/*.tar.gz

RUN useradd --create-home --uid 10001 runner
# Pre-pull nuclei's safe templates as the runner user (read-only rootfs at runtime,
# so templates must live under the runner's home, mounted rw by ops if refreshed).
USER runner
WORKDIR /home/runner
RUN nuclei -update-templates -duc || true

# No ENTRYPOINT: DockerSandboxRunner passes the full argv (e.g. `nuclei -u ...`).
