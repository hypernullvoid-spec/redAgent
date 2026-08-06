# scan-runner — black-box web/vulnerability scanners.
# Built as `safeguard/scan-runner:latest` (see Makefile `sandbox-build`).
#
# Covers the tools tools.yaml maps to this image: nuclei, nikto, trivy (and
# dalfox for approval-gated active-validate). The white-box SAST/secrets/IaC
# tools (semgrep, gitleaks, checkov) and cloud tools (prowler) live in separate
# code-runner / cloud-runner images — kept out of here so this stays small and
# builds fast, and so a web scan never pulls a Python toolchain it won't use.
FROM debian:stable-slim

ARG NUCLEI_VERSION=3.3.7
ARG DALFOX_VERSION=2.9.2
ARG TRIVY_VERSION=0.73.0
ARG NIKTO_VERSION=2.5.0

# nikto is not in Debian stable's apt repos; it is a Perl script installed from
# source below. Here we install its Perl runtime deps plus the build basics.
RUN apt-get update && apt-get install -y --no-install-recommends \
        perl \
        libnet-ssleay-perl \
        ca-certificates \
        curl \
        git \
        unzip \
    && rm -rf /var/lib/apt/lists/*

# nikto from source + a wrapper so the adapter can invoke `nikto ...` as usual.
RUN git clone --depth 1 --branch ${NIKTO_VERSION} https://github.com/sullo/nikto /opt/nikto \
    && printf '#!/bin/sh\nexec perl /opt/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto \
    && chmod +x /usr/local/bin/nikto

# Python-based non-destructive scanners in an isolated venv:
#   sslyze   - deep TLS/crypto analysis   wafw00f - WAF fingerprinting
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/pyscan \
    && /opt/pyscan/bin/pip install --no-cache-dir sslyze wafw00f \
    && ln -s /opt/pyscan/bin/sslyze /usr/local/bin/sslyze \
    && ln -s /opt/pyscan/bin/wafw00f /usr/local/bin/wafw00f

# Prebuilt binaries (Go tools). NOTE: pin SHA256 of each archive before prod.
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in amd64) a=amd64;; arm64) a=arm64;; *) echo "unsupported arch $arch"; exit 1;; esac; \
    curl -fsSL -o /tmp/nuclei.zip \
      "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${a}.zip"; \
    unzip -o /tmp/nuclei.zip -d /usr/local/bin nuclei; \
    curl -fsSL -o /tmp/dalfox.tar.gz \
      "https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VERSION}/dalfox_${DALFOX_VERSION}_linux_${a}.tar.gz"; \
    tar -xzf /tmp/dalfox.tar.gz -C /usr/local/bin dalfox; \
    curl -fsSL -o /tmp/trivy.tar.gz \
      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"; \
    tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy; \
    chmod +x /usr/local/bin/nuclei /usr/local/bin/dalfox /usr/local/bin/trivy; \
    rm -f /tmp/*.zip /tmp/*.tar.gz

# Bake nuclei templates into a fixed, world-readable path. At runtime the rootfs
# is read-only and HOME is an ephemeral tmpfs, so templates cannot live in HOME;
# the adapter points nuclei at this dir with `-t /opt/nuclei-templates`.
# We git-clone the templates repo directly (robust; nuclei's own updater is
# GitHub-API rate-limited without a token during builds).
ARG NUCLEI_TEMPLATES_VERSION=v10.2.0
RUN git clone --depth 1 --branch ${NUCLEI_TEMPLATES_VERSION} \
        https://github.com/projectdiscovery/nuclei-templates /opt/nuclei-templates \
    && rm -rf /opt/nuclei-templates/.git \
    && chmod -R a+rX /opt/nuclei-templates

RUN useradd --create-home --uid 10001 runner
USER runner
WORKDIR /home/runner

# No ENTRYPOINT: DockerSandboxRunner passes the full argv (e.g. `nuclei -u ...`).
