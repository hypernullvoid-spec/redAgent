#!/usr/bin/env bash
#
# sgtool.sh — Docker dispatcher for RedBlueAI Safeguard tool adapters.
#
# The Safeguard sandbox runner (safeguard/tools/runner.py) executes each tool by
# its bare name (e.g. `nmap`) and PARSES ITS STDOUT. This dispatcher forwards the
# invocation to a container running the real tool, streaming the container's
# stdout straight back so the adapter's parser sees exactly what it expects
# (nmap XML on stdout via `-oX -`, nuclei JSONL, etc.).
#
# It is called by the per-tool shims in this directory, e.g.:
#     nmap  -> exec sgtool.sh nmap  "$@"
#     nuclei-> exec sgtool.sh nuclei "$@"
#
# CONTRACT (do not break these — the adapters depend on them):
#   * Nothing but the tool's own stdout may reach fd 1. All wrapper/docker
#     chatter goes to stderr (>&2). `docker pull` progress is already on stderr.
#   * The exit code of the container is propagated verbatim (the runner turns a
#     non-zero code into ToolStatus.ERROR).
#   * Args are passed through unmodified ("$@") — the adapter already built the
#     full, validated argv; we must not add or drop tool flags.
#
# Usage: sgtool.sh <tool-name> [tool args...]
set -euo pipefail

tool="${1:?usage: sgtool.sh <tool> [args...]}"
shift

# --- image map ---------------------------------------------------------------
# Adjust to images you trust / have pulled. Pin digests in production.
declare -A IMAGES=(
  [nmap]="instrumentisto/nmap:latest"
  [httpx]="projectdiscovery/httpx:latest"
  [whatweb]="guerzon/whatweb:latest"
  [gobuster]="ghcr.io/oj/gobuster:latest"
  [nuclei]="projectdiscovery/nuclei:latest"
  [nikto]="frapsoft/nikto:latest"
  [sqlmap]="googlesky/sqlmap:latest"
  [dalfox]="hahwul/dalfox:latest"
)

# Per-tool extra docker args (e.g. persistent template cache for nuclei).
declare -A DOCKER_EXTRA=(
  [nuclei]="-v sg-nuclei-home:/root"
)

# In-container command PREFIX. Leave empty when the image's ENTRYPOINT is already
# the tool (true for the projectdiscovery images, instrumentisto/nmap,
# hahwul/dalfox). Set it when the image entrypoint is a shell and you must name
# the binary explicitly. Verify per image with:  docker inspect --format \
# '{{.Config.Entrypoint}} {{.Config.Cmd}}' <image>
declare -A CMD_PREFIX=(
  [nikto]=""     # e.g. "nikto"      or "perl /nikto/program/nikto.pl"
  [sqlmap]=""    # e.g. "sqlmap"     or "python3 /sqlmap/sqlmap.py"
  [whatweb]=""   # e.g. "whatweb"
  [gobuster]=""  # e.g. "gobuster"
)

image="${IMAGES[$tool]:-}"
if [[ -z "$image" ]]; then
  echo "sgtool: no image mapped for tool '$tool'" >&2
  exit 127
fi

# --- reachability -----------------------------------------------------------
# Public targets (e.g. demo.testfire.net) work with default bridge networking.
# To scan a target on the WSL/Docker HOST itself, set SG_DOCKER_NET=host so the
# container shares the host network stack (Linux/WSL2 only).
netarg=()
if [[ "${SG_DOCKER_NET:-}" == "host" ]]; then
  netarg=(--network host)
fi

# shellcheck disable=SC2086  # DOCKER_EXTRA / CMD_PREFIX are intentional word-splits
exec docker run --rm -i \
  "${netarg[@]}" \
  ${DOCKER_EXTRA[$tool]:-} \
  "$image" ${CMD_PREFIX[$tool]:-} "$@"
