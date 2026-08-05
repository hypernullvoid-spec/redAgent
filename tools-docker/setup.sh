#!/usr/bin/env bash
#
# setup.sh — make the Docker tool shims usable by Safeguard inside WSL/Linux.
#
# What it does:
#   1. Verifies docker is available and the daemon is reachable.
#   2. chmod +x every shim + the dispatcher.
#   3. Prints the line to add this directory to PATH so `shutil.which(<tool>)`
#      inside the agent resolves to these shims.
#
# Run once, from WSL/Linux:   bash tools-docker/setup.sh
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker not found on PATH. Install Docker Desktop (with WSL2" >&2
  echo "       integration enabled) or docker.io inside WSL, then re-run." >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "ERROR: docker is installed but the daemon is not reachable." >&2
  echo "       Start Docker Desktop / the docker service and re-run." >&2
  exit 1
fi

chmod +x "$here"/sgtool.sh
for t in nmap httpx whatweb gobuster nuclei nikto sqlmap dalfox; do
  chmod +x "$here/$t"
done

echo "OK: docker reachable, shims are executable."
echo
echo "Add the shims to PATH for this shell:"
echo "    export PATH=\"$here:\$PATH\""
echo
echo "Make it permanent (bash):"
echo "    echo 'export PATH=\"$here:\$PATH\"' >> ~/.bashrc"
echo
echo "Verify the agent will find them:"
echo "    command -v nmap nuclei nikto"
echo
echo "Optional: pre-pull images so the first scan isn't slow:"
echo "    for i in instrumentisto/nmap projectdiscovery/httpx \\"
echo "             projectdiscovery/nuclei hahwul/dalfox; do docker pull \$i; done"
