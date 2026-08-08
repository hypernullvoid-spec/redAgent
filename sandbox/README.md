# Sandbox images

Tools never run on the agent host in production. Each tool invocation runs in a
fresh, hardened container started by `DockerSandboxRunner`
(`safeguard/tools/runner.py`).

## Images

| Image | Tools | Used by |
|-------|-------|---------|
| `safeguard/recon-runner` | nmap, httpx, whatweb, gobuster, whois, dnsutils | active-recon phase |
| `safeguard/scan-runner`  | nuclei, nikto, trivy, semgrep, gitleaks, checkov, prowler, dalfox | scan / validate phases |
| `safeguard/agent`        | the Safeguard control process itself | orchestrator + API |

## Build

```bash
make sandbox-build          # builds recon-runner + scan-runner
make agent-build            # builds the agent image
```

## The egress network (defense in depth)

`DockerSandboxRunner` attaches every tool container to a pinned network
(`sandbox.network` in settings, default `safeguard-egress`). Create it once per
host as **default-deny**, then allow only the ROE targets at the host firewall:

```bash
# internal = no outbound to the internet by default
docker network create --internal safeguard-egress
```

Application-layer `ScopeGuard` is the primary scope control (it blocks
out-of-scope targets before a command is ever built). This network is the second,
independent barrier so a bug or an unexpected tool behaviour still cannot reach
an out-of-scope host. For gVisor set `sandbox.runtime: gvisor` (needs `runsc`
installed and registered as a Docker runtime).

## Hardening applied at run time

Every container runs with `--rm --cap-drop ALL --security-opt no-new-privileges
--read-only --tmpfs /tmp` plus memory/cpu/pids ceilings. The kill switch
`docker kill`s all in-flight containers.

## Before production

The Dockerfiles pin tool **versions**; add pinned **SHA256 checksums** for each
downloaded release archive, and mirror the release artifacts into your sovereign
registry so builds do not depend on GitHub at deploy time.
