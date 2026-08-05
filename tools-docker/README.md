# Docker/WSL tool wrapper for Safeguard

Lets the Safeguard agent run its scanner tools (`nmap`, `nuclei`, `nikto`, …)
inside Docker containers instead of requiring native binaries on `PATH`. Each
shim is named exactly after the tool the agent invokes, forwards the agent's
already-built argv to a container, and streams the container's **stdout back
verbatim** — which is what the tool adapters parse (nmap XML, nuclei JSONL, …).

## Why WSL (not native Windows Python)

Safeguard's sandbox runner calls `subprocess.run(["nmap", ...])`. On Windows,
`CreateProcess` will not launch a `.cmd`/`.bat` from a bare name in a list, so
these extensionless shell shims only work when the **agent's Python runs inside
WSL/Linux**. Run the venv and `safeguard` from WSL.

## Requirements

- Docker Desktop with WSL2 integration **or** `docker.io` installed inside WSL.
- The agent (venv + `safeguard`) launched from a WSL/Linux shell.

## Setup (once, from WSL)

```bash
cd /mnt/c/Users/rahul.rathaur/Desktop/red
bash tools-docker/setup.sh                    # checks docker, chmods shims
export PATH="$PWD/tools-docker:$PATH"          # put shims ahead of anything else
command -v nmap nuclei nikto                    # should point into tools-docker/
```

Then run the agent as usual — no `--dry-run`:

```bash
export PYTHONPATH=.
python -m safeguard.cli run    --roe roe.yaml --phase recon --plan nmap,httpx,whatweb
python -m safeguard.cli run    --roe roe.yaml --phase scan  --plan nuclei,nikto
python -m safeguard.cli engage --roe roe.yaml --approve void
```

## How it works

- `sgtool.sh` — the dispatcher. Holds the tool→image map, per-tool docker extras
  (e.g. a persistent nuclei template volume), and an optional in-container
  command prefix for images whose `ENTRYPOINT` isn't the tool itself. It `exec`s
  `docker run --rm -i <image> [prefix] "$@"` so the container's stdout/exit code
  reach the adapter unmodified.
- `nmap`, `httpx`, `whatweb`, `gobuster`, `nuclei`, `nikto`, `sqlmap`, `dalfox`
  — one-line shims that call `sgtool.sh <tool> "$@"`.

## Configuration

Edit the maps at the top of `sgtool.sh`:

- `IMAGES` — swap in images you trust; **pin digests** for production. The
  defaults are popular public images and are *suggestions*, not vetted pins.
- `CMD_PREFIX` — if a tool errors with "executable not found" or dumps a shell
  prompt, its image entrypoint isn't the tool. Set the prefix (e.g.
  `[nikto]="nikto"`). Check with:
  `docker inspect --format '{{.Config.Entrypoint}} {{.Config.Cmd}}' <image>`.
- `SG_DOCKER_NET=host` (env) — share the host network so a container can reach a
  target on the WSL/Docker host itself (Linux/WSL2). Not needed for public
  targets like `demo.testfire.net`.

## Notes / caveats

- **This is not the production sandbox.** It is a dev convenience. It is *not*
  egress-pinned to the ROE — the container can reach anything Docker networking
  allows. The ROE scope guard still runs first in the agent, but the container
  itself is not network-jailed. The real deployment replaces this with the
  gVisor/Firecracker egress-pinned runner (see `IMPLEMENTATION.md`).
- Image tags are `:latest` for convenience; pin digests before you rely on
  results being reproducible.
- First `nuclei` run downloads templates into the `sg-nuclei-home` volume; later
  runs reuse it.
