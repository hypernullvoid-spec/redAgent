"""Sandbox runner abstraction.

Tools never run on the agent's own host in production. They run inside
ephemeral, hardened containers whose network posture is controlled per run, so
scope enforcement is defended in depth: the application-layer :class:`ScopeGuard`
blocks out-of-scope targets *before* a command is ever built, and the container
network policy (a locked-down, ROE-pinned docker network wired by ops) is a
second, independent barrier.

Three runners are provided:

* :class:`LocalSubprocessRunner` — development only. Runs the tool as a local
  subprocess; **not** network-isolated. Safe only because the safety pipeline has
  already enforced scope, window, class, rate and kill checks before ``run``.
* :class:`DockerSandboxRunner` — the default production runner. Each invocation
  runs in a fresh, ``--rm`` container with capabilities dropped, no new
  privileges, a read-only rootfs, pinned resources, and a configurable network.
  The kill switch ``docker kill``s every in-flight container.
* :func:`build_runner` — selects the runner from settings (``sandbox.runtime``).

The gVisor/Firecracker runtimes named in the design are wired by pointing
``sandbox.runtime`` at ``runsc``/a microVM shim via Docker's ``--runtime`` flag;
:class:`DockerSandboxRunner` accepts a ``runtime`` for exactly that.
"""

from __future__ import annotations

import shutil
import subprocess
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class CommandResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    artifacts: dict[str, str] = field(default_factory=dict)


class SandboxError(RuntimeError):
    pass


class SandboxRunner(ABC):
    """Runs a fully-formed command in an isolated environment."""

    @abstractmethod
    def run(
        self,
        command: list[str],
        *,
        image: str,
        timeout: float = 300.0,
        env: Optional[dict[str, str]] = None,
    ) -> CommandResult:
        ...

    def revoke(self) -> None:  # called by the kill switch
        """Revoke tokens / kill in-flight runs. Default: no-op."""


class LocalSubprocessRunner(SandboxRunner):
    """Development runner: executes the tool as a local subprocess.

    NOTE: this is *not* egress-pinned. It is safe to use only because the
    safety pipeline has already enforced scope, window, class, rate and kill
    checks before ``run`` is ever called. In production this class is replaced
    by a gVisor/Firecracker-backed runner (``sandbox.runtime`` in settings).
    """

    def __init__(self, dry_run: bool = False) -> None:
        self.dry_run = dry_run
        self._revoked = False

    def revoke(self) -> None:
        self._revoked = True

    def run(
        self,
        command: list[str],
        *,
        image: str,
        timeout: float = 300.0,
        env: Optional[dict[str, str]] = None,
    ) -> CommandResult:
        if self._revoked:
            raise SandboxError("sandbox runner revoked (kill switch)")
        if not command:
            raise SandboxError("empty command")
        if self.dry_run:
            return CommandResult(
                exit_code=0,
                stdout="",
                stderr="[dry-run] command not executed",
            )
        if shutil.which(command[0]) is None:
            raise SandboxError(
                f"tool binary not found on PATH: {command[0]!r} "
                "(install it or run with --dry-run)"
            )
        try:
            proc = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            return CommandResult(
                exit_code=124,
                stdout=exc.stdout or "",
                stderr=(exc.stderr or "") + "\n[timeout]",
                timed_out=True,
            )
        return CommandResult(
            exit_code=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )


@dataclass(frozen=True)
class DockerLimits:
    """Per-container resource ceilings — a blast-radius bound at the host level.

    Defaults are sized for real scanners: nuclei loads thousands of template
    YAMLs and is highly concurrent, so an over-tight memory/pids cap makes it
    OOM out and return nothing. Tune per deployment via the ``sandbox.limits``
    settings block."""

    memory: str = "2g"
    cpus: str = "2.0"
    pids: int = 1024


class DockerSandboxRunner(SandboxRunner):
    """Production runner: each tool runs in a fresh, hardened container.

    Hardening applied to every run (defense in depth around the safety pipeline):

    * ``--rm``                         ephemeral; nothing persists between runs
    * ``--network <network>``          ops pins this to a default-deny, ROE-only
                                       network so a tool cannot reach out-of-scope
                                       hosts even if a bug slipped past ScopeGuard
    * ``--cap-drop ALL``               no Linux capabilities
    * ``--security-opt no-new-privileges``
    * ``--read-only``                  immutable rootfs (tools write to a tmpfs)
    * ``--memory / --cpus / --pids-limit``   resource ceilings
    * ``--runtime <runtime>``          optional gVisor (``runsc``) / microVM shim

    The kill switch calls :meth:`revoke`, which ``docker kill``s every container
    this runner has started and refuses to start new ones.
    """

    def __init__(
        self,
        *,
        image_prefix: str = "safeguard",
        image_tag: str = "latest",
        network: str = "safeguard-egress",
        runtime: Optional[str] = None,
        limits: Optional[DockerLimits] = None,
        docker_bin: str = "docker",
        dry_run: bool = False,
    ) -> None:
        self.image_prefix = image_prefix.rstrip("/")
        self.image_tag = image_tag
        self.network = network
        self.runtime = runtime
        self.limits = limits or DockerLimits()
        self.docker_bin = docker_bin
        self.dry_run = dry_run
        self._revoked = False
        self._live: set[str] = set()

    def _resolve_image(self, image: str) -> str:
        """Map a logical image name (``recon-runner``) to a full reference.

        A name that already carries a registry/namespace or tag is passed through
        untouched, so ops can override with a private-registry reference."""
        if "/" in image or ":" in image:
            return image
        return f"{self.image_prefix}/{image}:{self.image_tag}"

    def _docker_argv(self, command: list[str], *, image: str, name: str) -> list[str]:
        argv = [
            self.docker_bin, "run", "--rm",
            "--name", name,
            "--network", self.network,
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--read-only",
            "--tmpfs", "/tmp:rw,nosuid,size=256m",
            # With a read-only rootfs, point HOME at the writable tmpfs so tools
            # that write config/cache (nuclei, nikto, …) work without weakening
            # isolation. Callers can still override HOME via ``env``.
            "-e", "HOME=/tmp",
            "--memory", self.limits.memory,
            "--cpus", self.limits.cpus,
            "--pids-limit", str(self.limits.pids),
        ]
        if self.runtime:
            argv += ["--runtime", self.runtime]
        argv.append(self._resolve_image(image))
        argv += command
        return argv

    def revoke(self) -> None:
        self._revoked = True
        for name in list(self._live):
            try:
                subprocess.run(
                    [self.docker_bin, "kill", name],
                    capture_output=True, text=True, timeout=10, check=False,
                )
            except (subprocess.SubprocessError, OSError):
                pass  # best-effort; the container is --rm and will be reaped
            self._live.discard(name)

    def run(
        self,
        command: list[str],
        *,
        image: str,
        timeout: float = 300.0,
        env: Optional[dict[str, str]] = None,
    ) -> CommandResult:
        if self._revoked:
            raise SandboxError("sandbox runner revoked (kill switch)")
        if not command:
            raise SandboxError("empty command")
        name = f"safeguard-{uuid.uuid4().hex[:12]}"
        argv = self._docker_argv(command, image=image, name=name)
        if self.dry_run:
            return CommandResult(
                exit_code=0, stdout="",
                stderr=f"[dry-run] would run: {' '.join(argv)}",
            )
        if shutil.which(self.docker_bin) is None:
            raise SandboxError(
                f"docker binary not found on PATH: {self.docker_bin!r} "
                "(install Docker, or run with sandbox.runtime=local for dev)"
            )
        # ``env`` is passed to the tool inside the container via -e, never leaked
        # to the host process environment.
        if env:
            container_env: list[str] = []
            for k, v in env.items():
                container_env += ["-e", f"{k}={v}"]
            argv = argv[:1] + argv[1:2] + container_env + argv[2:]
        self._live.add(name)
        try:
            proc = subprocess.run(
                argv, capture_output=True, text=True, timeout=timeout, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            # subprocess timing out does not stop the container — kill it by name.
            subprocess.run(
                [self.docker_bin, "kill", name],
                capture_output=True, text=True, timeout=10, check=False,
            )
            return CommandResult(
                exit_code=124,
                stdout=exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
                stderr=(exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")) + "\n[timeout]",
                timed_out=True,
            )
        finally:
            self._live.discard(name)
        return CommandResult(
            exit_code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr,
        )


def build_runner(
    *,
    runtime: str,
    dry_run: bool = False,
    network: str = "safeguard-egress",
    image_prefix: str = "safeguard",
    image_tag: str = "latest",
    limits: Optional[DockerLimits] = None,
    namespace: str = "safeguard",
    runtime_class: Optional[str] = None,
    service_account: Optional[str] = None,
) -> SandboxRunner:
    """Select a sandbox runner from ``settings.sandbox_runtime``.

    * ``local``                    → :class:`LocalSubprocessRunner` (dev only)
    * ``docker``                   → :class:`DockerSandboxRunner`, default runtime
    * ``gvisor`` / ``runsc``       → Docker with ``--runtime=runsc`` (gVisor)
    * ``firecracker``              → Docker with a Firecracker/microVM runtime
    * ``kubernetes`` / ``k8s``     → :class:`KubernetesSandboxRunner` (pod-per-tool)

    Unknown values fail closed to the strongest available isolation (docker).
    """
    runtime = (runtime or "docker").strip().lower()
    if runtime == "local":
        return LocalSubprocessRunner(dry_run=dry_run)
    if runtime in ("kubernetes", "k8s"):
        # Lazy import: k8s_runner imports from this module.
        from safeguard.tools.k8s_runner import KubernetesSandboxRunner

        return KubernetesSandboxRunner(
            namespace=namespace, image_prefix=image_prefix, image_tag=image_tag,
            runtime_class=runtime_class, service_account=service_account,
            limits=limits, dry_run=dry_run,
        )
    docker_runtime: Optional[str] = None
    if runtime in ("gvisor", "runsc"):
        docker_runtime = "runsc"
    elif runtime == "firecracker":
        docker_runtime = "firecracker"
    return DockerSandboxRunner(
        image_prefix=image_prefix, image_tag=image_tag, network=network,
        runtime=docker_runtime, dry_run=dry_run, limits=limits,
    )
