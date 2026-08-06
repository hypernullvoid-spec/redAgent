"""Tests for the sandbox runners and the runner factory.

These validate command construction and safety behaviour without requiring a
Docker daemon: the ``docker run`` argv is built by a pure method and asserted
directly; dry-run and revoke short-circuit before any subprocess call.
"""

import pytest

from safeguard.tools.runner import (
    DockerSandboxRunner,
    LocalSubprocessRunner,
    SandboxError,
    build_runner,
)


def test_docker_argv_has_hardening_flags():
    r = DockerSandboxRunner(network="safeguard-egress")
    argv = r._docker_argv(["nmap", "-sV", "10.0.0.1"], image="recon-runner",
                          name="safeguard-abc")
    # ephemeral + named + on the pinned network
    assert argv[:3] == ["docker", "run", "--rm"]
    assert "--name" in argv and "safeguard-abc" in argv
    i = argv.index("--network")
    assert argv[i + 1] == "safeguard-egress"
    # hardening
    assert argv[argv.index("--cap-drop") + 1] == "ALL"
    assert "no-new-privileges" in argv
    assert "--read-only" in argv
    assert any(a.startswith("/tmp:") for a in argv)  # tmpfs mount value
    # resource ceilings present
    assert "--memory" in argv and "--cpus" in argv and "--pids-limit" in argv
    # the tool command is appended after the image, unmodified
    assert argv[-3:] == ["nmap", "-sV", "10.0.0.1"]


def test_docker_argv_resolves_logical_image_name():
    r = DockerSandboxRunner(image_prefix="registry.esds/safeguard", image_tag="v1")
    argv = r._docker_argv(["nikto"], image="scan-runner", name="n")
    assert "registry.esds/safeguard/scan-runner:v1" in argv


def test_docker_argv_passthrough_full_image_reference():
    r = DockerSandboxRunner()
    argv = r._docker_argv(["nuclei"], image="my.registry/custom:2.0", name="n")
    assert "my.registry/custom:2.0" in argv
    # not double-prefixed
    assert "safeguard/my.registry/custom:2.0:latest" not in argv


def test_docker_argv_adds_gvisor_runtime():
    r = build_runner(runtime="gvisor")
    assert isinstance(r, DockerSandboxRunner)
    argv = r._docker_argv(["nmap"], image="recon-runner", name="n")
    assert argv[argv.index("--runtime") + 1] == "runsc"


def test_docker_dry_run_needs_no_daemon():
    r = DockerSandboxRunner(dry_run=True)
    res = r.run(["nmap", "-sV", "10.0.0.1"], image="recon-runner")
    assert res.exit_code == 0
    assert "would run" in res.stderr
    assert "docker run" in res.stderr


def test_docker_empty_command_rejected():
    r = DockerSandboxRunner(dry_run=True)
    with pytest.raises(SandboxError):
        r.run([], image="recon-runner")


def test_docker_revoke_blocks_further_runs():
    r = DockerSandboxRunner(dry_run=True)
    r.revoke()
    with pytest.raises(SandboxError, match="revoked"):
        r.run(["nmap"], image="recon-runner")


def test_build_runner_selects_local():
    assert isinstance(build_runner(runtime="local"), LocalSubprocessRunner)


def test_build_runner_defaults_to_docker_for_unknown():
    # Fail closed to container isolation, not to a bare subprocess.
    assert isinstance(build_runner(runtime="banana"), DockerSandboxRunner)


def test_build_runner_docker_and_firecracker():
    assert isinstance(build_runner(runtime="docker"), DockerSandboxRunner)
    fc = build_runner(runtime="firecracker")
    argv = fc._docker_argv(["nmap"], image="recon-runner", name="n")
    assert argv[argv.index("--runtime") + 1] == "firecracker"


def test_kill_switch_revocation_hook_wired(make_pipeline):
    """The pipeline must register runner.revoke() as the kill-switch hook, so a
    kill switch actually stops in-flight tool containers."""
    r = DockerSandboxRunner(dry_run=True)
    pipe = make_pipeline(runner=r)
    pipe.kill.engage()
    assert r._revoked is True
