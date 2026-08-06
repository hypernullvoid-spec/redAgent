"""KubernetesSandboxRunner tests via a fake K8s API (no cluster required).

Covers the hardened Pod spec, the create->poll->logs->delete flow, failure exit
codes, deadline timeout, kill-switch revoke, dry-run, and factory selection.
"""

import pytest

from safeguard.tools.k8s_runner import (
    KubernetesSandboxRunner,
    _to_k8s_memory,
)
from safeguard.tools.runner import DockerLimits, SandboxError, build_runner


class FakeK8sApi:
    def __init__(self, phases, *, exit_code=0, logs="tool output"):
        self.phases = list(phases)
        self.exit_code = exit_code
        self.logs = logs
        self.created: list[str] = []
        self.deleted: list[str] = []
        self._idx: dict[str, int] = {}
        self._pods: dict[str, dict] = {}

    def create_pod(self, namespace, manifest):
        name = manifest["metadata"]["name"]
        self.created.append(name)
        self._pods[name] = manifest
        self._idx[name] = 0
        return manifest

    def read_pod(self, namespace, name):
        i = self._idx.get(name, 0)
        phase = self.phases[min(i, len(self.phases) - 1)]
        self._idx[name] = i + 1
        status = {"phase": phase}
        if phase in ("Succeeded", "Failed"):
            status["containerStatuses"] = [
                {"state": {"terminated": {"exitCode": self.exit_code}}}]
        return {"metadata": {"name": name}, "status": status}

    def pod_logs(self, namespace, name):
        return self.logs

    def delete_pod(self, namespace, name):
        self.deleted.append(name)

    def list_pod_names(self, namespace, label_selector):
        return [n for n in self._pods if n not in self.deleted]


def _runner(api, **kw):
    return KubernetesSandboxRunner(api=api, poll_interval=0.001,
                                   sleep_fn=lambda _: None, **kw)


# -- manifest hardening ------------------------------------------------------
def test_pod_manifest_is_hardened():
    r = _runner(FakeK8sApi(["Succeeded"]), runtime_class="gvisor",
                service_account="safeguard-tool",
                limits=DockerLimits(memory="2g", cpus="2.0", pids=1024))
    m = r.pod_manifest(["nmap", "-sV", "10.0.0.1"], image="recon-runner",
                       name="sg-tool-abc", timeout=120)
    spec = m["spec"]
    assert spec["restartPolicy"] == "Never"
    assert spec["activeDeadlineSeconds"] == 120
    assert spec["automountServiceAccountToken"] is False
    assert spec["securityContext"]["runAsNonRoot"] is True
    assert spec["runtimeClassName"] == "gvisor"
    assert spec["serviceAccountName"] == "safeguard-tool"
    c = spec["containers"][0]
    assert c["command"] == ["nmap", "-sV", "10.0.0.1"]
    assert c["securityContext"]["readOnlyRootFilesystem"] is True
    assert c["securityContext"]["capabilities"]["drop"] == ["ALL"]
    assert c["securityContext"]["allowPrivilegeEscalation"] is False
    assert c["resources"]["limits"] == {"memory": "2Gi", "cpu": "2.0"}
    assert {"name": "HOME", "value": "/tmp"} in c["env"]
    assert m["metadata"]["labels"]["app"] == "safeguard-tool"
    assert m["spec"]["volumes"][0]["emptyDir"]["medium"] == "Memory"


def test_image_resolution_and_memory_conversion():
    r = _runner(FakeK8sApi(["Succeeded"]), image_prefix="reg/safeguard",
                image_tag="v2")
    m = r.pod_manifest(["nikto"], image="scan-runner", name="n", timeout=10)
    assert m["spec"]["containers"][0]["image"] == "reg/safeguard/scan-runner:v2"
    assert _to_k8s_memory("512m") == "512Mi"
    assert _to_k8s_memory("2g") == "2Gi"
    assert _to_k8s_memory("1Gi") == "1Gi"


# -- run flow ----------------------------------------------------------------
def test_run_success_collects_logs_and_deletes():
    api = FakeK8sApi(["Pending", "Running", "Succeeded"], exit_code=0,
                     logs='{"template-id":"x"}')
    res = _runner(api).run(["nuclei", "-u", "http://t"], image="scan-runner")
    assert res.exit_code == 0 and res.stdout == '{"template-id":"x"}'
    assert not res.timed_out
    assert len(api.created) == 1 and api.created == api.deleted  # cleaned up


def test_run_failure_propagates_exit_code():
    api = FakeK8sApi(["Failed"], exit_code=2)
    res = _runner(api).run(["nmap"], image="recon-runner")
    assert res.exit_code == 2 and not res.timed_out
    assert api.created == api.deleted


def test_run_timeout_when_never_terminal():
    api = FakeK8sApi(["Running"])  # never reaches a terminal phase
    res = _runner(api).run(["nmap"], image="recon-runner", timeout=0.01)
    assert res.timed_out is True and res.exit_code == 124
    assert api.deleted == api.created  # pod still deleted on timeout


def test_dry_run_makes_no_api_calls():
    api = FakeK8sApi(["Succeeded"])
    res = KubernetesSandboxRunner(api=api, dry_run=True).run(
        ["nmap"], image="recon-runner")
    assert res.exit_code == 0 and "would create pod" in res.stderr
    assert api.created == []


def test_empty_command_and_revoke():
    api = FakeK8sApi(["Succeeded"])
    r = _runner(api)
    with pytest.raises(SandboxError):
        r.run([], image="recon-runner")
    r.revoke()
    with pytest.raises(SandboxError, match="revoked"):
        r.run(["nmap"], image="recon-runner")


def test_revoke_deletes_inflight_pods():
    api = FakeK8sApi(["Succeeded"])
    r = _runner(api)
    r._live.add("sg-tool-live1")  # simulate an in-flight pod
    r.revoke()
    assert "sg-tool-live1" in api.deleted


# -- factory -----------------------------------------------------------------
def test_build_runner_selects_kubernetes():
    r = build_runner(runtime="kubernetes", dry_run=True)
    assert isinstance(r, KubernetesSandboxRunner)
    assert isinstance(build_runner(runtime="k8s", dry_run=True),
                      KubernetesSandboxRunner)
