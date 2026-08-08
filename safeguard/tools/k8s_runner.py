"""Kubernetes pod-per-tool sandbox runner.

In-cluster there is no Docker socket to mount, so tools run as short-lived,
hardened **Pods**: one Pod per tool invocation, created via the Kubernetes API,
polled to completion, its logs collected, then deleted. This is the K8s analogue
of :class:`~safeguard.tools.runner.DockerSandboxRunner`, with the same
``SandboxRunner`` contract, so nothing upstream changes.

Isolation is defense in depth around the safety pipeline:

* ``runAsNonRoot`` + dropped capabilities + read-only rootfs + RuntimeDefault
  seccomp, and an optional gVisor ``RuntimeClass`` for a userspace kernel.
* an ``activeDeadlineSeconds`` hard timeout the cluster enforces.
* ``automountServiceAccountToken: false`` so a tool Pod holds no cluster creds.
* a ``NetworkPolicy`` (shipped under ``deploy/k8s``) pins tool-Pod egress to the
  in-scope targets — the cluster equivalent of the ``--internal`` egress network.

The Kubernetes API is reached through an injectable :class:`K8sApi`, so the whole
run/poll/collect/delete flow is unit-testable with a fake and never needs a live
cluster in tests. :class:`InClusterK8sApi` is the real, stdlib-only transport
(no foreign SDK) using the pod's mounted ServiceAccount token + CA.
"""

from __future__ import annotations

import json
import math
import ssl
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Callable, Optional, Protocol

from safeguard.tools.runner import (
    CommandResult,
    DockerLimits,
    SandboxError,
    SandboxRunner,
)

_SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"


def _to_k8s_memory(mem: str) -> str:
    """Convert a Docker-style memory string (``512m``/``2g``) to a K8s quantity
    (``512Mi``/``2Gi``). Pass through anything already K8s-shaped."""
    m = mem.strip()
    if m and m[-1] in "gG" and m[:-1].isdigit():
        return f"{m[:-1]}Gi"
    if m and m[-1] in "mM" and m[:-1].isdigit():
        return f"{m[:-1]}Mi"
    return m


class K8sApi(Protocol):
    def create_pod(self, namespace: str, manifest: dict) -> dict: ...
    def read_pod(self, namespace: str, name: str) -> dict: ...
    def pod_logs(self, namespace: str, name: str) -> str: ...
    def delete_pod(self, namespace: str, name: str) -> None: ...
    def list_pod_names(self, namespace: str, label_selector: str) -> list[str]: ...


class InClusterK8sApi:
    """Real transport: talks to the API server from inside the cluster using the
    mounted ServiceAccount token and CA. Standard library only."""

    def __init__(self, *, host: Optional[str] = None, token: Optional[str] = None,
                 ca_cert: Optional[str] = None, timeout: float = 30.0,
                 sa_dir: str = _SA_DIR) -> None:
        import os
        h = host or (f"https://{os.environ.get('KUBERNETES_SERVICE_HOST')}:"
                     f"{os.environ.get('KUBERNETES_SERVICE_PORT', '443')}")
        self.host = h.rstrip("/")
        self.timeout = timeout
        self._token = token or self._read(Path(sa_dir) / "token")
        ca = ca_cert or str(Path(sa_dir) / "ca.crt")
        self._ctx = ssl.create_default_context(cafile=ca) if Path(ca).is_file() \
            else ssl.create_default_context()

    @staticmethod
    def _read(p: Path) -> str:
        return p.read_text().strip() if p.is_file() else ""

    def _request(self, method: str, path: str, body: Optional[dict] = None,
                 query: str = "") -> tuple[int, bytes]:
        url = f"{self.host}{path}" + (f"?{query}" if query else "")
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Authorization": f"Bearer {self._token}",
                   "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout,
                                        context=self._ctx) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def create_pod(self, namespace: str, manifest: dict) -> dict:
        status, body = self._request(
            "POST", f"/api/v1/namespaces/{namespace}/pods", manifest)
        if status >= 400:
            raise SandboxError(f"create pod failed ({status}): {body[:200]!r}")
        return json.loads(body)

    def read_pod(self, namespace: str, name: str) -> dict:
        status, body = self._request(
            "GET", f"/api/v1/namespaces/{namespace}/pods/{name}")
        if status >= 400:
            raise SandboxError(f"read pod failed ({status})")
        return json.loads(body)

    def pod_logs(self, namespace: str, name: str) -> str:
        status, body = self._request(
            "GET", f"/api/v1/namespaces/{namespace}/pods/{name}/log")
        return body.decode("utf-8", "replace") if status < 400 else ""

    def delete_pod(self, namespace: str, name: str) -> None:
        self._request("DELETE", f"/api/v1/namespaces/{namespace}/pods/{name}",
                      {"gracePeriodSeconds": 0})

    def list_pod_names(self, namespace: str, label_selector: str) -> list[str]:
        status, body = self._request(
            "GET", f"/api/v1/namespaces/{namespace}/pods",
            query=f"labelSelector={label_selector}")
        if status >= 400:
            return []
        items = json.loads(body).get("items", [])
        return [i["metadata"]["name"] for i in items]


_TERMINAL = {"Succeeded", "Failed"}


class KubernetesSandboxRunner(SandboxRunner):
    RUNNER_LABEL = "app=safeguard-tool"

    def __init__(
        self, *, namespace: str = "safeguard", image_prefix: str = "safeguard",
        image_tag: str = "latest", runtime_class: Optional[str] = None,
        service_account: Optional[str] = None, limits: Optional[DockerLimits] = None,
        api: Optional[K8sApi] = None, dry_run: bool = False,
        poll_interval: float = 1.0, sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.namespace = namespace
        self.image_prefix = image_prefix.rstrip("/")
        self.image_tag = image_tag
        self.runtime_class = runtime_class
        self.service_account = service_account
        self.limits = limits or DockerLimits()
        self._api = api
        self.dry_run = dry_run
        self.poll_interval = poll_interval
        self._sleep = sleep_fn
        self._revoked = False
        self._live: set[str] = set()

    @property
    def api(self) -> K8sApi:
        if self._api is None:
            self._api = InClusterK8sApi()
        return self._api

    def _resolve_image(self, image: str) -> str:
        if "/" in image or ":" in image:
            return image
        return f"{self.image_prefix}/{image}:{self.image_tag}"

    def pod_manifest(self, command: list[str], *, image: str, name: str,
                     timeout: float, env: Optional[dict[str, str]] = None) -> dict:
        container_env = [{"name": "HOME", "value": "/tmp"}]
        for k, v in (env or {}).items():
            container_env.append({"name": k, "value": v})
        spec: dict = {
            "restartPolicy": "Never",
            "activeDeadlineSeconds": max(1, int(timeout)),
            "automountServiceAccountToken": False,
            "securityContext": {
                "runAsNonRoot": True, "runAsUser": 10001,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [{
                "name": "tool",
                "image": self._resolve_image(image),
                "command": command,
                "env": container_env,
                "securityContext": {
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities": {"drop": ["ALL"]},
                },
                "resources": {"limits": {
                    "memory": _to_k8s_memory(self.limits.memory),
                    "cpu": str(self.limits.cpus)}},
                "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
            }],
            "volumes": [{"name": "tmp", "emptyDir": {
                "medium": "Memory", "sizeLimit": "256Mi"}}],
        }
        if self.runtime_class:
            spec["runtimeClassName"] = self.runtime_class
        if self.service_account:
            spec["serviceAccountName"] = self.service_account
        return {
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": self.namespace,
                         "labels": {"app": "safeguard-tool"}},
            "spec": spec,
        }

    def revoke(self) -> None:
        self._revoked = True
        for name in list(self._live):
            self._safe_delete(name)
            self._live.discard(name)

    def _safe_delete(self, name: str) -> None:
        try:
            self.api.delete_pod(self.namespace, name)
        except (SandboxError, OSError):
            pass  # best-effort; Never-restart Pod will be GC'd

    @staticmethod
    def _exit_code(pod: dict) -> int:
        statuses = (pod.get("status", {}) or {}).get("containerStatuses", []) or []
        for cs in statuses:
            term = (cs.get("state", {}) or {}).get("terminated")
            if term is not None:
                return int(term.get("exitCode", 0))
        # Failed with no container terminated state (e.g. deadline) -> nonzero
        return 1 if (pod.get("status", {}) or {}).get("phase") == "Failed" else 0

    def run(self, command: list[str], *, image: str, timeout: float = 300.0,
            env: Optional[dict[str, str]] = None) -> CommandResult:
        if self._revoked:
            raise SandboxError("sandbox runner revoked (kill switch)")
        if not command:
            raise SandboxError("empty command")
        name = f"sg-tool-{uuid.uuid4().hex[:12]}"
        manifest = self.pod_manifest(command, image=image, name=name,
                                     timeout=timeout, env=env)
        if self.dry_run:
            return CommandResult(exit_code=0, stdout="",
                                 stderr=f"[dry-run] would create pod {name}")

        self.api.create_pod(self.namespace, manifest)
        self._live.add(name)
        try:
            phase = self._await_terminal(name, timeout)
            if phase is None:  # timed out
                logs = self._safe_logs(name)
                return CommandResult(exit_code=124, stdout=logs,
                                     stderr="[timeout]", timed_out=True)
            pod = self.api.read_pod(self.namespace, name)
            logs = self._safe_logs(name)
            return CommandResult(exit_code=self._exit_code(pod), stdout=logs,
                                 stderr="")
        finally:
            self._safe_delete(name)
            self._live.discard(name)

    def _await_terminal(self, name: str, timeout: float) -> Optional[str]:
        """Poll until the Pod reaches a terminal phase; return it, or None on
        timeout."""
        iterations = max(1, math.ceil(timeout / max(self.poll_interval, 0.001)))
        for _ in range(iterations):
            pod = self.api.read_pod(self.namespace, name)
            phase = (pod.get("status", {}) or {}).get("phase")
            if phase in _TERMINAL:
                return phase
            self._sleep(self.poll_interval)
        return None

    def _safe_logs(self, name: str) -> str:
        try:
            return self.api.pod_logs(self.namespace, name)
        except (SandboxError, OSError):
            return ""
