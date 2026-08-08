#!/usr/bin/env python3
"""Regenerate deploy/k8s/configmap.yaml from the repo's config files.

Keeps the K8s ConfigMap in lock-step with the real settings/tools/ROE instead of
maintaining a hand-copied (drift-prone) duplicate. Run from the repo root:

    python deploy/k8s/gen_configmap.py > deploy/k8s/configmap.yaml
"""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# (ConfigMap data key, path relative to repo root)
FILES = [
    ("settings.yaml", "settings.example.yaml"),
    ("tools.yaml", "tools.yaml"),
    ("roe.yaml", "config/roe.juiceshop.yaml"),
]

HEADER = """# ConfigMap: the platform config the agent reads (settings, tools, ROE).
#
# GENERATED from the repo config files — do not hand-edit. Regenerate after
# changing any of them:
#   python deploy/k8s/gen_configmap.py > deploy/k8s/configmap.yaml
# (kept as a raw manifest, not a kustomize generator, so the manifest set stays
# self-contained and applies with plain `kubectl apply -f`.)
#
# Secrets are NEVER here — tokens/DSN come from the Secret. The agent flips to
# the Postgres backend via SAFEGUARD_STATE_BACKEND in the Deployment env.
apiVersion: v1
kind: ConfigMap
metadata:
  name: safeguard-config
  namespace: safeguard
data:
"""


def render() -> str:
    parts = [HEADER]
    for key, rel in FILES:
        body = (REPO_ROOT / rel).read_text(encoding="utf-8")
        parts.append(f"  {key}: |\n")
        parts.append(textwrap.indent(body, "    "))
        if not body.endswith("\n"):
            parts.append("\n")
    return "".join(parts)


if __name__ == "__main__":
    sys.stdout.write(render())
