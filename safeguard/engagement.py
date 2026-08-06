"""Engagement assembly — wires the ROE, tool registry, safety layer, and runner
into a ready-to-use :class:`SafetyPipeline`. This is the seam the Phase 4
LangGraph orchestrator will drive; for Phase 1 the CLI drives it directly.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional
from zoneinfo import ZoneInfo

from safeguard.config.loader import load_roe, load_settings
from safeguard.config.models import RulesOfEngagement, Settings
from safeguard.evidence import EvidenceStore
from safeguard.observability.metrics import Metrics
from safeguard.safety.approvals import ApprovalStore
from safeguard.safety.profile import ProfileGuard
from safeguard.store import build_approval_store
from safeguard.safety.audit import AuditLog
from safeguard.safety.killswitch import KillSwitch
from safeguard.safety.pipeline import SafetyPipeline
from safeguard.safety.rate_limiter import RateLimiter
from safeguard.safety.scope_guard import ScopeGuard
from safeguard.tools.registry import ToolRegistry
from safeguard.tools.runner import DockerLimits, SandboxRunner, build_runner


@dataclass
class Engagement:
    roe: RulesOfEngagement
    settings: Settings
    registry: ToolRegistry
    pipeline: SafetyPipeline
    kill_switch: KillSwitch
    approvals: ApprovalStore
    audit: AuditLog
    metrics: Metrics

    @classmethod
    def build(
        cls,
        *,
        roe_path: str,
        tools_path: str,
        settings_path: str,
        runs_dir: str = "runs",
        dry_run: bool = False,
        runner: Optional[SandboxRunner] = None,
    ) -> "Engagement":
        roe = load_roe(roe_path)
        settings = load_settings(settings_path)
        registry = ToolRegistry.from_yaml(tools_path)

        run_path = Path(runs_dir) / roe.engagement_id
        audit = AuditLog(roe.engagement_id, path=run_path / "audit.log.jsonl")

        tz = ZoneInfo(roe.timezone)
        # Approval store is selected from settings (``state.backend``): in-memory
        # by default, durable Postgres when deployed. The pipeline and the
        # orchestrator both use THIS instance via ``Engagement.approvals`` so a
        # parked engagement can be approved by another replica / after a restart.
        approvals = build_approval_store(settings)
        kill = KillSwitch()
        # Runner is selected from settings (``sandbox.runtime``); an explicit
        # ``runner`` still wins so tests and embedders can inject their own.
        # The network the containers attach to is the ops-pinned, ROE-only
        # egress network (defense in depth around ScopeGuard).
        sandbox_cfg = (settings.raw.get("sandbox", {}) or {})
        limits_cfg = (sandbox_cfg.get("limits", {}) or {})
        limits = DockerLimits(
            memory=str(limits_cfg.get("memory", DockerLimits.memory)),
            cpus=str(limits_cfg.get("cpus", DockerLimits.cpus)),
            pids=int(limits_cfg.get("pids", DockerLimits.pids)),
        )
        k8s_cfg = (sandbox_cfg.get("kubernetes", {}) or {})
        runner = runner or build_runner(
            runtime=settings.sandbox_runtime,
            dry_run=dry_run,
            network=str(sandbox_cfg.get("network", "safeguard-egress")),
            image_prefix=str(sandbox_cfg.get("image_prefix", "safeguard")),
            image_tag=str(sandbox_cfg.get("image_tag", "latest")),
            limits=limits,
            namespace=str(k8s_cfg.get("namespace", "safeguard")),
            runtime_class=k8s_cfg.get("runtime_class"),
            service_account=k8s_cfg.get("tool_service_account"),
        )
        evidence = EvidenceStore(run_path / "evidence")
        metrics = Metrics()

        pipeline = SafetyPipeline(
            roe=roe,
            scope_guard=ScopeGuard(roe),
            rate_limiter=RateLimiter(roe.budget),
            kill_switch=kill,
            audit=audit,
            runner=runner,
            approvals=approvals,
            profile_guard=ProfileGuard(roe.profile),
            evidence=evidence,
            metrics=metrics,
            now_fn=lambda: datetime.now(tz),
            monotonic_fn=time.monotonic,
            run_timeout=float(settings.tool_timeout_seconds),
        )
        return cls(
            roe=roe,
            settings=settings,
            registry=registry,
            pipeline=pipeline,
            kill_switch=kill,
            approvals=approvals,
            audit=audit,
            metrics=metrics,
        )
