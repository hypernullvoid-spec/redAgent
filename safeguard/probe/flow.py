"""Probe sub-flow — wires the reasoning loop to the safety pipeline.

Every request the reasoner composes is realised as a ``web_probe`` invocation and
pushed through :meth:`SafetyPipeline.execute`, so the same gates that guard every
other tool apply per request: scope, window, approval, forbidden-flag validate,
the HTTP firewall, rate limit, kill switch, sandbox, audit. A denied probe comes
back as a ``blocked`` :class:`ProbeResponse`; the reasoner adapts rather than
crashing. Findings are derived from evidence by the reasoner, not by the model.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from safeguard.llm.client import LLMClient
from safeguard.probe.reasoner import (
    HeuristicProbeBrain,
    LLMProbeBrain,
    ProbeBrain,
    WebReasoner,
)
from safeguard.probe.signals import ProbeResponse
from safeguard.safety.http_policy import DEFAULT_ALLOWED_METHODS, HttpRequestSpec
from safeguard.safety.pipeline import ActionRequest, SafetyPipeline
from safeguard.safety.scope_guard import Target
from safeguard.tools.adapter import ToolInvocation
from safeguard.tools.registry import ToolRegistry
from safeguard.tools.schema import Finding

TOOL = "web_probe"


@dataclass
class ProbeReport:
    findings: list[Finding] = field(default_factory=list)
    steps: int = 0
    blocked: int = 0
    stopped_reason: str = "complete"

    @property
    def allowed_steps(self) -> int:
        return self.steps - self.blocked


class ProbeFlow:
    def __init__(self, pipeline: SafetyPipeline, registry: ToolRegistry, *,
                 llm: Optional[LLMClient] = None, max_steps: int = 14) -> None:
        self.pipeline = pipeline
        self.registry = registry
        self.llm = llm
        self.max_steps = max_steps

    def _make_brain(self) -> ProbeBrain:
        # Use the LLM brain when a live model is configured; always keep the
        # deterministic brain as its fallback so the loop never stalls.
        methods = self._allowed_methods()
        if self.llm is not None and self.llm.configured:
            return LLMProbeBrain(self.llm, fallback=HeuristicProbeBrain(),
                                 allowed_methods=methods)
        return HeuristicProbeBrain()

    def _allowed_methods(self) -> tuple[str, ...]:
        spec = self.registry.spec(TOOL)
        methods = spec.extra.get("allowed_methods") if spec and spec.extra else None
        return tuple(methods) if methods else DEFAULT_ALLOWED_METHODS

    def run(self, *, target: str, approval_id: Optional[str],
            brain: Optional[ProbeBrain] = None,
            hints: Optional[dict] = None,
            budget_left: Optional[int] = None,
            rationale: str = "") -> ProbeReport:
        adapter = self.registry.adapter(TOOL)
        if adapter is None:
            return ProbeReport(stopped_reason="no web_probe adapter registered")

        def send(spec: HttpRequestSpec) -> ProbeResponse:
            inv = ToolInvocation(
                tool=TOOL, target=spec.url,
                params={"method": spec.method, "headers": spec.headers,
                        "body": spec.body, "hypothesis": spec.hypothesis},
                approval_id=approval_id, technique="reasoning-probe",
                rationale=spec.hypothesis or rationale)
            outcome = self.pipeline.execute(
                adapter, ActionRequest(invocation=inv, target=Target(raw=spec.url)))
            if not outcome.allowed:
                return ProbeResponse(
                    url=spec.url, method=spec.method, status_code=None,
                    hypothesis=spec.hypothesis,
                    blocked=outcome.denial or "denied by safety pipeline")
            res = outcome.result
            d = (res.detail if res else {}) or {}
            # A parse/sandbox error still returns allowed=True with an error result;
            # surface it as blocked so the reasoner treats it as a dead probe.
            if res is not None and res.error and d.get("status_code") is None:
                return ProbeResponse(url=spec.url, method=spec.method,
                                     status_code=None, hypothesis=spec.hypothesis,
                                     blocked=res.error)
            return ProbeResponse(
                url=spec.url, method=spec.method,
                status_code=d.get("status_code"),
                headers=d.get("headers", {}) or {},
                body=d.get("body", "") or "", hypothesis=spec.hypothesis)

        reasoner = WebReasoner(brain or self._make_brain(), send,
                               max_steps=self.max_steps)
        result = reasoner.run(target, hints=hints, budget_left=budget_left)
        blocked = sum(1 for s in result.steps if s.response.blocked is not None)
        return ProbeReport(findings=result.findings, steps=len(result.steps),
                           blocked=blocked, stopped_reason=result.stopped_reason)
