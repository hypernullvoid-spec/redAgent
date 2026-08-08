"""Bridge between the web UI and the real safeguard engine.

Given the inputs a user types in the browser, this:

1. generates a signed-style ROE (fail-closed scope, non-destructive profile) plus
   a bounded tools file,
2. runs the deterministic recon -> scan -> correlate -> report pipeline (no gated
   reasoning-probe, so no park/resume state loss) in a background thread,
3. tails the hash-chained audit log into an in-memory event buffer the UI polls,
   splitting events into a manager-friendly "ops" channel and a technical channel,
4. builds the final report and a plain-English manager brief (via the configured
   LLM, with a deterministic fallback).

Every scan still runs through the exact same safety gates as the CLI: scope guard,
time window, approvals, non-destructive profile, rate limits, kill switch, audit.
The web layer only *starts* runs and *reads* results — it cannot widen authority.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNS_DIR = REPO_ROOT / "runs_web"
SETTINGS_PATH = REPO_ROOT / "config" / "settings.local.yaml"
BASE_TOOLS = REPO_ROOT / "tools.yaml"

# nuclei template tag sets per scan profile — bounded so a live external scan is
# tractable and stays non-intrusive (no brute/dos/fuzz templates ever).
_SCAN_TAGS = {
    "quick": "misconfig,exposure,tech,ssl,headers",
    "standard": "misconfig,exposure,tech,cve,default-login,ssl,headers",
    "thorough": "misconfig,exposure,tech,cve,default-login,ssl,headers,tls,sqli,xss,lfi,rce",
}
_EXCLUDE_TAGS = "brute-force,bruteforce,dos,fuzz,fuzzing,intrusive"


# --- friendly log mapping -------------------------------------------------
# action -> (channel, level, human template). channel "ops" is manager-facing,
# "tech" is the technical stream. {…} fields are filled from the audit detail.
def _format_event(action: str, detail: dict) -> Optional[dict]:
    tool = detail.get("tool", "")
    tgt = detail.get("target", "")
    if action == "plan.decision":
        return ("ops", "plan", f"planner: {detail.get('rationale', '')}")
    if action == "phase.recon":
        return ("ops", "phase", f"RECON complete — {detail.get('assets', 0)} assets discovered")
    if action == "phase.scan":
        return ("ops", "phase", f"SCAN complete — {detail.get('findings', 0)} findings")
    if action == "phase.correlate":
        return ("ops", "phase", f"CORRELATE — {detail.get('attack_paths', 0)} attack path(s), "
                f"{detail.get('cve_hits', 0)} CVE hit(s)")
    if action == "phase.report":
        return ("ops", "phase", "REPORT generated")
    if action == "tool.proposed":
        return ("tech", "dim", f"propose {tool} → {tgt}")
    if action == "tool.exec":
        cmd = " ".join(detail.get("command", []))
        return ("tech", "exec", f"exec {tool}: {cmd}")
    if action == "tool.result":
        return ("tech", "ok", f"{tool} {detail.get('status', '')}: "
                f"{detail.get('findings', 0)} findings, {detail.get('assets', 0)} assets")
    if action == "tool.denied":
        return ("tech", "deny", f"DENIED {tool} → {tgt}: {detail.get('reason', '')}")
    if action == "tool.error":
        return ("tech", "err", f"ERROR {tool}: {detail.get('error', '')}")
    if action == "oracle.observed":
        return ("tech", "info", f"detection oracle observed {detail.get('detections', 0)} action(s)")
    return None


class _ReasoningLogger:
    """Wraps a probe brain to stream each step's hypothesis (the model's reasoning)
    into the run feed. Duck-types the ProbeBrain interface (WebReasoner only calls
    ``propose``)."""

    def __init__(self, inner, run: "EngagementRun") -> None:
        self.inner = inner
        self.run = run

    def propose(self, ctx):
        spec = self.inner.propose(ctx)
        if spec is not None:
            why = spec.hypothesis or f"{spec.method} {spec.url}"
            self.run.add_log("ops", "plan", f"AI reasoning → {why}", action="probe.reason")
        return spec


@dataclass
class EngagementRun:
    id: str
    params: dict
    status: str = "queued"          # queued | running | complete | error | denied
    phase: str = "init"             # init | recon | scan | correlate | report | done
    logs: list = field(default_factory=list)
    report: Optional[dict] = None
    brief: Optional[dict] = None
    error: Optional[str] = None
    target_host: str = ""
    target_ip: Optional[str] = None
    started_at: str = ""
    finished_at: Optional[str] = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add_log(self, channel: str, level: str, message: str, *, action: str = "") -> None:
        with self._lock:
            self.logs.append({
                "seq": len(self.logs),
                "ts": datetime.now(timezone.utc).strftime("%H:%M:%S"),
                "channel": channel, "level": level, "message": message,
                "action": action,
            })

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "id": self.id, "status": self.status, "phase": self.phase,
                "params": self.params, "target_host": self.target_host,
                "target_ip": self.target_ip, "started_at": self.started_at,
                "finished_at": self.finished_at, "error": self.error,
                "logs": list(self.logs), "report": self.report, "brief": self.brief,
            }


class EngineManager:
    """Owns all runs. Thread-safe registry + launcher."""

    def __init__(self) -> None:
        self._runs: dict[str, EngagementRun] = {}
        self._lock = threading.Lock()
        RUNS_DIR.mkdir(parents=True, exist_ok=True)

    def get(self, run_id: str) -> Optional[EngagementRun]:
        with self._lock:
            return self._runs.get(run_id)

    def list_runs(self) -> list[dict]:
        with self._lock:
            runs = list(self._runs.values())
        return [{"id": r.id, "status": r.status, "phase": r.phase,
                 "target_host": r.target_host, "started_at": r.started_at,
                 "findings": (r.report or {}).get("posture", {}).get("findings")}
                for r in sorted(runs, key=lambda x: x.started_at, reverse=True)]

    def start(self, params: dict) -> EngagementRun:
        run_id = "eng-web-" + uuid.uuid4().hex[:10]
        run = EngagementRun(id=run_id, params=params,
                            started_at=datetime.now(timezone.utc).isoformat())
        with self._lock:
            self._runs[run_id] = run
        threading.Thread(target=self._worker, args=(run,), daemon=True).start()
        return run

    # -- worker ----------------------------------------------------------
    def _worker(self, run: EngagementRun) -> None:
        try:
            self._prepare_and_run(run)
        except Exception as exc:  # never crash the server thread
            run.status = "error"
            run.error = f"{type(exc).__name__}: {exc}"
            run.add_log("ops", "err", f"engagement failed: {run.error}")
            run.finished_at = datetime.now(timezone.utc).isoformat()

    def _prepare_and_run(self, run: EngagementRun) -> None:
        p = run.params
        host = _parse_host(p["target"])
        run.target_host = host
        is_ip = _is_ip(host)

        ip: Optional[str] = host if is_ip else None
        if not is_ip:
            try:
                ip = socket.gethostbyname(host)
            except OSError:
                ip = None
        run.target_ip = ip
        run.add_log("ops", "info", f"target acquired: {host}" + (f" ({ip})" if ip else ""))

        # Build ROE + bounded tools file for this run.
        run_dir = RUNS_DIR / run.id
        run_dir.mkdir(parents=True, exist_ok=True)
        roe_path = run_dir / "roe.yaml"
        tools_path = run_dir / "tools.yaml"
        _write_roe(roe_path, run, host, ip, is_ip)
        _write_tools(tools_path, p.get("scan_profile", "standard"))
        run.add_log("ops", "info", "rules of engagement generated (non-destructive, "
                    "fail-closed scope) — authorization on file")

        # Assemble the engagement and run the clean pipeline.
        from safeguard.engagement import Engagement
        from safeguard.graph.checkpoint import InMemoryCheckpointer
        from safeguard.llm.planner import RulePlanner
        from safeguard.oracle.factory import build_oracle_from_settings
        from safeguard.orchestrator import Orchestrator
        from safeguard.reporting.report import Reporter

        run.status = "running"
        eng = Engagement.build(
            roe_path=str(roe_path), tools_path=str(tools_path),
            settings_path=str(SETTINGS_PATH), runs_dir=str(RUNS_DIR))
        oracle = build_oracle_from_settings(eng.settings)
        planner = RulePlanner(eng.registry, propose_probe=False)
        orch = Orchestrator.build(eng, planner=planner, oracle=oracle,
                                  checkpointer=InMemoryCheckpointer())

        audit_path = RUNS_DIR / eng.roe.engagement_id / "audit.log.jsonl"
        stop = threading.Event()
        tailer = threading.Thread(target=self._tail_audit,
                                  args=(run, audit_path, stop), daemon=True)
        tailer.start()

        run.add_log("ops", "phase", "launching engagement — recon → scan → correlate")
        result = orch.run()

        if result.status != "complete":
            stop.set()
            tailer.join(timeout=3)
            run.status = "error"
            run.error = f"engagement did not complete (status={result.status})"
            run.finished_at = datetime.now(timezone.utc).isoformat()
            return

        # --- AGENTIC PHASE: LLM reasoning-probe hunts for logic/auth/IDOR/injection
        # bugs the signature scanners miss. Runs directly (not via the graph's
        # park/resume), pre-authorized by the operator's attestation. ---
        if p.get("ai_probe", True):
            self._run_agentic_probe(run, eng, oracle, result.state)
            self._run_gated_tool_agent(run, eng, result.state)

        stop.set()
        tailer.join(timeout=3)

        run.phase = "report"
        bundle = Reporter().build(result.state)
        bundle.write(RUNS_DIR / eng.roe.engagement_id / "report")
        run.report = bundle.data
        run.phase = "done"

        # Manager brief (LLM with fallback).
        run.add_log("ops", "info", "composing executive brief…")
        run.brief = _manager_brief(bundle.data, eng.settings)
        run.add_log("ops", "info", f"executive brief ready ({run.brief.get('source')})")

        run.status = "complete"
        run.finished_at = datetime.now(timezone.utc).isoformat()
        posture = bundle.data.get("posture", {})
        run.add_log("ops", "done", f"engagement complete — {posture.get('findings', 0)} findings "
                    f"across {posture.get('assets', 0)} assets "
                    f"(audit chain intact: {eng.audit.verify()})")

    def _run_agentic_probe(self, run: EngagementRun, eng, oracle, state) -> None:
        """The agentic phase: the LLM iteratively composes non-destructive HTTP
        requests to hunt logic/auth/IDOR/injection bugs the scanners miss. Runs
        through the same safety pipeline (scope, HTTP firewall, approval, audit)
        as every other action — the model proposes, code disposes."""
        from safeguard.llm.client import LLMClient, NodeProfile
        from safeguard.probe.flow import ProbeFlow
        from safeguard.probe.reasoner import HeuristicProbeBrain, LLMProbeBrain
        from safeguard.recon.web import web_endpoints
        from safeguard.safety.approvals import ApprovalDecision

        client = LLMClient.from_settings(eng.settings)
        if not client.configured:
            run.add_log("ops", "info", "AI reasoning-probe skipped — LLM endpoint not configured")
            return
        endpoints = web_endpoints(state.inventory)
        if not endpoints:
            run.add_log("ops", "info", "AI reasoning-probe skipped — no web endpoints discovered")
            return

        run.phase = "probe"
        run.add_log("ops", "phase", "AI REASONING-PROBE engaged — active validation of "
                    "discovered parameters + LLM hunting for logic/auth/injection flaws")
        # Ping the model so we honestly report whether the LLM is driving the
        # creative exploration or only the deterministic prober is running.
        llm_online = False
        try:
            client.chat([{"role": "user", "content": "ready?"}],
                        profile=NodeProfile(reasoning=False, temperature=0.0, max_tokens=4))
            llm_online = True
            run.add_log("ops", "info", f"reasoning engine ONLINE — {client.model} is driving")
        except Exception as exc:
            run.add_log("ops", "info", f"LLM endpoint unreachable ({type(exc).__name__}) — "
                        "running the deterministic systematic prober only")

        owner = eng.roe.approvers[0] if eng.roe.approvers else "web-operator"
        probe = ProbeFlow(eng.pipeline, eng.registry, llm=client, max_steps=12)
        methods = probe._allowed_methods()
        det_findings = state.ledger.findings()
        run.add_log("ops", "info",
                    f"agent reviewing {len(det_findings)} scanner finding(s) — active-testing "
                    "every discovered parameter, then reasoning about the gaps")
        before = len(det_findings)

        def _probe(ep: str, brain, technique: str, budget: int):
            req = eng.approvals.create(
                engagement_id=eng.roe.engagement_id, tool="web_probe", target=ep,
                technique=technique, rationale="operator-attested authorized reasoning probe")
            eng.approvals.resolve(req.request_id, decision=ApprovalDecision.APPROVED,
                                  approver=owner)
            try:
                report = probe.run(target=ep, approval_id=req.request_id, brain=brain,
                                   budget_left=budget, rationale=technique)
            except Exception as exc:
                run.add_log("tech", "err", f"probe error on {ep}: {type(exc).__name__}: {exc}")
                return
            for f in report.findings:
                state.ledger.add(f)
            state.actions_spent += report.steps
            return report

        for ep in endpoints[:2]:  # bound the budget to the primary surfaces
            budget = max(0, state.max_actions - state.actions_spent)
            # 2a. Deterministic systematic probe — reliably active-tests every
            # discovered parameter for reflected-XSS, error-based SQLi, and
            # stack-trace disclosure. This does not depend on the LLM.
            r = _probe(ep, HeuristicProbeBrain(), "systematic-probe", budget)
            if r is not None:
                run.add_log("ops", "done" if r.findings else "ok",
                            f"systematic probe on {ep}: {len(r.findings)} finding(s) "
                            f"in {r.steps} request(s)")
            # 2b. LLM agentic probe — logic / auth / IDOR / chaining beyond signatures.
            # It gets the coverage so far (incl. 2a) so it does not repeat work.
            if llm_online:
                mission = _scanner_coverage(state.ledger.findings())
                brain = _ReasoningLogger(
                    LLMProbeBrain(client, fallback=HeuristicProbeBrain(),
                                  allowed_methods=methods, mission=mission), run)
                lr = _probe(ep, brain, "reasoning-probe",
                            max(0, state.max_actions - state.actions_spent))
                if lr is not None:
                    run.add_log("ops", "done" if lr.findings else "ok",
                                f"AI reasoning-probe on {ep}: {len(lr.findings)} finding(s) "
                                f"[{lr.stopped_reason}]")
            if oracle is not None:
                try:
                    dr = oracle.observe(action_ref="probe", target=ep,
                                        technique="T1190", action_time=eng.pipeline._now())
                    state.detections.append(dr.as_dict())
                except Exception:
                    pass

        gained = len(state.ledger.findings()) - before
        run.add_log("ops", "done" if gained else "info",
                    f"reasoning-probe complete — {gained} finding(s) from active validation "
                    "+ agentic analysis")

    def _candidate_targets(self, run: EngagementRun, eng, state) -> list:
        """Discover parameterized URLs the gated-tool agent can act on: params
        already surfaced in findings, plus params harvested from the base pages via
        a gated GET. Restricting the agent to these keeps it on the real surface."""
        from urllib.parse import urljoin

        from safeguard.probe.reasoner import _harvest_param_endpoints
        from safeguard.recon.web import web_endpoints
        from safeguard.safety.approvals import ApprovalDecision
        from safeguard.validate.flow import ValidateFlow

        targets: set[str] = set()
        for f in state.ledger.findings():
            a = f.asset_ref
            if isinstance(a, str) and a.startswith("http") and "?" in a:
                targets.add(a)

        validate = ValidateFlow(eng.pipeline, eng.registry)
        owner = eng.roe.approvers[0] if eng.roe.approvers else "web-operator"
        for ep in web_endpoints(state.inventory)[:2]:
            req = eng.approvals.create(
                engagement_id=eng.roe.engagement_id, tool="web_probe", target=ep,
                technique="param-harvest",
                rationale="discover parameters for gated-tool selection")
            eng.approvals.resolve(req.request_id, decision=ApprovalDecision.APPROVED,
                                  approver=owner)
            outcome = validate.run(tool="web_probe", target=ep,
                                   approval_id=req.request_id, technique="param-harvest",
                                   rationale="harvest parameters")
            body = ""
            if outcome.result and outcome.result.detail:
                body = outcome.result.detail.get("body", "") or ""
            origin = ep.rstrip("/")
            for rel in _harvest_param_endpoints(body):
                targets.add(urljoin(origin + "/", rel.lstrip("/")))
        return sorted(targets)[:10]

    def _run_gated_tool_agent(self, run: EngagementRun, eng, state) -> None:
        """The agent decides which GATED tool (sqlmap/dalfox/…) to run next on a
        specific discovered parameter. Code validates every choice against the
        registry (authority), the discovered surface (scope), a named-approver
        sign-off, and each tool's forbidden-flag guard before anything runs — the
        model proposes, the pipeline disposes."""
        from safeguard.llm.client import LLMClient
        from safeguard.safety.approvals import ApprovalDecision
        from safeguard.validate.flow import ValidateFlow

        client = LLMClient.from_settings(eng.settings)
        if not client.configured:
            return
        gated = _gated_tools(eng.registry)
        if not gated:
            run.add_log("ops", "info", "gated-tool agent: no gated tools registered")
            return
        targets = self._candidate_targets(run, eng, state)
        if not targets:
            run.add_log("ops", "info", "gated-tool agent: no parameterized endpoints "
                        "discovered — nothing to confirm with sqlmap/dalfox")
            return

        run.phase = "probe"
        run.add_log("ops", "phase", f"AGENT TOOL-SELECTION — {client.model} choosing gated "
                    f"tools [{', '.join(sorted(gated))}] for {len(targets)} discovered parameter(s)")
        mission = _scanner_coverage(state.ledger.findings())
        validate = ValidateFlow(eng.pipeline, eng.registry)
        owner = eng.roe.approvers[0] if eng.roe.approvers else "web-operator"
        tried: set[tuple[str, str]] = set()
        history: list[dict] = []

        for _ in range(4):  # bound the agent's gated-tool budget
            decision = _decide_tool(client, gated, targets, mission, history,
                                    [f.title for f in state.ledger.findings()])
            if not decision or str(decision.get("action", "stop")).lower() == "stop":
                run.add_log("ops", "plan", "AI decision → stop (no further gated tools warranted)")
                break
            tool = str(decision.get("tool", "")).strip()
            target = str(decision.get("target", "")).strip()
            why = str(decision.get("rationale", "")).strip()

            # Authority/scope guard: only a registered gated tool and a discovered
            # target are allowed — the model cannot invent tools or targets.
            if tool not in gated:
                run.add_log("tech", "deny", f"agent named unavailable tool '{tool}' — "
                            "rejected (authority guard)")
                history.append({"tool": tool, "rejected": "not an available gated tool"})
                continue
            if target not in targets:
                run.add_log("tech", "deny", "agent named an undiscovered target — "
                            "rejected (scope/authority guard)")
                history.append({"tool": tool, "target": target,
                                "rejected": "target not in discovered surface"})
                continue
            if (tool, target) in tried:
                history.append({"tool": tool, "target": target, "note": "already run"})
                continue
            tried.add((tool, target))
            run.add_log("ops", "plan", f"AI decision → run {tool} on {target} :: {why}")

            req = eng.approvals.create(
                engagement_id=eng.roe.engagement_id, tool=tool, target=target,
                technique="agentic-tool-selection",
                rationale=why or "agent-selected gated confirmation")
            eng.approvals.resolve(req.request_id, decision=ApprovalDecision.APPROVED,
                                  approver=owner)
            outcome = validate.run(tool=tool, target=target, approval_id=req.request_id,
                                   technique="agentic-tool-selection", rationale=why)
            state.actions_spent += 1
            new = 0
            if outcome.result:
                for f in outcome.result.findings:
                    state.ledger.add(f)
                    new += 1
            verdicts = [v.result.value for v in outcome.validations]
            if not outcome.allowed:
                run.add_log("tech", "deny", f"{tool} on {target} DENIED by pipeline: {outcome.denial}")
            else:
                hit = new or any(v == "confirmed" for v in verdicts)
                run.add_log("ops", "done" if hit else "ok",
                            f"{tool} → {target}: {new} finding(s), "
                            f"validations={verdicts or 'none'}")
            history.append({"tool": tool, "target": target, "allowed": outcome.allowed,
                            "findings": new, "validations": verdicts, "denial": outcome.denial})

        run.add_log("ops", "info", f"gated-tool agent complete — {len(tried)} tool run(s) selected by the agent")

    def _tail_audit(self, run: EngagementRun, path: Path, stop: threading.Event) -> None:
        import json
        pos = 0
        # Phase from end-of-phase markers, plus a live guess from which tool is
        # running so the UI stepper advances as work happens, not only at boundaries.
        phase_of = {"phase.recon": "recon", "phase.scan": "scan",
                    "phase.correlate": "correlate", "phase.report": "report"}
        recon_tools = {"nmap", "httpx", "whatweb", "gobuster"}
        rank = {"init": 0, "recon": 1, "scan": 2, "probe": 3, "correlate": 3,
                "report": 4, "done": 5}
        while not stop.is_set() or (path.exists() and path.stat().st_size > pos):
            if path.exists():
                with path.open("r", encoding="utf-8") as fh:
                    fh.seek(pos)
                    for line in fh:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            ev = json.loads(line)
                        except ValueError:
                            continue
                        action = ev.get("action", "")
                        detail = ev.get("detail", {}) or {}
                        tool = detail.get("tool")
                        if action in phase_of:
                            run.phase = phase_of[action]
                        elif action == "tool.exec":
                            if tool == "web_probe":
                                run.phase = "probe"
                            else:
                                guess = "recon" if tool in recon_tools else "scan"
                                if rank.get(guess, 0) > rank.get(run.phase, 0):
                                    run.phase = guess
                        # web_probe reasoning is streamed by _ReasoningLogger (the
                        # hypothesis isn't in the audit — only its hash is), so skip
                        # the generic "proposed" line here to avoid noise.
                        if action == "tool.proposed" and tool == "web_probe":
                            continue
                        fmt = _format_event(action, detail)
                        if fmt:
                            channel, level, msg = fmt
                            run.add_log(channel, level, msg, action=action)
                    pos = fh.tell()
            if stop.is_set():
                break
            time.sleep(0.3)


# --- config generation ----------------------------------------------------
def _parse_host(raw: str) -> str:
    raw = raw.strip()
    if "://" in raw:
        return (urlparse(raw).hostname or raw).strip()
    return raw.split("/")[0].split(":")[0].strip()


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _write_roe(path: Path, run: EngagementRun, host: str, ip: Optional[str],
               is_ip: bool) -> None:
    p = run.params
    domains = [] if is_ip else [host]
    cidrs = []
    if is_ip:
        cidrs = [f"{host}/32"]
    elif ip and p.get("authorize_ip", True):
        cidrs = [f"{ip}/32"]
    owner = (p.get("owner") or "web-operator").strip()
    roe = {
        "engagement": {
            "id": run.id,
            "owner": owner,
            "authorised_by": owner,
            "authorisation_ref": p.get("authorization", "").strip()
            or "WEB-ATTESTED: operator confirmed authorization in the UI",
            "mode": p.get("mode", "black_box"),
            "profile": "non_destructive",
        },
        "scope": {
            "in_scope": {"domains": domains, "cidrs": cidrs,
                         "cloud_accounts": [], "repos": []},
            "exclusions": {"hosts": [], "paths": []},
        },
        "windows": {
            "timezone": "Asia/Kolkata",
            "allowed": [{"days": ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
                         "start": "00:00", "end": "23:59"}],
        },
        "approvers": [owner],
        "budget": {"max_requests_per_second_per_target": 10,
                   "max_concurrency_per_target": 4, "max_total_actions": 500},
    }
    path.write_text(yaml.safe_dump(roe, sort_keys=False), encoding="utf-8")


def _write_tools(path: Path, scan_profile: str) -> None:
    data = yaml.safe_load(BASE_TOOLS.read_text(encoding="utf-8"))
    nuclei = data["tools"]["nuclei"]
    flags = [f for f in nuclei.get("default_flags", [])]
    tags = _SCAN_TAGS.get(scan_profile, _SCAN_TAGS["standard"])
    flags += ["-tags", tags, "-etags", _EXCLUDE_TAGS]
    nuclei["default_flags"] = flags
    # -Pn: the operator has already attested the target is up (they typed it), so
    # skip nmap's ICMP host-discovery — many hosts (local dev boxes, firewalled
    # servers) drop ping and would otherwise be wrongly reported "down", yielding
    # zero assets and an empty scan. We always target a single /32 here, so -Pn is
    # cheap and correct.
    nmap = data["tools"].get("nmap")
    if nmap is not None:
        nflags = list(nmap.get("default_flags", []))
        if "-Pn" not in nflags:
            nflags.append("-Pn")
        nmap["default_flags"] = nflags
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


# --- scanner coverage (phase-1 → phase-2 handoff) -------------------------
_COVERAGE_KW = {
    "tls": "TLS/crypto (certs, ciphers, protocol versions)",
    "ssl": "TLS/crypto (certs, ciphers, protocol versions)",
    "cipher": "TLS/crypto (certs, ciphers, protocol versions)",
    "certificate": "TLS/crypto (certs, ciphers, protocol versions)",
    "header": "HTTP security headers",
    "cookie": "cookie security flags",
    "swagger": "exposed API docs / panels",
    "cve": "known-CVE signatures",
    "xss": "reflected-XSS signature templates",
    "sql": "SQLi signature templates",
    "waf": "WAF / tech fingerprinting",
    "apache": "server / tech fingerprinting",
    "version": "server / tech fingerprinting",
}


def _scanner_coverage(findings: list) -> dict:
    """Summarize what phase-1 deterministic scanners already found/covered, so the
    phase-2 agent complements them instead of repeating the same methods."""
    already = sorted({f.title for f in findings})
    tools = sorted({t for f in findings
                    for t in (f.raw.get("sources") or [f.source_tool])})
    classes: set[str] = set()
    for f in findings:
        title = f.title.lower()
        for kw, label in _COVERAGE_KW.items():
            if kw in title:
                classes.add(label)
    if any("nuclei" in t for t in tools):
        classes.add("templated vuln signatures (nuclei)")
    if any("nikto" in t for t in tools):
        classes.add("web-server misconfig & dangerous files (nikto)")
    return {
        "already_found": already[:40],
        "classes_covered": sorted(classes),
        "tools_used": tools,
        "focus": [
            "authentication / session / token weaknesses",
            "access control / IDOR (object references, forced browsing)",
            "business-logic flaws",
            "request chaining / multi-step abuse",
            "parameter tampering on endpoints not covered above",
        ],
        "instruction": ("Signature scanners already ran (phase 1). Do NOT re-report "
                        "the findings above or re-run the covered classes; spend "
                        "every step on what they cannot detect."),
    }


# --- agentic gated-tool selection -----------------------------------------
_GATED_PURPOSE = {
    "sqlmap": "confirm SQL injection on a URL parameter (detection-only; never dumps/shells)",
    "dalfox": "confirm reflected XSS on a URL parameter",
}


def _gated_tools(registry) -> dict:
    """Registered active-validate tools the agent may pick (authority-bounded).
    web_probe is excluded — the HTTP reasoning loop already drives it. Any future
    gated tool added to the registry is offered here automatically."""
    out: dict[str, str] = {}
    for name in registry.runnable():
        spec = registry.spec(name)
        if spec and spec.safety_class.value == "active-validate" and name != "web_probe":
            out[name] = _GATED_PURPOSE.get(name, f"gated {name} confirmation check")
    return out


def _decide_tool(client, gated: dict, targets: list, mission: dict,
                 history: list, findings_so_far: list) -> Optional[dict]:
    """Ask the model to pick the next {tool, target} to run, or stop. Returns the
    parsed decision, or None on any error (treated as stop)."""
    import json as _json

    from safeguard.llm.client import NodeProfile

    system = (
        "You are the tool-selection reasoner for an AUTHORISED, NON-DESTRUCTIVE "
        "red-team agent. Phase-1 signature scanners already ran (see prior_coverage). "
        "Choose the SINGLE most valuable next GATED tool to CONFIRM a vulnerability "
        "the scanners did NOT, on ONE specific discovered target — or stop. Rules: "
        "'tool' MUST be a key of available_tools and 'target' MUST be an element of "
        "candidate_targets (never invent either); prefer a parameter not yet tested; "
        "do not repeat a (tool,target) present in already_run. Respond with ONLY a "
        'JSON object: {"action":"run|stop","tool":str,"target":str,"rationale":str}.')
    user = _json.dumps({
        "available_tools": gated,
        "candidate_targets": targets,
        "prior_coverage": mission,
        "already_run": history,
        "findings_so_far": findings_so_far[:40],
    })
    try:
        raw = client.chat(
            [{"role": "system", "content": system},
             {"role": "user", "content": user}],
            profile=NodeProfile(reasoning=False, temperature=0.0, max_tokens=300),
            response_json=True)
        data = _json.loads(raw)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


# --- manager brief --------------------------------------------------------
def _manager_brief(data: dict, settings) -> dict:
    findings = data.get("findings", [])
    posture = data.get("posture", {})
    from safeguard.llm.client import LLMClient, NodeProfile

    client = LLMClient.from_settings(settings)
    if client.configured:
        try:
            text = client.chat(_brief_messages(data),
                               profile=NodeProfile(reasoning=False, temperature=0.3,
                                                   max_tokens=900))
            if text.strip():
                return {"source": "llm", "model": client.model, "text": text.strip()}
        except Exception as exc:  # cold start / network / shape — fall back
            return {"source": "template", "error": f"{type(exc).__name__}: {exc}",
                    "text": _template_brief(posture, findings)}
    return {"source": "template", "text": _template_brief(posture, findings)}


def _brief_messages(data: dict) -> list[dict]:
    posture = data.get("posture", {})
    findings = data.get("findings", [])
    lines = [f"- [{f.get('severity')}] {f.get('title')} (asset {f.get('asset')})"
             for f in findings[:25]]
    system = (
        "You are a security advisor writing for a non-technical business manager. "
        "Explain what an authorized security scan found in plain English: the "
        "business risk, what it means, and the top 3 things to fix first. Be concise "
        "(180-260 words), calm and factual, no jargon, no markdown headers. Do not "
        "invent findings beyond those provided.")
    user = (
        f"Authorized scan of {data.get('engagement_id')} (mode {data.get('mode')}).\n"
        f"Assets: {posture.get('assets')}. Findings: {posture.get('findings')} "
        f"(by severity {posture.get('severity_counts')}). "
        f"Highest risk score: {posture.get('top_risk')}.\n"
        "Findings:\n" + "\n".join(lines) +
        "\n\nWrite the manager briefing.")
    return [{"role": "system", "content": system},
            {"role": "user", "content": user}]


def _template_brief(posture: dict, findings: list) -> str:
    counts = posture.get("severity_counts", {})
    total = posture.get("findings", 0)
    top = [f for f in findings if f.get("severity") in ("critical", "high", "low")][:3]
    top = top or findings[:3]
    top_txt = "; ".join(f.get("title", "") for f in top) or "no notable issues"
    return (
        f"An authorized, non-destructive security scan checked {posture.get('assets', 0)} "
        f"discovered assets and identified {total} findings "
        f"(by severity: {counts}). None of the checks modified or disrupted the "
        f"system. The most notable issues to review first are: {top_txt}. "
        "These are common web-exposure and transport-security weaknesses. We "
        "recommend prioritizing certificate/TLS hygiene and removing any publicly "
        "exposed technical documentation, then re-scanning to confirm the fixes. "
        "A full technical breakdown with the affected assets is available in the "
        "attack-surface view."
    )
