"""Minimal CLI.

    safeguard run  --roe config/roe.yaml --phase recon [--plan ...] [--dry-run]
    safeguard scope-check --roe config/roe.yaml <target> [--path /p]
    safeguard audit-verify --roe config/roe.yaml

The ``run`` command drives the recon plan (nmap -> httpx -> whatweb by default)
through the full safety pipeline against every in-scope target and consolidates
the results into a deduplicated asset inventory.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from safeguard.engagement import Engagement

_DEFAULT_TOOLS = "tools.yaml"
_DEFAULT_SETTINGS = "settings.example.yaml"


def _load_dotenv(path: str | Path = ".env") -> None:
    """Load KEY=VALUE lines from a .env file into os.environ (stdlib only).

    Secrets stay out of config/YAML and out of the shell history. Existing
    environment variables win, so an explicit `export`/`$env:` still overrides
    the file. Missing file is a no-op.
    """
    p = Path(path)
    if not p.is_file():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


def _resolve(path: str) -> str:
    return str(Path(path))


def _run_scan(eng, targets, args) -> int:
    from safeguard.scan.flow import DEFAULT_PLAN, ScanFlow

    plan = args.plan.split(",") if args.plan else DEFAULT_PLAN
    report = ScanFlow(eng.pipeline, eng.registry).run(targets, plan=plan)

    for step in report.steps:
        tag = step.status if step.allowed else "DENIED"
        extra = f" - {step.denial}" if step.denial else (
            f" (error: {step.error})" if step.error else "")
        print(f"[{tag}] {step.tool} {step.target}: {step.findings} findings{extra}")

    ledger = report.ledger
    print(f"\nfindings: {len(ledger)} unique  severity={ledger.by_severity()}")
    for f in ledger.findings():
        sources = ",".join(f.raw.get("sources", []))
        cves = f" {f.cve_ids}" if f.cve_ids else ""
        print(f"  - [{f.severity.value}] {f.title}  ({f.asset_ref}) "
              f"via {sources}{cves}")

    print(f"\nsteps: {report.allowed_steps} run / {report.denied_steps} denied")
    print(f"audit head: {eng.audit.head[:16]}...  "
          f"events: {len(eng.audit.events())}  intact: {eng.audit.verify()}")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    eng = Engagement.build(
        roe_path=_resolve(args.roe),
        tools_path=_resolve(args.tools),
        settings_path=_resolve(args.settings),
        runs_dir=args.runs_dir,
        dry_run=args.dry_run,
    )
    print(f"engagement: {eng.roe.engagement_id}  mode={eng.roe.mode.value}  "
          f"profile={eng.roe.profile}")
    print(f"runnable adapters: {', '.join(eng.registry.runnable()) or '(none)'}")

    if args.phase not in ("recon", "scan"):
        print(f"phase '{args.phase}' not implemented yet (recon | scan).",
              file=sys.stderr)
        return 2

    targets = list(eng.roe.scope.domains) + list(eng.roe.scope.cidrs)
    if not targets:
        print("no in-scope targets in ROE", file=sys.stderr)
        return 1

    if args.phase == "scan":
        return _run_scan(eng, targets, args)

    from safeguard.recon.flow import DEFAULT_PLAN, ReconFlow

    plan = args.plan.split(",") if args.plan else DEFAULT_PLAN
    params = {}
    if args.wordlist:
        params["gobuster"] = {"wordlist": args.wordlist}

    flow = ReconFlow(eng.pipeline, eng.registry)
    report = flow.run(targets, plan=plan, params=params)

    for step in report.steps:
        tag = step.status if step.allowed else "DENIED"
        extra = ""
        if step.denial:
            extra = f" - {step.denial}"
        elif step.error:
            extra = f" (error: {step.error})"
        print(f"[{tag}] {step.tool} {step.target}: {step.assets} assets{extra}")

    inv = report.inventory
    print(f"\ninventory: {len(inv)} unique assets across {len(inv.hosts())} hosts")
    for a in inv.assets():
        loc = f":{a.port}" if a.port else ""
        svc = f" {a.service}" if a.service else ""
        print(f"  - [{a.asset_type.value}] {a.address}{loc}{svc}")

    print(f"\nsteps: {report.allowed_steps} run / {report.denied_steps} denied")
    print(f"audit head: {eng.audit.head[:16]}...  "
          f"events: {len(eng.audit.events())}  intact: {eng.audit.verify()}")
    return 0


def _cmd_engage(args: argparse.Namespace) -> int:
    """Planner-driven engagement: recon -> scan -> (gated validate) -> report."""
    from safeguard.oracle.factory import build_oracle_from_settings
    from safeguard.orchestrator import Orchestrator
    from safeguard.safety.approvals import ApprovalDecision
    from safeguard.store import build_checkpointer

    eng = Engagement.build(
        roe_path=_resolve(args.roe), tools_path=_resolve(args.tools),
        settings_path=_resolve(args.settings), runs_dir=args.runs_dir,
        dry_run=args.dry_run)
    # Real Detection Oracle when a defensive stack is configured, else None
    # (engagement runs unchanged — detections simply report as gaps).
    oracle = build_oracle_from_settings(eng.settings)
    if oracle is not None:
        backend = oracle.connectors[0].backend
        sources = ", ".join(getattr(backend, "configured_sources", []))
        print(f"detection oracle: live ({sources})")

    # Planner: deterministic RulePlanner by default; the sovereign LLM planner
    # when requested and an endpoint is configured (it validates every proposal
    # in code and falls back to the RulePlanner on any error).
    planner = None
    if getattr(args, "planner", "rule") == "llm":
        from safeguard.llm.client import LLMClient
        from safeguard.llm.planner import LLMPlanner, RulePlanner
        client = LLMClient.from_settings(eng.settings)
        if not client.configured:
            print("LLM planner requested but SAFEGUARD_LLM_BASE_URL is unset; "
                  "using the rule planner.", file=sys.stderr)
        else:
            planner = LLMPlanner(client, eng.registry,
                                 fallback=RulePlanner(eng.registry))
            print(f"planner: LLM ({eng.settings.llm_model})")

    cp_path = Path(args.runs_dir) / eng.roe.engagement_id / "checkpoints.db"
    checkpointer = build_checkpointer(eng.settings, sqlite_path=cp_path)
    orch = Orchestrator.build(eng, checkpointer=checkpointer,
                              oracle=oracle, planner=planner)

    result = orch.run()
    print(f"engagement: {eng.roe.engagement_id}")
    for h in result.state.plan_history:
        print(f"  plan -> {h['action']}: {h['rationale']}")

    if result.status == "interrupted":
        pa = result.state.pending_approval
        print(f"\n[PARKED] for approval: {pa['tool']} on {pa['target']} "
              f"({pa['technique']})")
        print(f"   request_id={pa['request_id']}")
        if args.approve:
            orch.approve(pa["request_id"], approver=args.approve,
                         decision=ApprovalDecision.APPROVED)
            print(f"   approved by {args.approve}; resuming...\n")
            result = orch.resume()
        else:
            print("   re-run with --approve <named-approver> to sign off and resume.")
            return 0

    rep = result.state.report or {}
    print(f"\nreport: {rep.get('assets', 0)} assets, {rep.get('findings', 0)} findings, "
          f"severity={rep.get('severity_counts', {})}")
    cov = rep.get("detection_coverage", {})
    print(f"detection coverage: {cov.get('coverage_pct', 0)}%  "
          f"gaps: {len(cov.get('gaps', []))}")
    print(f"validations: {len(result.state.validations)}")

    if result.status == "complete":
        from safeguard.continuous.baseline import BaselineStore
        from safeguard.continuous.runner import ContinuousRunner
        from safeguard.integration.act import ActIntegration
        from safeguard.integration.detect import DetectIntegration
        from safeguard.reporting.report import Reporter

        bundle = Reporter().build(result.state)
        eng_dir = Path(args.runs_dir) / eng.roe.engagement_id
        paths = bundle.write(eng_dir / "report")
        print("\nreport bundle:")
        for name in sorted(paths):
            print(f"  {paths[name]}")

        # Continuous mode: baseline diff (regressions vs the prior run).
        cycle = ContinuousRunner(BaselineStore(args.runs_dir)).record(
            eng.roe.engagement_id, bundle.data)
        reg = cycle.regression
        if reg.has_baseline:
            print(f"\ncontinuous: cycle {cycle.cycle_index}, "
                  f"coverage delta {reg.coverage_delta:+}%  "
                  f"regressions={len(reg.regressions)} new_gaps={len(reg.new_gaps)}")
            for r in reg.regressions:
                print(f"  REGRESSION {r['key']}: {r['was']} -> {r['now']}")
        else:
            print(f"\ncontinuous: baseline established (cycle {cycle.cycle_index})")

        # Detect/Act handoff.
        outbox = eng_dir / "handoff"
        DetectIntegration().push(bundle.data, outbox)
        ActIntegration().push(bundle.data, outbox)
        print(f"handoff written: {outbox}")

    print(f"audit head: {eng.audit.head[:16]}...  intact: {eng.audit.verify()}")
    return 0


def _cmd_emulate(args: argparse.Namespace) -> int:
    """Non-destructive adversary emulation: run ATT&CK-mapped TTPs through the
    safety gates + Detection Oracle, then report coverage / MTTD / rule-validation.

        safeguard emulate --roe roe.yaml [--techniques reverse_shell,ssh_bruteforce]
                          [--approve <named-approver>] [--list]
    """
    from safeguard.emulation import EmulationEngine, select
    from safeguard.emulation.report import write_reports
    from safeguard.oracle.factory import build_oracle_from_settings

    if getattr(args, "list", False):
        from safeguard.emulation import CATALOG
        print("Adversary-emulation techniques (all non-destructive, gated):\n")
        for t in CATALOG:
            gate = "approval" if t.requires_approval else t.safety_class
            print(f"  {t.id:<22} {t.attack_id:<12} {t.tactic:<22} [{gate}]")
        return 0

    if not args.roe:
        print("emulate: --roe is required (or use --list)", file=sys.stderr)
        return 2

    eng = Engagement.build(
        roe_path=_resolve(args.roe), tools_path=_resolve(args.tools),
        settings_path=_resolve(args.settings), runs_dir=args.runs_dir)

    try:
        techniques = select(args.techniques.split(",") if args.techniques else None)
    except KeyError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    oracle = build_oracle_from_settings(eng.settings)
    if oracle is not None:
        backend = oracle.connectors[0].backend
        sources = ", ".join(getattr(backend, "configured_sources", []))
        print(f"detection oracle: live ({sources})")
    else:
        print("detection oracle: none configured — verdicts report as MISSED "
              "(honest; wire detection_oracle.* to validate detection)")

    engine = EmulationEngine(
        engagement_id=eng.roe.engagement_id,
        scope_guard=eng.pipeline.scope, audit=eng.audit,
        now_fn=eng.pipeline._now, kill_switch=eng.kill_switch,
        approvals=eng.approvals, oracle=oracle)

    targets = list(eng.roe.scope.domains) + list(eng.roe.scope.cidrs)
    report = engine.run(techniques, targets, approver=args.approve)

    cov = report.coverage
    print(f"\nemulated {cov.total} actions across {len(techniques)} techniques")
    print(f"coverage: {cov.coverage_pct()}%  MTTD: {cov.mean_ttd()} s  "
          f"verdicts: {cov.by_verdict()}")
    denied = [o for o in report.outcomes if not o.allowed]
    if denied:
        print(f"denied by safety layer: {len(denied)} "
              f"(e.g. {denied[0].technique_id}: {denied[0].denial})")
        if not args.approve:
            print("  pass --approve <named-approver> to authorise gated techniques.")

    out_dir = Path(args.runs_dir) / eng.roe.engagement_id / "emulation"
    paths = write_reports(report, out_dir)
    print("\nemulation reports:")
    for name in sorted(paths):
        print(f"  {paths[name]}")
    print(f"\naudit head: {eng.audit.head[:16]}...  intact: {eng.audit.verify()}")
    return 0


def _cmd_intel_sync(args: argparse.Namespace) -> int:
    """Populate the local CVE/EPSS/ATT&CK mirror (out-of-band, not runtime).

        safeguard intel-sync --db config/intel/nvd.db [--nvd] [--epss] [--attack]
                             [--days N] [--max-pages N]
    """
    from safeguard.intel.nvd import SqliteNVDMirror
    from safeguard.intel.sync import AttackSync, EpssSync, NvdSync

    do_all = not (args.nvd or args.epss or args.attack)
    mirror = SqliteNVDMirror(args.db)

    if args.nvd or do_all:
        last = None
        if args.days is not None:
            from datetime import datetime, timedelta, timezone
            since = datetime.now(timezone.utc) - timedelta(days=args.days)
            last = since.strftime("%Y-%m-%dT%H:%M:%S.000")
        print(f"[nvd] syncing (db={args.db}, incremental={bool(last)}, "
              f"max_pages={args.max_pages})...")
        res = NvdSync(mirror).sync(last_mod_start=last, max_pages=args.max_pages)
        print(f"[nvd] upserted {res.upserted} CVEs over {res.pages} pages; "
              f"mirror now holds {len(mirror)}")
    if args.epss or do_all:
        print("[epss] syncing exploit-likelihood scores...")
        res = EpssSync(mirror).sync()
        print(f"[epss] annotated {res.upserted} CVEs with EPSS")
    if args.attack or do_all:
        print("[attack] syncing MITRE ATT&CK technique catalog...")
        res = AttackSync().sync()
        print(f"[attack] wrote {res.upserted} techniques to the catalog")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    """Run the HTTP control plane (authenticated, RBAC-gated)."""
    from safeguard.api.auth import build_access_control
    from safeguard.api.control_plane import ControlPlane
    from safeguard.api.http import create_app
    from safeguard.config.loader import load_settings
    from safeguard.observability.logging import configure as configure_logging
    from safeguard.oracle.factory import build_oracle_from_settings
    from safeguard.orchestrator import Orchestrator
    from safeguard.secrets import bootstrap_secrets
    from safeguard.store import build_checkpointer

    configure_logging()
    # Populate the environment from Vault (if configured) BEFORE anything reads a
    # *_env value (operator tokens, DB DSN, connector creds). No-op for env mode.
    injected = bootstrap_secrets(load_settings(_resolve(args.settings)))
    if injected:
        print(f"secrets: injected {injected} value(s) from Vault")
    eng = Engagement.build(
        roe_path=_resolve(args.roe), tools_path=_resolve(args.tools),
        settings_path=_resolve(args.settings), runs_dir=args.runs_dir)
    operators = eng.settings.raw.get("operators", {}) or {}
    if not operators:
        print("no 'operators' configured in settings; refusing to serve an "
              "unauthenticated control plane", file=sys.stderr)
        return 2
    authenticator, rbac = build_access_control(operators)
    oracle = build_oracle_from_settings(eng.settings)
    cp_path = Path(args.runs_dir) / eng.roe.engagement_id / "checkpoints.db"
    checkpointer = build_checkpointer(eng.settings, sqlite_path=cp_path)
    orch = Orchestrator.build(eng, checkpointer=checkpointer, oracle=oracle)
    # Share the engagement's metrics registry so /metrics reflects tool activity.
    app = create_app(ControlPlane(orch, rbac, metrics=eng.metrics), authenticator)
    try:
        import uvicorn
    except ModuleNotFoundError:
        print("uvicorn not installed; run: pip install '.[api]'", file=sys.stderr)
        return 2
    print(f"control plane: http://{args.host}:{args.port}  "
          f"(operators: {', '.join(sorted(operators))})")
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def _cmd_scope_check(args: argparse.Namespace) -> int:
    from safeguard.config.loader import load_roe
    from safeguard.safety.scope_guard import ScopeGuard, Target
    from safeguard.safety.exceptions import SafetyViolation

    roe = load_roe(_resolve(args.roe))
    guard = ScopeGuard(roe)
    target = Target(raw=args.target, path=args.path)
    try:
        guard.check_target(target)
        print(f"IN SCOPE: {args.target}")
        return 0
    except SafetyViolation as sv:
        print(f"OUT OF SCOPE: {args.target} - {sv}")
        return 1


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    from safeguard.config.loader import load_roe
    from safeguard.safety.audit import AuditEvent, GENESIS_HASH

    roe = load_roe(_resolve(args.roe))
    log_path = Path(args.runs_dir) / roe.engagement_id / "audit.log.jsonl"
    if not log_path.is_file():
        print(f"no audit log at {log_path}", file=sys.stderr)
        return 1
    prev = GENESIS_HASH
    ok = True
    count = 0
    with log_path.open(encoding="utf-8") as fh:
        for i, line in enumerate(fh):
            rec = json.loads(line)
            ev = AuditEvent(**rec)
            if ev.seq != i or ev.prev_hash != prev or ev.compute_hash() != ev.hash:
                ok = False
                break
            prev = ev.hash
            count += 1
    print(f"audit chain: {'INTACT' if ok else 'BROKEN'} ({count} events)")
    return 0 if ok else 1


def _cmd_audit_show(args: argparse.Namespace) -> int:
    """Render the full activity log: every action the agent took, what it ran,
    what it found, and what the safety layer denied."""
    from safeguard.config.loader import load_roe

    roe = load_roe(_resolve(args.roe))
    eng_dir = Path(args.runs_dir) / roe.engagement_id
    log_path = eng_dir / "audit.log.jsonl"
    if not log_path.is_file():
        print(f"no audit log at {log_path}", file=sys.stderr)
        return 1

    counts: dict[str, int] = {}
    findings_seen = 0
    denials = 0
    print(f"# activity log — {roe.engagement_id}\n")
    with log_path.open(encoding="utf-8") as fh:
        for line in fh:
            ev = json.loads(line)
            action = ev.get("action", "")
            if args.filter and args.filter not in action:
                continue
            counts[action] = counts.get(action, 0) + 1
            d = ev.get("detail", {}) or {}
            ts = ev.get("ts", "")[11:19]  # HH:MM:SS
            seq = ev.get("seq")
            actor = ev.get("actor", "")
            extra = ""
            if action == "tool.exec":
                extra = " $ " + " ".join(d.get("command", [])[:12])
            elif action == "tool.result":
                extra = (f" -> {d.get('status')} "
                         f"(assets={d.get('assets', 0)} findings={d.get('findings', 0)})")
                findings_seen += int(d.get("findings", 0) or 0)
            elif action == "tool.denied":
                extra = f" -> DENIED [{d.get('reason')}] {d.get('message', '')}"
                denials += 1
            elif action == "plan.decision":
                extra = f" -> {d.get('action')} ({d.get('rationale', '')[:60]})"
            elif action.startswith("phase."):
                extra = " " + json.dumps({k: v for k, v in d.items()
                                          if k in ("assets", "findings", "allowed",
                                                   "denied", "attack_paths",
                                                   "coverage_pct")})
            elif action == "oracle.observed":
                extra = f" (detections={d.get('detections')})"
            print(f"[{seq:>3}] {ts} {actor:<12} {action}{extra}")

    print("\n# summary")
    for a in sorted(counts):
        print(f"  {a:<22} x{counts[a]}")
    print(f"\n  tool findings recorded: {findings_seen}   denials: {denials}")

    # If a report bundle exists, surface the consolidated findings too.
    report_json = eng_dir / "report" / "report.json"
    if report_json.is_file():
        data = json.loads(report_json.read_text())
        fs = data.get("findings", [])
        print(f"\n# vulnerabilities (from report): {len(fs)}  "
              f"severity={data.get('severity_counts', {})}")
        for f in fs:
            print(f"  [{f.get('severity', '?'):>8}] {f.get('title')}  "
                  f"({f.get('asset_ref', '')})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="safeguard",
                                description="RedBlueAI Safeguard (Phase 1)")
    sub = p.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--roe", required=True, help="path to roe.yaml")
    common.add_argument("--tools", default=_DEFAULT_TOOLS)
    common.add_argument("--settings", default=_DEFAULT_SETTINGS)
    common.add_argument("--runs-dir", default="runs")

    r = sub.add_parser("run", parents=[common], help="run an engagement phase")
    r.add_argument("--phase", default="recon")
    r.add_argument("--plan", default=None,
                   help="comma-separated recon plan, e.g. nmap,httpx,whatweb,gobuster")
    r.add_argument("--wordlist", default=None,
                   help="wordlist path for gobuster content discovery")
    r.add_argument("--dry-run", action="store_true",
                   help="build/validate/gate everything but don't execute tools")
    r.set_defaults(func=_cmd_run)

    e = sub.add_parser("engage", parents=[common],
                       help="run a planner-driven engagement (recon->scan->report)")
    e.add_argument("--dry-run", action="store_true")
    e.add_argument("--planner", choices=["rule", "llm"], default="rule",
                   help="planner to drive the engagement (llm needs "
                        "SAFEGUARD_LLM_BASE_URL; falls back to rule on error)")
    e.add_argument("--approve", default=None,
                   help="named approver to auto-sign-off a parked active step")
    e.set_defaults(func=_cmd_engage)

    em = sub.add_parser("emulate",
                        help="non-destructive adversary emulation + detection "
                             "validation (ATT&CK coverage, MTTD)")
    em.add_argument("--roe", default=None,
                    help="path to roe.yaml (required unless --list)")
    em.add_argument("--tools", default=_DEFAULT_TOOLS)
    em.add_argument("--settings", default=_DEFAULT_SETTINGS)
    em.add_argument("--runs-dir", default="runs")
    em.add_argument("--techniques", default=None,
                    help="comma-separated technique ids (default: all). "
                         "See --list for the catalogue.")
    em.add_argument("--approve", default=None,
                    help="named ROE approver authorising the gated (active-validate) "
                         "techniques in this batch")
    em.add_argument("--list", action="store_true",
                    help="list the emulation technique catalogue and exit")
    em.set_defaults(func=_cmd_emulate)

    isync = sub.add_parser("intel-sync",
                           help="populate the local CVE/EPSS/ATT&CK mirror")
    isync.add_argument("--db", default="config/intel/nvd.db",
                       help="path to the SQLite mirror to write")
    isync.add_argument("--nvd", action="store_true", help="sync NVD CVE feed")
    isync.add_argument("--epss", action="store_true", help="sync EPSS scores")
    isync.add_argument("--attack", action="store_true",
                       help="sync MITRE ATT&CK STIX catalog")
    isync.add_argument("--days", type=int, default=None,
                       help="incremental: only CVEs modified in the last N days")
    isync.add_argument("--max-pages", type=int, default=None,
                       help="cap NVD pages (for smoke runs)")
    isync.set_defaults(func=_cmd_intel_sync)

    srv = sub.add_parser("serve", parents=[common],
                         help="run the authenticated HTTP control plane")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8080)
    srv.set_defaults(func=_cmd_serve)

    s = sub.add_parser("scope-check", parents=[common],
                       help="check a single target against the ROE")
    s.add_argument("target")
    s.add_argument("--path", default=None)
    s.set_defaults(func=_cmd_scope_check)

    a = sub.add_parser("audit-verify", parents=[common],
                       help="verify the audit hash-chain on disk")
    a.set_defaults(func=_cmd_audit_verify)

    ash = sub.add_parser("audit-show", parents=[common],
                         help="render the full activity log (actions + findings)")
    ash.add_argument("--filter", default=None,
                     help="only show events whose action contains this substring")
    ash.set_defaults(func=_cmd_audit_show)
    return p


def main(argv: list[str] | None = None) -> int:
    _load_dotenv()
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
