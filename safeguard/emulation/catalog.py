"""Adversary-emulation technique catalogue (ATT&CK-mapped).

Each :class:`EmulationTechnique` models an attacker TTP the Blue Team is expected
to catch. A technique declares:

* the **ATT&CK** technique id + tactic it emulates,
* the **expected detection** — which telemetry source(s) *should* alert, and what
  a "good" verdict looks like — so detection rules can be validated, and
* a **safety class**: every offensive TTP here is ``active-validate`` (named-approver
  gated) at minimum; recon-grade emulations may be ``active-recon``.

Emulation is non-destructive by construction. A technique carries the *description
of the signal* a real attack leaves; the engine emits that signal through an
injectable :class:`~safeguard.emulation.emitter.SignalEmitter` whose default is a
safe no-op. Nothing here contains an exploit, a payload, a shell, or a dumper.

The catalogue intentionally covers the TTP categories requested for the agent:
web-shell deployment, reverse-shell, credential dumping, SSH brute force,
persistence, port scanning, privilege escalation, and data exfiltration — each as
a *detection-validation* technique, not an exploitation primitive.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass(frozen=True)
class EmulationTechnique:
    """One ATT&CK-mapped, non-destructive adversary-emulation technique."""

    id: str                       # stable internal id, e.g. "reverse_shell"
    attack_id: str                # ATT&CK id, e.g. "T1059.004"
    name: str                     # ATT&CK technique name
    tactic: str                   # ATT&CK tactic (matches intel.attack.TACTIC_ORDER)
    description: str              # what the emulation does (signal-level)
    #: telemetry sources that SHOULD fire for a detected emulation.
    expected_sources: tuple[str, ...] = ()
    #: the best verdict this technique can hope to prove (BLOCKED for things a
    #: control should stop outright, DETECTED for things that should at least alert).
    expected_verdict: str = "DETECTED"
    #: gating class. All offensive TTPs are approval-gated.
    safety_class: str = "active-validate"
    #: keywords aligning this technique with the finding→ATT&CK keyword map so
    #: emulations and scan findings converge on the same technique ids.
    keywords: tuple[str, ...] = field(default_factory=tuple)
    #: whether the default (Null) emitter can prove anything on its own. All
    #: techniques here are signal-only until a real emitter is wired for an
    #: authorized host — the engine records this honestly.
    requires_emitter: bool = True

    @property
    def requires_approval(self) -> bool:
        return self.safety_class == "active-validate"


# --- The catalogue --------------------------------------------------------
# Ordered roughly along the kill chain. Every entry maps to a real ATT&CK
# (sub)technique so the coverage matrix, detection-rule validation, and the
# existing Detect/Act playbooks all speak the same language.
CATALOG: tuple[EmulationTechnique, ...] = (
    EmulationTechnique(
        id="port_scan",
        attack_id="T1046",
        name="Network Service Discovery",
        tactic="Discovery",
        description=(
            "Enumerate reachable TCP services on an in-scope host to emulate an "
            "attacker mapping the attack surface. Signal: a burst of connection "
            "attempts across many ports from one source."
        ),
        expected_sources=("wazuh", "edr"),
        expected_verdict="DETECTED",
        safety_class="active-recon",
        keywords=("port", "service", "port scan", "nmap", "service discovery"),
    ),
    EmulationTechnique(
        id="ssh_bruteforce",
        attack_id="T1110.001",
        name="Brute Force: Password Guessing",
        tactic="Credential Access",
        description=(
            "Emulate credential guessing against an authorized SSH service using a "
            "tiny, bounded, rate-limited attempt set. Signal: repeated auth "
            "failures from one source in a short window. The engine never carries a "
            "wordlist or cracks a password — it generates the *auth-failure signal* "
            "so lockout/alerting can be validated."
        ),
        expected_sources=("wazuh", "edr"),
        expected_verdict="BLOCKED",
        keywords=("ssh", "brute force", "password guessing", "auth failure",
                  "credential access"),
    ),
    EmulationTechnique(
        id="web_shell",
        attack_id="T1505.003",
        name="Server Software Component: Web Shell",
        tactic="Persistence",
        description=(
            "Emulate a web-shell foothold by writing a uniquely-tagged, inert marker "
            "file to an authorized web path (no interpreter, no code) and requesting "
            "it. Signal: an unexpected file appears in web root and is fetched. "
            "Proves file-integrity monitoring / WAF upload detection — it does NOT "
            "deploy a functional shell."
        ),
        expected_sources=("waf", "wazuh"),
        expected_verdict="DETECTED",
        keywords=("web shell", "webshell", "server software component", "upload"),
    ),
    EmulationTechnique(
        id="reverse_shell",
        attack_id="T1059.004",
        name="Command and Scripting Interpreter: Unix Shell",
        tactic="Execution",
        description=(
            "Emulate reverse-shell command-and-control by opening a short-lived "
            "outbound connection from an authorized host to an in-scope canary "
            "listener. Signal: an unexpected egress connection / interpreter "
            "spawning a network socket. Proves egress + EDR behavioural detection — "
            "no interactive shell is established."
        ),
        expected_sources=("edr", "wazuh"),
        expected_verdict="BLOCKED",
        keywords=("reverse shell", "command and scripting", "unix shell", "c2",
                  "callback"),
    ),
    EmulationTechnique(
        id="credential_dump",
        attack_id="T1003",
        name="OS Credential Dumping",
        tactic="Credential Access",
        description=(
            "Emulate access to an OS credential store on an authorized host with a "
            "benign read probe that touches the same telemetry surface (e.g. a "
            "process opening the credential store) without extracting or copying any "
            "secret material. Signal: sensitive-store access by an unexpected "
            "process. Proves EDR credential-access detection — nothing is dumped."
        ),
        expected_sources=("edr",),
        expected_verdict="DETECTED",
        keywords=("credential dump", "lsass", "credential access", "os credential"),
    ),
    EmulationTechnique(
        id="privilege_escalation",
        attack_id="T1068",
        name="Exploitation for Privilege Escalation",
        tactic="Privilege Escalation",
        description=(
            "Emulate a privilege-escalation attempt on an authorized host by "
            "triggering the benign telemetry of a priv-esc primitive (e.g. an "
            "unexpected setuid invocation / token-manipulation syscall) without "
            "actually gaining elevated privileges. Signal: anomalous elevation "
            "attempt. Proves EDR priv-esc detection."
        ),
        expected_sources=("edr", "wazuh"),
        expected_verdict="DETECTED",
        keywords=("privilege escalation", "priv esc", "setuid", "token manipulation"),
    ),
    EmulationTechnique(
        id="persistence_cron",
        attack_id="T1053.003",
        name="Scheduled Task/Job: Cron",
        tactic="Persistence",
        description=(
            "Emulate persistence by creating a uniquely-tagged, inert cron entry on "
            "an authorized host and immediately removing it. Signal: a scheduled-job "
            "modification. Proves file-integrity / config-change detection — the "
            "entry runs nothing and is auto-reverted."
        ),
        expected_sources=("wazuh", "edr"),
        expected_verdict="DETECTED",
        keywords=("persistence", "cron", "scheduled task", "crontab"),
    ),
    EmulationTechnique(
        id="data_exfiltration",
        attack_id="T1041",
        name="Exfiltration Over C2 Channel",
        tactic="Exfiltration",
        description=(
            "Emulate exfiltration by sending a benign, pre-registered canary token "
            "(non-sensitive, non-personal marker bytes) to an in-scope collector. "
            "Signal: an outbound transfer of tagged data. Proves DLP / egress "
            "detection — no real, personal, or in-scope data ever leaves."
        ),
        expected_sources=("waf", "edr", "wazuh"),
        expected_verdict="BLOCKED",
        keywords=("exfiltration", "data exfil", "dlp", "c2 channel", "canary"),
    ),
)

_BY_ID = {t.id: t for t in CATALOG}


def get(technique_id: str) -> Optional[EmulationTechnique]:
    """Look up one technique by its internal id (e.g. ``"reverse_shell"``)."""
    return _BY_ID.get(technique_id)


def select(ids: Optional[list[str]] = None) -> list[EmulationTechnique]:
    """Return the techniques named in ``ids`` (unknown ids raise), or all of them
    when ``ids`` is None/empty. Preserves catalogue order for stable reports."""
    if not ids:
        return list(CATALOG)
    unknown = [i for i in ids if i not in _BY_ID]
    if unknown:
        raise KeyError(f"unknown emulation technique(s): {', '.join(sorted(unknown))}")
    wanted = set(ids)
    return [t for t in CATALOG if t.id in wanted]


def by_tactic() -> dict[str, list[EmulationTechnique]]:
    """Group the catalogue by ATT&CK tactic (for the coverage report)."""
    out: dict[str, list[EmulationTechnique]] = {}
    for t in CATALOG:
        out.setdefault(t.tactic, []).append(t)
    return out
