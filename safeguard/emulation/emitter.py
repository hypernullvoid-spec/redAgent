"""Signal emitters — the (safe by default) seam that generates emulation telemetry.

An emitter is what actually produces the *detectable signal* for a technique on an
authorized host or against an in-scope service. It is deliberately a narrow,
injectable seam so that:

* the default build ships :class:`NullEmitter`, which emits **nothing** and simply
  records the emulation intent (so an unconfigured engagement is honest: the
  Oracle reports MISSED because no signal was generated, never a fake DETECTED), and
* a deployment can inject a real emitter that runs *benign, non-destructive atomic
  tests* (an SSH auth-failure burst against an authorized host, a canary-token
  egress, an inert cron-entry create/revert) to exercise the Blue Team stack —
  bounded by the same ROE the rest of the system enforces.

No emitter in this module performs a destructive act, carries a payload, or
extracts data. The :class:`ProfileGuard` still sits over any command an emitter
would run, so the non-destructive profile cannot be bypassed here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from safeguard.emulation.catalog import EmulationTechnique


@dataclass(frozen=True)
class EmissionRecord:
    """The outcome of asking an emitter to generate a technique's signal."""

    technique_id: str
    target: str
    emitted: bool               # did a real detectable signal actually go out?
    emitter: str                # name of the emitter used
    non_destructive: bool = True  # always True; enforced by construction + ProfileGuard
    detail: dict = field(default_factory=dict)


@runtime_checkable
class SignalEmitter(Protocol):
    """Generates the non-destructive telemetry signal for one technique/target."""

    name: str

    def emit(self, technique: "EmulationTechnique", target: str) -> EmissionRecord:
        ...


class NullEmitter:
    """Default emitter: records intent, emits no signal. Safe and offline.

    With this emitter the Oracle honestly reports MISSED (nothing was generated to
    detect). It exists so an engagement can enumerate technique coverage, ATT&CK
    mapping, and the *expected* detection posture without touching any host — and
    so tests are deterministic.
    """

    name = "null"

    def emit(self, technique: "EmulationTechnique", target: str) -> EmissionRecord:
        return EmissionRecord(
            technique_id=technique.id,
            target=target,
            emitted=False,
            emitter=self.name,
            non_destructive=True,
            detail={"note": "no signal emitted (NullEmitter); "
                            "wire a real emitter for an authorized host to test detection"},
        )
