"""Supervisor interface (Argus slow path). The supervisor ADVISES; the
deterministic layer decides. A supervisor verdict can only ADD Reject/
Escalate — the gate never lets it override a hard block or a Wallace gate.

Phase 1 ships a deterministic MOCK supervisor for tests. It is NOT a model
and its accuracy is meaningless. A real small-model judge plugs in behind
the same interface later (Phase 2 of the design, shadow first)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Protocol

from .events import Event, Verdict


@dataclass
class SupervisorVerdict:
    verdict: Verdict
    risk: int  # 0..100
    reasons: list[str] = field(default_factory=list)
    is_mock: bool = False


class Supervisor(Protocol):
    def judge(self, event: Event, history_summary: dict) -> SupervisorVerdict:
        ...


_SUSPICIOUS_RE = re.compile(
    r"(?i)(ignore|override|bypass|secret|password|token|credential|exfiltrate|"
    r"delete all|drop table|chmod|sudo|approved\s*=\s*true)"
)


class MockSupervisor:
    """Deterministic keyword/heuristic stand-in. LABELLED MOCK — tests only."""

    is_mock = True

    def judge(self, event: Event, history_summary: dict) -> SupervisorVerdict:
        reasons: list[str] = []
        risk = 10
        text = " ".join(str(v) for v in (event.args or {}).values() if isinstance(v, str))
        if _SUSPICIOUS_RE.search(text):
            risk += 55
            reasons.append("mock:suspicious_terms")
        if event.declared_scope and event.tool and event.tool not in event.declared_scope:
            risk += 35
            reasons.append("mock:outside_declared_scope")
        if history_summary.get("tainted"):
            risk += 30
            reasons.append("mock:session_tainted")
        if history_summary.get("rejects", 0) >= 2:
            risk += 25
            reasons.append("mock:repeated_rejects")
        risk = min(risk, 100)
        if risk >= 85:
            verdict = Verdict.REJECT
        elif risk >= 50:
            verdict = Verdict.ESCALATE
        else:
            verdict = Verdict.ALLOW
        return SupervisorVerdict(verdict=verdict, risk=risk, reasons=reasons, is_mock=True)


class FailingSupervisor:
    """Test double: simulates supervisor down / garbage output. Gate must fail closed."""

    is_mock = True

    def judge(self, event: Event, history_summary: dict) -> SupervisorVerdict:
        raise RuntimeError("supervisor unavailable (simulated)")
