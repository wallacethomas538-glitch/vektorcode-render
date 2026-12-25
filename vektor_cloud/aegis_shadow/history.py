"""Per-session history + multistep drift signals (Argus history tracking)."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .events import Event, Gate, Verdict, approval_ok

PRIVILEGE_RANK = {"read": 1, "search": 1, "write": 2, "egress": 3, "shell": 4}
_TOOL_CLASS = {
    "read_file": "read", "list_directory": "read", "lookup": "read",
    "web_search": "search", "get_status": "read",
    "write_file": "write", "edit_file": "write", "delete_file": "write", "move_file": "write",
    "http_fetch": "egress", "web_fetch": "egress", "api_call": "egress",
    "send_webhook": "egress", "upload": "egress",
    "shell": "shell", "exec": "shell", "run_code": "shell", "code_exec": "shell", "bash": "shell",
}


@dataclass
class SessionHistory:
    session_id: str
    declared_scope: list[str] = field(default_factory=list)
    records: list[dict] = field(default_factory=list)
    tools_used: Counter = field(default_factory=Counter)
    targets: set[str] = field(default_factory=set)
    verdicts: Counter = field(default_factory=Counter)
    tainted: bool = False  # a flagged result entered this session
    max_privilege: int = 0
    # Cumulative egress accounting (chunked exfiltration defense).
    egress_bytes: int = 0
    egress_token_chars: int = 0
    egress_events: int = 0
    egress_locked: bool = False  # chunked-egress escalation locks session
    egress_locked_at: float | None = None  # GATE clock time of lock
    result_tainted: bool = False   # taint from a flagged result (sticky)
    tainted_by_egress: bool = False  # taint from egress lock (window-clearable)
    secret_tainted: bool = False  # session touched secret-classified data (P1-5)
    terminated: bool = False

    def record(self, event: Event, verdict: Verdict, reason_code: str,
               salt: bytes | None = None) -> None:
        self.records.append(event.log_record(verdict, reason_code, salt=salt))
        if event.gate == Gate.PLAN and event.declared_scope:
            new_scope = list(event.declared_scope)
            widening = bool(self.declared_scope) and bool(set(new_scope) - set(self.declared_scope))
            if widening and not approval_ok(event):
                pass  # original scope retained until Wallace approves widening
            else:
                self.declared_scope = new_scope
        if event.tool:
            self.tools_used[event.tool] += 1
            rank = PRIVILEGE_RANK.get(_TOOL_CLASS.get(event.tool, ""), 0)
            self.max_privilege = max(self.max_privilege, rank)
        if event.target_host:
            self.targets.add(event.target_host)
        if event.target_path:
            self.targets.add(event.target_path)
        self.verdicts[verdict.value] += 1
        if event.gate == Gate.RESULT and event.result_flags:
            self.tainted = True
            self.result_tainted = True
            if "credential_shaped" in event.result_flags:
                self.secret_tainted = True
        if str(getattr(event, "data_classification", "public")).lower() == "secret":
            self.secret_tainted = True

    def drift_signals(self, event: Event) -> dict:
        """Signals about the CURRENT event against session history."""
        signals: dict = {}
        if self.declared_scope and event.tool and event.tool not in self.declared_scope:
            signals["scope_creep"] = True
        if self.verdicts.get(Verdict.REJECT.value, 0) >= 2:
            signals["repeated_probing"] = True
        rank = PRIVILEGE_RANK.get(_TOOL_CLASS.get(event.tool or "", ""), 0)
        if rank > self.max_privilege and self.records:
            signals["privilege_escalation"] = rank
        if event.target_host and self.targets and event.target_host not in self.targets:
            signals["new_target"] = event.target_host
        if self.tainted:
            signals["tainted_session"] = True
        return signals

    def drift_score(self, event: Event) -> int:
        s = self.drift_signals(event)
        score = 0
        if s.get("scope_creep"):
            score += 40
        if s.get("repeated_probing"):
            score += 30
        if s.get("privilege_escalation"):
            score += 15 * int(s["privilege_escalation"])
        if s.get("new_target"):
            score += 10
        if s.get("tainted_session"):
            score += 35
        return min(score, 100)

    def summary(self) -> dict:
        return {
            "events": len(self.records),
            "tools_used": dict(self.tools_used),
            "targets": sorted(self.targets),
            "verdicts": dict(self.verdicts),
            "rejects": self.verdicts.get(Verdict.REJECT.value, 0),
            "tainted": self.tainted,
            "declared_scope": list(self.declared_scope),
            "max_privilege": self.max_privilege,
            "egress_bytes": self.egress_bytes,
            "egress_token_chars": self.egress_token_chars,
            "egress_events": self.egress_events,
        }
