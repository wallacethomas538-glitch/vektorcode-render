"""Aegis upgrade Phase 1 — standalone gate module. NOT production-integrated."""
from .events import Event, Gate, Verdict, scan_text
from .gate import AegisGate, Decision
from .history import SessionHistory
from .policy import PolicyConfig, PolicyLayer
from .scout import Scout, ScoutFlag, format_batched_alert
from .network import DestinationValidator, DestinationVerdict, canonical_host
from .supervisor import FailingSupervisor, MockSupervisor, SupervisorVerdict
from .trust import (ApprovalStore, ApprovalVerifier, DataClass, HostContext)

__all__ = [
    "Event", "Gate", "Verdict", "scan_text",
    "AegisGate", "Decision", "SessionHistory",
    "PolicyConfig", "PolicyLayer",
    "Scout", "ScoutFlag", "format_batched_alert",
    "FailingSupervisor", "MockSupervisor", "SupervisorVerdict",
    "HostContext", "ApprovalStore", "ApprovalVerifier", "DataClass",
    "DestinationValidator", "DestinationVerdict", "canonical_host",
]
