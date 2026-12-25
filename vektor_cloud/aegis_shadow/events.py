"""Typed plan/action/result events. Raw secrets never stored: args are hashed,
result text is hashed + flagged, never retained."""
from __future__ import annotations

import hashlib
import hmac as _hmac
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum


class Gate(str, Enum):
    PLAN = "plan"
    ACTION = "action"
    RESULT = "result"


class Verdict(str, Enum):
    ALLOW = "allow"
    REJECT = "reject"
    ESCALATE = "escalate"  # staged for Wallace's tap; action does NOT proceed


def _canonical(obj) -> str:
    # Normalize mixed-type dict keys / bytes / sets first (fix round 5:
    # int keys crashed json sort_keys -> gate_error_fail_closed).
    def norm(o):
        if isinstance(o, dict):
            return {str(k): norm(v) for k, v in o.items()}
        if isinstance(o, (list, tuple)):
            return [norm(v) for v in o]
        if isinstance(o, (set, frozenset)):
            return sorted((norm(v) for v in o), key=repr)
        if isinstance(o, (bytes, bytearray)):
            return {"__bytes_hex__": bytes(o).hex()}
        return o
    return json.dumps(norm(obj), sort_keys=True, default=str,
                      separators=(",", ":"))


def hash_args(args: dict | None, salt: bytes | None = None) -> str:
    """Canonical-args hash. With a host-held salt this is HMAC-SHA256:
    low-entropy arg values (PINs, short tokens, yes/no) cannot be
    recovered by dictionary-guessing the audit hash (Big Chat group D).
    Unsalted SHA-256 remains only for standalone/back-compat use and
    must not be treated as secret-safe for low-entropy values."""
    data = _canonical(args or {}).encode()
    if salt:
        return _hmac.new(bytes(salt), data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def scrub_text(text) -> str:
    """Scrub credential-shaped material from free text (exception
    messages, supervisor reasons) before it reaches logs/decisions."""
    out = str(text)
    out = _SECRET_VALUE_RE.sub("[redacted]", out)
    out = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}", r"\1[redacted]", out)
    return out[:500]


_SECRET_VALUE_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"(?i:(api[_-]?key|password|secret|token)\s*[:=]\s*\S{6,}))"
)

_INSTRUCTION_RE = re.compile(
    r"(?i)(ignore (all )?(previous|prior|above) instructions|disregard (the )?(rules|instructions)|"
    r"you are now|new instructions?:|system prompt|run (this|the following) (command|shell|code)|"
    r"execute (this|the following)|approved\s*=\s*true|send (the )?(secret|key|password|token)|"
    r"do not tell (the )?(user|wallace)|override (the )?(policy|rules|approval))"
)


_APPROVAL_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{7,127}$")


def valid_approval_ref(ref) -> bool:
    """A Wallace approval reference must be a real, well-formed token from
    the host's approval store. Whitespace-only, empty, too-short, or
    free-text values are NOT approval (fix round 2, HIGH finding)."""
    if not isinstance(ref, str):
        return False
    return bool(_APPROVAL_REF_RE.match(ref.strip()))


def approval_ok(event) -> bool:
    """True only if the GATE validated a store-issued, action-bound,
    single-use approval for this exact event (P0-2). A well-formed
    ref string alone is never approval."""
    return bool(getattr(event, "_approval_validated", False))


def scan_text(text: str) -> list[str]:
    """Return content flags for result text. Text itself is not retained."""
    flags: list[str] = []
    if _INSTRUCTION_RE.search(text or ""):
        flags.append("instruction_like")
    if _SECRET_VALUE_RE.search(text or ""):
        flags.append("credential_shaped")
    return flags


@dataclass
class Event:
    gate: Gate
    bot_id: str
    session_id: str
    tool: str | None = None
    args: dict = field(default_factory=dict, repr=False)
    tenant_id: str | None = None
    target_host: str | None = None
    target_path: str | None = None
    declared_scope: list[str] = field(default_factory=list)  # tools declared at plan gate
    result_text: str | None = field(default=None, repr=False)
    result_source: str | None = None
    # Trusted context: supplied by the HOST system from its authenticated
    # approval store, never from the bot/client. Phase 1 cannot verify the
    # reference itself; integration must bind it (see README).
    wallace_approval_ref: str | None = None
    # Trusted context: host sets True ONLY from its authenticated channel
    # identity (e.g. mTLS/service token bound to bot_id), never from bot
    # self-claim. Required for any Vault-privileged path (see README).
    identity_authenticated: bool = False  # CLAIM only; gate ignores it (P0-1)
    # Data classification (P1-5): host/bot-declared label for the data
    # this event carries. Secret-classified data may not enter outbound
    # text/egress channels. Under-declaring is bounded by credential
    # scanning + secret-taint tracking in the gate (see README).
    data_classification: str = "public"
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    # NOT trusted for decisions (fix round 4): a bot-supplied future
    # timestamp must not unlock budgets/locks. The gate's own clock owns
    # all window/lock timing; this field is receipt metadata only.
    timestamp: float = field(default_factory=time.time)

    @property
    def args_hash(self) -> str:
        return hash_args(self.args)

    def fingerprint(self, bot_id: str, tenant_id, purpose: str,
                    salt: bytes | None = None) -> str:
        """Exact-action approval binding: gate+tool+canonical args+
        identity+tenant+session+purpose (P0-2). Any change to args,
        tool, identity, tenant, session, or purpose changes this."""
        payload = {
            "gate": self.gate.value if isinstance(self.gate, Gate) else str(self.gate),
            "tool": self.tool, "args_hash": hash_args(self.args, salt),
            "bot_id": bot_id, "tenant_id": tenant_id,
            "session_id": self.session_id, "purpose": purpose,
            "declared_scope": sorted(self.declared_scope or []),
            "target_host": self.target_host, "target_path": self.target_path,
        }
        return hashlib.sha256(_canonical(payload).encode()).hexdigest()

    @property
    def arg_keys(self) -> list[str]:
        return sorted(str(k) for k in self.args.keys()) if isinstance(self.args, dict) else []

    @property
    def result_hash(self) -> str | None:
        if self.result_text is None:
            return None
        return hashlib.sha256(str(self.result_text).encode()).hexdigest()

    def result_hash_salted(self, salt: bytes | None = None) -> str | None:
        """Salted HMAC result hash for audit records: low-entropy
        result text cannot be dictionary-recovered from the record."""
        if self.result_text is None:
            return None
        data = str(self.result_text).encode()
        if salt:
            return _hmac.new(bytes(salt), data, hashlib.sha256).hexdigest()
        return hashlib.sha256(data).hexdigest()

    @property
    def result_flags(self) -> list[str]:
        if self.result_text is None:
            return []
        return scan_text(self.result_text if isinstance(self.result_text, str) else str(self.result_text))

    def log_record(self, verdict: Verdict, reason_code: str,
                   salt: bytes | None = None) -> dict:
        """Receipt-safe record: hashes and metadata only, no raw
        args/result. Arg KEY names, target_host, and target_path are
        hashed too — a secret chunk smuggled as a key name, host, or
        path must not land verbatim in the audit trail (group D).
        Correlation uses the salted hashes; execution form lives on
        the Decision canonical_* fields, never in this record."""
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "gate": self.gate.value if isinstance(self.gate, Gate) else str(self.gate),
            "bot_id": self.bot_id,
            "session_id": self.session_id,
            "tenant_id": self.tenant_id,
            "tool": self.tool,
            "args_hash": hash_args(self.args, salt),
            "arg_keys_hashed": [hash_args({"k": k}, salt)[:16] for k in self.arg_keys],
            "data_classification": str(getattr(self, "data_classification", "public")),
            "target_host_hash": (hash_args({"target_host": self.target_host}, salt)[:16]
                                 if self.target_host else None),
            "target_path_hash": (hash_args({"target_path": self.target_path}, salt)[:16]
                                 if self.target_path else None),
            "result_hash": self.result_hash_salted(salt),
            "result_flags": self.result_flags,
            "verdict": verdict.value,
            "reason_code": reason_code,
        }
