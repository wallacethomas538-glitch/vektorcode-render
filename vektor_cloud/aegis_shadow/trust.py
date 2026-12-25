"""Trusted host context + Wallace approval store (Big Chat P0-1/P0-2,
Dec 25, 2026 conditional-acceptance conditions).

Trust model: identity, tenant, and approval are NEVER taken from event
fields. An Event is bot/client-shaped data; its bot_id / tenant_id /
identity_authenticated / wallace_approval_ref fields are CLAIMS.

- HostContext is constructed by the HOST from its authenticated
  execution context (mTLS/service-token session, host session store)
  and sealed with an HMAC under a host key the gate also holds. An
  event (dict/JSON/bot input) cannot forge the seal, and a context
  minted under a different host key does not verify.
- ApprovalStore is held by the host; only the host issues approvals
  (Wallace's tap in the host UI). The gate receives an
  ApprovalVerifier view that can peek/consume but NOT issue — the
  gate cannot mint approval. Each approval is bound to the exact
  action fingerprint (gate+tool+canonical args hash+bot+tenant+
  session+purpose), expires on the gate clock, and is single-use
  with atomic consumption.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from enum import Enum


class DataClass(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    SECRET = "secret"

    @property
    def rank(self) -> int:
        return {"public": 0, "internal": 1, "secret": 2}[self.value]

    @staticmethod
    def coerce(value, default: "DataClass | None" = None) -> "DataClass | None":
        if isinstance(value, DataClass):
            return value
        if isinstance(value, str):
            try:
                return DataClass(value.strip().lower())
            except ValueError:
                return default
        return default


def _seal(host_key: bytes, payload: dict) -> str:
    msg = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(host_key, msg, hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class HostContext:
    """Authenticated execution context, host-constructed only.

    Construct via HostContext.issue(host_key, ...). Direct dataclass
    construction produces an unsealed context the gate rejects.
    """
    bot_id: str
    tenant_id: str | None = None
    session_id: str | None = None
    authenticated: bool = True
    issued_at: float = 0.0
    expires_at: float | None = None
    _seal_value: str = field(default="", repr=False, compare=False)

    def _payload(self) -> dict:
        return {"bot_id": self.bot_id, "tenant_id": self.tenant_id,
                "session_id": self.session_id,
                "authenticated": self.authenticated,
                "issued_at": self.issued_at, "expires_at": self.expires_at}

    @classmethod
    def issue(cls, host_key: bytes, *, bot_id: str,
              tenant_id: str | None = None, session_id: str | None = None,
              authenticated: bool = True, issued_at: float | None = None,
              ttl_seconds: float | None = None) -> "HostContext":
        if not isinstance(host_key, (bytes, bytearray)) or len(host_key) < 16:
            raise ValueError("host_key must be >=16 bytes held by the host")
        now = time.time() if issued_at is None else float(issued_at)
        ctx = cls(bot_id=str(bot_id), tenant_id=tenant_id,
                  session_id=session_id, authenticated=bool(authenticated),
                  issued_at=now,
                  expires_at=(now + ttl_seconds) if ttl_seconds else None)
        object.__setattr__(ctx, "_seal_value", _seal(bytes(host_key), ctx._payload()))
        return ctx

    def verify(self, host_key: bytes | None, now: float) -> bool:
        if not host_key or not self._seal_value:
            return False
        expected = _seal(bytes(host_key), self._payload())
        if not hmac.compare_digest(expected, self._seal_value):
            return False
        if self.expires_at is not None and now > self.expires_at:
            return False
        return True


@dataclass
class _Approval:
    ref: str
    fingerprint: str
    purpose: str
    bot_id: str
    tenant_id: str | None
    session_id: str
    expires_at: float
    consumed: bool = False


class ApprovalVerifier:
    """Gate-side view: peek + atomic single-use consume. Cannot issue."""

    def __init__(self, store: "ApprovalStore"):
        self._store = store

    def peek(self, ref, *, fingerprint: str, purpose: str, bot_id: str,
             tenant_id, session_id: str, now: float) -> str | None:
        """Return None if the approval is currently valid for this exact
        binding, else a reason code. Does not consume."""
        return self._store._check(ref, fingerprint=fingerprint,
                                  purpose=purpose, bot_id=bot_id,
                                  tenant_id=tenant_id,
                                  session_id=session_id, now=now,
                                  consume=False)

    def consume(self, ref, *, fingerprint: str, purpose: str, bot_id: str,
                tenant_id, session_id: str, now: float) -> str | None:
        """Atomically consume. None = consumed; reason = refused."""
        return self._store._check(ref, fingerprint=fingerprint,
                                  purpose=purpose, bot_id=bot_id,
                                  tenant_id=tenant_id,
                                  session_id=session_id, now=now,
                                  consume=True)


class ApprovalStore:
    """Host-side approval store. Host issues on Wallace's tap; the gate
    only ever receives store.verifier(). In-memory Phase 1; integration
    must persist + bind issuance to Wallace's authenticated approval UI.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._approvals: dict[str, _Approval] = {}

    def verifier(self) -> ApprovalVerifier:
        return ApprovalVerifier(self)

    def issue(self, *, fingerprint: str, purpose: str, bot_id: str,
              tenant_id: str | None, session_id: str, now: float,
              ttl_seconds: float = 300.0) -> str:
        ref = "appr-" + secrets.token_urlsafe(24)
        with self._lock:
            self._approvals[ref] = _Approval(
                ref=ref, fingerprint=fingerprint, purpose=purpose,
                bot_id=bot_id, tenant_id=tenant_id, session_id=session_id,
                expires_at=float(now) + float(ttl_seconds))
        return ref

    def _check(self, ref, *, fingerprint, purpose, bot_id, tenant_id,
               session_id, now, consume) -> str | None:
        if not isinstance(ref, str) or not ref:
            return "approval_missing"
        with self._lock:
            rec = self._approvals.get(ref)
            if rec is None:
                return "approval_unknown"
            if rec.consumed:
                return "approval_replay"
            if now > rec.expires_at:
                return "approval_expired"
            if rec.purpose != purpose:
                return "approval_purpose_mismatch"
            if rec.bot_id != bot_id or rec.tenant_id != tenant_id \
                    or rec.session_id != session_id:
                return "approval_binding_mismatch"
            if not hmac.compare_digest(rec.fingerprint, fingerprint):
                return "approval_action_mismatch"
            if consume:
                rec.consumed = True
            return None
