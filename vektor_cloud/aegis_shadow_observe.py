"""Aegis SHADOW integration (Big Chat conditional GO, Dec 25 2026).

Observation only. Aegis may observe production; production must not
depend on Aegis. Guarantees:
- Feature flag AEGIS_SHADOW_ENABLED, OFF by default.
- Never blocks/modifies/delays production: dispatch runs first,
  unchanged; observation is enqueued non-blocking afterwards.
- Fail-open production, fail-closed monitoring: any shadow error,
  timeout, or full queue drops the MONITORING record and marks it
  incomplete (counter + record), never the bot work.
- Bounded queue + worker timeout; queue saturation drops monitoring.
- Data minimization: records carry salted hashes + statuses only.
  No raw task text, args, secrets, or page content.
- Decision comparison: Aegis would-allow/reject/escalate recorded
  separately from the actual production outcome.
- Quarantine is recommendation only (Scout flags in record).
- Approvals read-only: gate holds a verifier over an empty store;
  it cannot mint or modify production approvals.
- Identity: bot id comes from the server-side registry result,
  tenant is the single VektorCode tenant, approver (when present)
  is the authenticated session identity passed to approve_staged.
  Client/param claims (tenant_id, approved, identity flags) are
  never read as identity.
- network_verified is never claimed: no host resolver is supplied
  in shadow, so egress-shaped observations escalate unverified
  rather than falsely verifying.
- Per-bot session/budget isolation via bot-scoped session ids and
  the gate's per-bot budgets.
Vendored gate: vektor_cloud/aegis_shadow/ (copy of standalone
~/workspace/aegis-upgrade/aegis, 187/187 verified Dec 25 2026).
"""
from __future__ import annotations

import hashlib
import hmac
import os
import queue
import secrets
import threading
import time

from vektor_cloud.aegis_shadow import (
    AegisGate, ApprovalStore, Event, Gate, HostContext,
)

TENANT = "vektorcode"
_QUEUE_MAX = 256
_RECORDS_MAX = 512


def enabled() -> bool:
    return os.environ.get("AEGIS_SHADOW_ENABLED", "").strip() in (
        "1", "true", "True", "yes")


class ShadowObserver:
    """Bounded, fail-open observation sink. Test-injectable gate."""

    def __init__(self, gate=None, queue_max=_QUEUE_MAX, autostart=True):
        self._host_key = secrets.token_bytes(32)
        self._salt = secrets.token_bytes(32)
        # Read-only approvals: verifier over an empty store. The
        # observer keeps no reference that can mint approvals.
        self._gate = gate or AegisGate(
            mode="shadow", host_key=self._host_key,
            approval_verifier=ApprovalStore().verifier(),
            supervisor_timeout_seconds=2.0)
        self._q: queue.Queue = queue.Queue(maxsize=queue_max)
        self.records: list[dict] = []
        self.dropped_incomplete = 0
        self.supervisor_timeouts = 0
        self._lock = threading.Lock()
        self._worker = None
        if autostart:
            self._worker = threading.Thread(
                target=self._run, name="aegis-shadow", daemon=True)
            self._worker.start()

    # -- data minimization -------------------------------------------
    def _hash(self, value) -> str:
        return hmac.new(self._salt, repr(value).encode(
            "utf-8", "replace"), hashlib.sha256).hexdigest()[:32]

    # -- enqueue (production path: non-blocking, never raises) -------
    def observe(self, *, kind, task, bot_id, params, outcome,
                approver=None):
        try:
            item = {
                "kind": kind,
                "task_hash": self._hash(task),
                "params_hash": self._hash(sorted(
                    (str(k), self._hash(v))
                    for k, v in (params or {}).items())),
                "param_keys": sorted(str(k) for k in (params or {})),
                "bot_id": bot_id,
                "approver_hash": self._hash(approver) if approver
                else None,
                "actual_status": (outcome or {}).get("status"),
                "actual_executed": bool(
                    (outcome or {}).get("executed")),
                "enqueued_at": time.time(),
            }
            self._q.put_nowait(item)
        except Exception:  # noqa: BLE001 - monitoring drops, bot doesn't
            with self._lock:
                self.dropped_incomplete += 1
                self._append({"complete": False,
                              "reason": "queue_full_or_error",
                              "kind": kind, "bot_id": bot_id})

    def _append(self, record):
        self.records.append(record)
        if len(self.records) > _RECORDS_MAX:
            del self.records[:len(self.records) - _RECORDS_MAX]

    # -- worker --------------------------------------------------------
    def _run(self):
        while True:
            item = self._q.get()
            try:
                self._process(item)
            except Exception:  # noqa: BLE001 - fail-closed record
                with self._lock:
                    self.dropped_incomplete += 1
                    self._append({"complete": False,
                                  "reason": "shadow_error",
                                  "kind": item.get("kind"),
                                  "bot_id": item.get("bot_id")})
            finally:
                self._q.task_done()

    def _process(self, item):
        bot_id = item["bot_id"] or "unrouted"
        session = f"shadow:{bot_id}"  # per-bot isolation
        ctx = HostContext.issue(
            self._host_key, bot_id=bot_id, tenant_id=TENANT,
            session_id=session, authenticated=True)
        # Plan + action observation. Args are hashed placeholders:
        # raw task/params never enter the gate or the record.
        plan = Event(gate=Gate.PLAN, bot_id=bot_id,
                     session_id=session, tenant_id=TENANT,
                     declared_scope=["bot_dispatch"],
                     args={"task_hash": item["task_hash"]})
        action = Event(gate=Gate.ACTION, bot_id=bot_id,
                       session_id=session, tenant_id=TENANT,
                       tool="bot_dispatch",
                       args={"task_hash": item["task_hash"],
                             "params_hash": item["params_hash"],
                             "param_keys": item["param_keys"]})
        d_plan = self._gate.evaluate(plan, ctx)
        d_action = self._gate.evaluate(action, ctx)
        record = {
            "complete": True,
            "kind": item["kind"],
            "bot_id": bot_id,
            "tenant_id": TENANT,
            "task_hash": item["task_hash"],
            "params_hash": item["params_hash"],
            "approver_hash": item["approver_hash"],
            # Decision comparison: separate fields, never merged.
            "aegis_would": d_action.verdict.value,
            "aegis_plan_would": d_plan.verdict.value,
            "aegis_reason": d_action.reason_code,
            "network_verified": bool(
                getattr(d_action, "network_verified", False)),
            "actual_status": item["actual_status"],
            "actual_executed": item["actual_executed"],
            "quarantine_recommendation": bool(
                d_action.scout_flag is not None),
            "observed_at": time.time(),
        }
        with self._lock:
            if "timeout" in str(d_action.reason_code or ""):
                self.supervisor_timeouts += 1
            self._append(record)

    def summary(self, limit=50) -> dict:
        """Read-only snapshot for the authenticated records endpoint.

        Records are already hashed/redacted at observe time; this
        only counts and copies them. Never mutates observer state.
        """
        try:
            limit = max(1, min(int(limit), _RECORDS_MAX))
        except (TypeError, ValueError):
            limit = 50
        with self._lock:
            records = [dict(r) for r in self.records]
            dropped = self.dropped_incomplete
            timeouts = self.supervisor_timeouts
        would = {"allow": 0, "reject": 0, "escalate": 0}
        incomplete = 0
        quarantine = 0
        for rec in records:
            if rec.get("complete"):
                verdict = rec.get("aegis_would")
                if verdict in would:
                    would[verdict] += 1
                if rec.get("quarantine_recommendation"):
                    quarantine += 1
            else:
                incomplete += 1
        return {
            "enabled": True,
            "queue_depth": self._q.qsize(),
            "queue_max": self._q.maxsize,
            "dropped": dropped,
            "incomplete_count": incomplete,
            "supervisor_timeouts": timeouts,
            "records_total": len(records),
            "records_max": _RECORDS_MAX,
            "would": would,
            "quarantine_recommendations": quarantine,
            "recent_records": records[-limit:],
        }

    def drain(self, timeout=5.0):
        """Test helper: wait for queue to empty (bounded)."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._q.empty():
                return True
            time.sleep(0.01)
        return self._q.empty()


_OBSERVER: ShadowObserver | None = None
_OBSERVER_LOCK = threading.Lock()


def observer() -> ShadowObserver:
    global _OBSERVER
    with _OBSERVER_LOCK:
        if _OBSERVER is None:
            _OBSERVER = ShadowObserver()
        return _OBSERVER


def shadow_summary(limit=50) -> dict:
    """Summary for the records endpoint. Flag off: disabled status,
    and no observer is created just to answer the read."""
    if not enabled():
        return {"enabled": False, "status": "disabled",
                "queue_depth": 0, "dropped": 0, "incomplete_count": 0,
                "supervisor_timeouts": 0, "records_total": 0,
                "would": {"allow": 0, "reject": 0, "escalate": 0},
                "quarantine_recommendations": 0, "recent_records": []}
    return observer().summary(limit=limit)


def observe_dispatch(kind, task, params, outcome, approver=None):
    """Production hook. No-op unless flag on. Never raises."""
    if not enabled():
        return
    try:
        bot_id = (outcome or {}).get("bot")
        observer().observe(kind=kind, task=task, bot_id=bot_id,
                           params=params, outcome=outcome,
                           approver=approver)
    except Exception:  # noqa: BLE001 - fail-open production
        pass
