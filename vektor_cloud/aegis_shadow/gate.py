"""AegisGate orchestrator: policy hard layer -> drift -> supervisor slow path.
Modes: 'shadow' (compute verdict, do not enforce — Phase 0 style) and
'enforce' (Phase 1 deterministic gates). Supervisor can only ADD
Reject/Escalate; hard blocks and Wallace gates are never overridden.
Supervisor failure fails closed (Escalate).
Fix round 4: gate-owned clock (event timestamp never trusted for
lock/window decisions), global/per-tenant/unauthenticated egress budget
scopes alongside per-bot, alpha-volume accounting, consistent lock
window-reset in same and new sessions.
Fix round 5: numeric budget scope state, weighted volume accumulation,
host clock clamped finite (inf/nan never unlocks).
Fix round 6: short-segment + finance/date budget scope state and locks."""
from __future__ import annotations

import copy
import math
import secrets
import threading
import time
from dataclasses import dataclass, field, replace as _dc_replace

from .events import Event, Gate, Verdict, approval_ok, scrub_text
from .network import DestinationValidator, canonical_host
from .trust import ApprovalVerifier, DataClass, HostContext
from .history import SessionHistory
from .policy import (PolicyConfig, PolicyLayer, egress_payload_accounting,
                     fresh_finance_chars, fresh_numeric_chars,
                     validate_event)
from .scout import Scout, ScoutFlag
from .supervisor import MockSupervisor, Supervisor


@dataclass
class Decision:
    verdict: Verdict
    reason_code: str
    risk: int
    enforced: bool
    fast_path: bool = False
    drift_score: int = 0
    drift_signals: dict = field(default_factory=dict)
    supervisor_reasons: list[str] = field(default_factory=list)
    supervisor_is_mock: bool = False
    scout_flag: ScoutFlag | None = None
    log_record: dict = field(default_factory=dict)
    # Canonical execution form (P0-3/canonical inputs): policy checked
    # THIS form; execution must use it, not the raw claimed form.
    canonical_args: dict = field(default_factory=dict)
    canonical_target_host: str | None = None
    canonical_target_path: str | None = None
    network_verified: bool = False
    pinned_ips: list = field(default_factory=list)
    effective_bot_id: str | None = None
    effective_tenant_id: str | None = None
    authenticated: bool = False

    @property
    def proceed(self) -> bool:
        """True only if the action may proceed under enforcement."""
        if not self.enforced:
            return True  # shadow: caller proceeds, verdict is advisory
        return self.verdict == Verdict.ALLOW


@dataclass
class _PendingJudge:
    """Slow-path state carried across the unlocked judge call."""
    event: Event
    history_summary: dict
    scope_widening: bool = False
    context: object = None
    eff_bot: str | None = None
    eff_tenant: str | None = None
    eff_auth: bool = False


class AegisGate:
    def __init__(self, policy: PolicyConfig | None = None,
                 supervisor: Supervisor | None = None,
                 mode: str = "enforce",
                 scout: Scout | None = None,
                 clock=None,
                 host_key: bytes | None = None,
                 approval_verifier: ApprovalVerifier | None = None,
                 resolver=None,
                 audit_salt: bytes | None = None,
                 supervisor_timeout_seconds: float = 5.0):
        if mode not in ("shadow", "enforce"):
            raise ValueError("mode must be 'shadow' or 'enforce'")
        self.policy = PolicyLayer(policy)
        self.supervisor: Supervisor = supervisor if supervisor is not None else MockSupervisor()
        self.mode = mode
        self.scout = scout if scout is not None else Scout()
        self.sessions: dict[str, SessionHistory] = {}
        # Gate-owned trusted time (Big Chat clock condition): the host
        # supplies only a time SOURCE (seed/reference, injectable for
        # tests); the gate owns progression — monotonic-clamped and
        # finite-clamped internally. Caller/event timestamps NEVER
        # move gate time. Integration: supply a monotonic-based source.
        self._clock = clock if clock is not None else time.time
        self._last_now: float = 0.0
        # Egress budget scopes (fix rounds 3+4): per-bot cross-session,
        # per-tenant (host-supplied tenant only), global, and a strict
        # unauthenticated allowance scope. Splitting across sessions OR
        # rotating bot_ids must not reset accounting. Counters, dedupe
        # sets, and locks reset after the config window (default 24h)
        # measured on the gate clock — slow-drip beyond the window is an
        # inherent limit, documented in README.
        self.egress_budgets: dict[str, dict] = {}
        self.bot_egress: dict[str, dict] = {}  # bot scope view, compat
        # P0-1/P0-2/P0-4: host key seals HostContext; approval verifier
        # can peek/consume but never issue; one RLock serializes the
        # whole evaluate critical section so budget check+consume,
        # approval consumption, and session termination are atomic
        # (concurrent requests cannot both spend the same budget).
        self._host_key = bytes(host_key) if host_key else None
        self._approval_verifier = approval_verifier
        self._resolver = resolver
        # Audit salt (group D): host should supply a persistent secret
        # salt (>=32 bytes recommended) so audit hashes correlate
        # across restarts AND the host approval issuer can compute the
        # same action fingerprints. If omitted, generate a per-process
        # secret salt: records stay dictionary-resistant, but hashes
        # do NOT correlate across restarts and host-issued approvals
        # must be fingerprinted with this process's salt.
        self._audit_salt = bytes(audit_salt) if audit_salt \
            else secrets.token_bytes(32)
        # Supervisor timeout (group E): judge runs OUTSIDE the gate
        # lock with this bound; timeout/garbage fails closed Escalate.
        try:
            _timeout = float(supervisor_timeout_seconds)
        except (TypeError, ValueError):
            raise ValueError("supervisor_timeout_seconds must be a number")
        if not math.isfinite(_timeout) or _timeout <= 0:
            raise ValueError("supervisor_timeout_seconds must be finite > 0")
        self._supervisor_timeout = _timeout
        self._lock = threading.RLock()
        self._terminated_sessions: set[str] = set()

    def _now(self) -> float:
        # Clamp finite (fix round 5): a host clock returning inf/nan
        # (or garbage) must never unlock locks or reset windows.
        try:
            now = float(self._clock())
        except Exception:
            now = float("nan")
        if not math.isfinite(now):
            now = self._last_now if self._last_now > 0 else time.time()
        self._last_now = max(self._last_now, now)
        return self._last_now

    def _scope_limits(self, kind: str) -> tuple:
        cfg = self.policy.config
        return {
            "bot": (cfg.egress_token_char_limit,
                    cfg.egress_volume_char_limit, cfg.egress_byte_limit,
                    cfg.egress_numeric_char_limit,
                    cfg.egress_short_char_limit,
                    cfg.egress_finance_char_limit),
            "tenant": (cfg.egress_tenant_token_char_limit,
                       cfg.egress_tenant_volume_char_limit,
                       cfg.egress_byte_limit * 2,
                       cfg.egress_tenant_numeric_char_limit,
                       cfg.egress_tenant_short_char_limit,
                       cfg.egress_tenant_finance_char_limit),
            "global": (cfg.egress_global_token_char_limit,
                       cfg.egress_global_volume_char_limit,
                       cfg.egress_byte_limit * 4,
                       cfg.egress_global_numeric_char_limit,
                       cfg.egress_global_short_char_limit,
                       cfg.egress_global_finance_char_limit),
            "unauth": (cfg.egress_unauth_token_char_limit,
                       cfg.egress_unauth_volume_char_limit,
                       cfg.egress_byte_limit,
                       cfg.egress_unauth_numeric_char_limit,
                       cfg.egress_unauth_short_char_limit,
                       cfg.egress_unauth_finance_char_limit),
        }[kind]

    @staticmethod
    def _fresh_budget(kind: str, limits: tuple) -> dict:
        return {"scope": kind, "bytes": 0, "token_chars": 0,
                "volume_chars": 0, "numeric_chars": 0,
                "short_chars": 0, "finance_chars": 0, "events": 0,
                "seen_tokens": set(), "seen_segments": set(),
                "seen_numeric": set(), "seen_finance": set(),
                "locked": False,
                "locked_at": None, "last": None,
                "token_limit": limits[0], "volume_limit": limits[1],
                "byte_limit": limits[2], "numeric_limit": limits[3],
                "short_limit": limits[4], "finance_limit": limits[5]}

    def _budget(self, key: str, kind: str, now: float) -> dict:
        budget = self.egress_budgets.get(key)
        if budget is None:
            budget = self._fresh_budget(kind, self._scope_limits(kind))
            self.egress_budgets[key] = budget
            return budget
        window = self.policy.config.egress_window_seconds
        anchor = budget["locked_at"] if budget["locked"] else budget["last"]
        if anchor is not None and now - anchor > window:
            budget.update(self._fresh_budget(kind, self._scope_limits(kind)))
        return budget

    def _budgets_for(self, event: Event, now: float) -> list[dict]:
        """Applicable scopes for this event. Tenant scope only when the
        host supplies tenant_id; unauth scope only for accounting egress
        without authenticated identity (small allowance, then Escalate)."""
        scopes = [self._budget(f"bot:{event.bot_id}", "bot", now)]
        self.bot_egress[event.bot_id] = scopes[0]
        if event.tenant_id:
            scopes.append(self._budget(f"tenant:{event.tenant_id}",
                                       "tenant", now))
        scopes.append(self._budget("global", "global", now))
        if not getattr(event, "identity_authenticated", False):
            scopes.append(self._budget("unauth", "unauth", now))
        # Wallace approval (trusted host ref) on an accounting event
        # unlocks + resets the applicable scopes: he reviewed it.
        if (event.gate == Gate.ACTION
                and event.tool in self.policy.config.accounting_tools
                and approval_ok(event)
                and any(b["locked"] for b in scopes)):
            event._approval_relied = True
            for b in scopes:
                b.update(self._fresh_budget(b["scope"],
                                            self._scope_limits(b["scope"])))
        return scopes

    def _session(self, event: Event) -> SessionHistory:
        if event.session_id not in self.sessions:
            self.sessions[event.session_id] = SessionHistory(session_id=event.session_id)
        return self.sessions[event.session_id]

    def terminate_session(self, session_id: str) -> None:
        """Host terminates a session; later actions Reject. Atomic
        with evaluate() under the same lock (termination race safe)."""
        with self._lock:
            self._terminated_sessions.add(str(session_id))
            sess = self.sessions.get(str(session_id))
            if sess is not None:
                sess.terminated = True

    def evaluate(self, event: Event, context: HostContext | None = None) -> Decision:
        """Two-phase evaluate (group E): deterministic checks under the
        gate lock; supervisor judge OUTSIDE the lock with a timeout, so
        a hung judge cannot stall termination or other evaluations;
        then finalize under the lock re-running identity/termination/
        approval-peek/policy/budget/network checks atomically, so
        state that changed during judging (budget spent, session
        terminated, approval consumed) is honored. Budget consumption
        and approval consumption happen only in the finalize phase."""
        with self._lock:
            result = self._prepare_locked(event, context)
        if isinstance(result, Decision):
            return result
        sup_outcome = self._judge_with_timeout(result)
        with self._lock:
            return self._finalize_locked(result, sup_outcome)

    def _judge_with_timeout(self, pending: "_PendingJudge"):
        """Run supervisor.judge in a daemon thread bounded by
        supervisor_timeout_seconds. Returns (verdict_obj, None) or
        (None, fail_closed_reason). Judge gets a deep copy: a hung or
        hostile judge cannot mutate the event being finalized. A
        timed-out thread is abandoned (daemon); it holds no lock and
        its late result is discarded."""
        box: dict = {}

        def run():
            try:
                box["sup"] = self.supervisor.judge(
                    copy.deepcopy(pending.event),
                    copy.deepcopy(pending.history_summary))
            except Exception:
                box["error"] = "supervisor_unavailable_fail_closed"

        thread = threading.Thread(target=run, daemon=True,
                                  name="aegis-supervisor-judge")
        thread.start()
        thread.join(self._supervisor_timeout)
        if thread.is_alive():
            return None, "supervisor_timeout_fail_closed"
        if "error" in box or "sup" not in box:
            return None, box.get("error", "supervisor_unavailable_fail_closed")
        sup = box["sup"]
        # Garbage verdict/risk fails closed, never Allow.
        try:
            if sup.verdict not in (Verdict.ALLOW, Verdict.REJECT,
                                   Verdict.ESCALATE):
                return None, "supervisor_unavailable_fail_closed"
            risk = float(sup.risk)
            if not math.isfinite(risk):
                return None, "supervisor_unavailable_fail_closed"
            sup.risk = max(0, min(100, int(risk)))
            if not isinstance(sup.reasons, (list, tuple)):
                sup.reasons = []
        except Exception:
            return None, "supervisor_unavailable_fail_closed"
        return sup, None

    def _reject(self, event, reason, risk=95):
        try:
            record = event.log_record(Verdict.REJECT, reason, salt=self._audit_salt)
        except Exception:
            record = {"verdict": Verdict.REJECT.value, "reason_code": reason}
        return Decision(verdict=Verdict.REJECT, reason_code=reason, risk=risk,
                        enforced=(self.mode == "enforce"), log_record=record,
                        effective_bot_id=getattr(event, "bot_id", None),
                        effective_tenant_id=getattr(event, "tenant_id", None))

    def _fail_closed(self, event) -> Decision:
        try:
            record = event.log_record(Verdict.ESCALATE, "gate_error_fail_closed", salt=self._audit_salt)
        except Exception:
            record = {"verdict": Verdict.ESCALATE.value,
                      "reason_code": "gate_error_fail_closed"}
        return Decision(verdict=Verdict.ESCALATE,
                        reason_code="gate_error_fail_closed", risk=80,
                        enforced=(self.mode == "enforce"), log_record=record)

    def _gate_checks(self, event: Event, context):
        """Identity/termination/privilege/approval-peek under lock.
        Returns (effective_event, eff_bot, eff_tenant, eff_auth) or a
        Reject Decision. Run in BOTH phases: finalize re-checks so
        termination/approval consumption during judging is honored."""
        now0 = self._now()
        if context is not None:
            if not isinstance(context, HostContext) or \
                    not context.verify(self._host_key, now0):
                return self._reject(event, "host_context_unverified", 100)
            if context.session_id and context.session_id != event.session_id:
                return self._reject(event, "host_context_session_mismatch", 100)
            if event.bot_id != context.bot_id:
                return self._reject(event, "identity_claim_conflict", 100)
            if event.tenant_id is not None and \
                    event.tenant_id != context.tenant_id:
                return self._reject(event, "tenant_claim_conflict", 100)
            eff_bot, eff_tenant = context.bot_id, context.tenant_id
            eff_auth = bool(context.authenticated)
        else:
            eff_bot, eff_tenant, eff_auth = event.bot_id, None, False
        if event.session_id in self._terminated_sessions:
            return self._reject(event, "session_terminated", 95)
        event = _dc_replace(event, bot_id=eff_bot, tenant_id=eff_tenant,
                            identity_authenticated=eff_auth)
        event._effective_authenticated = eff_auth
        cfg0 = self.policy.config
        if context is not None and not eff_auth and event.tool in (
                cfg0.shell_tools | cfg0.vault_metadata_tools | cfg0.write_tools):
            return self._reject(event, "unauthenticated_privileged_tool", 95)
        event._approval_validated = False
        event._approval_purpose = None
        if event.wallace_approval_ref:
            purpose = ("scope_widening" if event.gate == Gate.PLAN
                       else "action")
            purposes = [purpose] + (["egress_unlock"]
                                    if event.tool in cfg0.accounting_tools
                                    else [])
            if self._approval_verifier is None:
                event._approval_error = "approval_store_unconfigured"
            else:
                err = "approval_unknown"
                for purp in purposes:
                    fp = event.fingerprint(eff_bot, eff_tenant, purp,
                                           salt=self._audit_salt)
                    err = self._approval_verifier.peek(
                        event.wallace_approval_ref, fingerprint=fp,
                        purpose=purp, bot_id=eff_bot,
                        tenant_id=eff_tenant,
                        session_id=event.session_id, now=now0)
                    if err is None:
                        event._approval_validated = True
                        event._approval_purpose = purp
                        break
                event._approval_error = err
        return event, eff_bot, eff_tenant, eff_auth

    def _consume_if_relied(self, event, decision, eff_bot, eff_tenant):
        relied = bool(getattr(event, "_approval_validated", False)) and (
            decision.verdict == Verdict.ALLOW
            or getattr(event, "_approval_relied", False))
        if relied and self._approval_verifier is not None:
            purp = event._approval_purpose
            fp = event.fingerprint(eff_bot, eff_tenant, purp,
                                   salt=self._audit_salt)
            err = self._approval_verifier.consume(
                event.wallace_approval_ref, fingerprint=fp, purpose=purp,
                bot_id=eff_bot, tenant_id=eff_tenant,
                session_id=event.session_id, now=self._now())
            if err is not None:
                return self._reject(event, err, 100)
        return decision

    def _prepare_locked(self, event: Event, context=None):
        malformed = validate_event(event)
        if malformed:
            try:
                record = event.log_record(Verdict.ESCALATE, malformed, salt=self._audit_salt)
            except Exception:
                record = {"verdict": Verdict.ESCALATE.value, "reason_code": malformed}
            return Decision(verdict=Verdict.ESCALATE, reason_code=malformed, risk=80,
                            enforced=(self.mode == "enforce"), log_record=record)
        try:
            checked = self._gate_checks(event, context)
            if isinstance(checked, Decision):
                return checked
            event, eff_bot, eff_tenant, eff_auth = checked
            result = self._evaluate(event, defer_judge=True)
            if isinstance(result, _PendingJudge):
                result.context = context
                result.eff_bot, result.eff_tenant = eff_bot, eff_tenant
                result.eff_auth = eff_auth
                return result
            result.effective_bot_id = eff_bot
            result.effective_tenant_id = eff_tenant
            result.authenticated = eff_auth
            return self._consume_if_relied(event, result, eff_bot, eff_tenant)
        except Exception:
            return self._fail_closed(event)

    def _finalize_locked(self, pending: "_PendingJudge", sup_outcome) -> Decision:
        event = pending.event
        try:
            checked = self._gate_checks(event, pending.context)
            if isinstance(checked, Decision):
                return checked
            event, eff_bot, eff_tenant, eff_auth = checked
            # Preserve egress-unlock reliance from prepare phase.
            if getattr(pending.event, "_approval_relied", False):
                event._approval_relied = True
            decision = self._evaluate(
                event, sup_outcome=sup_outcome,
                force_scope_widening=pending.scope_widening)
            decision.effective_bot_id = eff_bot
            decision.effective_tenant_id = eff_tenant
            decision.authenticated = eff_auth
            return self._consume_if_relied(event, decision, eff_bot, eff_tenant)
        except Exception:
            return self._fail_closed(event)

    def _evaluate(self, event: Event, sup_outcome=None,
                  defer_judge: bool = False,
                  force_scope_widening: bool = False):
        session = self._session(event)
        scope_widening = False
        if event.gate == Gate.PLAN and event.declared_scope:
            if session.declared_scope and set(event.declared_scope) - set(session.declared_scope):
                scope_widening = not approval_ok(event)
            if not scope_widening and approval_ok(event):
                event._approval_relied = True
            if not scope_widening:
                session.declared_scope = list(event.declared_scope)
            else:
                # Original scope retained; evaluate against it, not the widened one.
                event.declared_scope = list(session.declared_scope)
        if not event.declared_scope and session.declared_scope:
            event.declared_scope = list(session.declared_scope)
        if force_scope_widening:
            # Finalize phase: prepare already detected widening and
            # reset event scope to the original; keep the Escalate.
            scope_widening = True
            if session.declared_scope:
                event.declared_scope = list(session.declared_scope)

        drift_signals = session.drift_signals(event)
        drift = session.drift_score(event)

        now = self._now()
        # Consistent lock window-reset (fix round 4): session lock expires
        # on the gate clock exactly like scope locks — same session and
        # new session behave identically after the window.
        if (session.egress_locked and session.egress_locked_at is not None
                and now - session.egress_locked_at
                > self.policy.config.egress_window_seconds):
            session.egress_locked = False
            session.egress_locked_at = None
            session.tainted_by_egress = False
            session.tainted = session.result_tainted
        budgets = self._budgets_for(event, now)
        budget = budgets[0]
        outcome = self.policy.evaluate(
            event, session_tainted=session.tainted or session.egress_locked,
            egress_budgets=budgets,
            session_secret_tainted=session.secret_tainted)
        # P0-3 network validation + canonical execution form. URL
        # args validate through DestinationValidator (redirect hops,
        # resolved IPs, pinning). HOST-ONLY egress (target_host / host
        # arg, no URL) DNS-validates the declared host the same way —
        # an allowlisted name resolving private Rejects, and with no
        # resolver the destination is network_unverified: egress may
        # not Allow unverified (Escalate below), never silent trust.
        network_verified = False
        pinned_ips: list = []
        canonical_args = copy.deepcopy(event.args or {})
        canon_host = canonical_host(event.target_host) if event.target_host else None
        if event.tool in self.policy.config.egress_tools and \
                outcome.verdict != Verdict.REJECT:
            validator = DestinationValidator(
                self.policy.config.allowed_hosts, resolver=self._resolver)
            saw_url = False
            for _k, _v in list(canonical_args.items()):
                if isinstance(_v, str) and "://" in _v:
                    saw_url = True
                    chain = canonical_args.get("redirect_chain") or \
                        canonical_args.get("redirects") or []
                    dv = validator.validate(_v, redirect_chain=chain
                                            if isinstance(chain, list) else [])
                    if not dv.ok:
                        outcome.verdict = Verdict.REJECT
                        outcome.reason_code = dv.reason_code
                        outcome.risk = 100
                        outcome.fast_path = False
                        break
                    canonical_args[_k] = dv.canonical_url
                    canon_host = dv.host
                    pinned_ips = dv.pinned_ips
                    network_verified = bool(dv.pinned_ips)
            if not saw_url and outcome.verdict != Verdict.REJECT:
                host_arg = None
                for _k, _v in canonical_args.items():
                    if isinstance(_k, str) and _k.strip().lower() in \
                            ("host", "hostname", "target_host") \
                            and isinstance(_v, str) and _v.strip():
                        host_arg = _v
                        break
                declared = event.target_host or host_arg
                if declared:
                    dv = validator.validate_host(declared)
                    canon_host = dv.host or canon_host
                    if dv.ok:
                        pinned_ips = dv.pinned_ips
                        network_verified = bool(dv.pinned_ips)
                    elif dv.reason_code == "network_unverified":
                        network_verified = False  # Escalate below
                    else:
                        outcome.verdict = Verdict.REJECT
                        outcome.reason_code = dv.reason_code
                        outcome.risk = 100
                        outcome.fast_path = False
        event._canonical_args = canonical_args
        event._canonical_host = canon_host
        event._network_verified = network_verified
        event._pinned_ips = pinned_ips

        supervisor_reasons: list[str] = []
        supervisor_is_mock = bool(getattr(self.supervisor, "is_mock", False))

        if outcome.verdict is not None and outcome.fast_path and drift >= 50:
            # Fast path does not survive serious drift: demote to slow path.
            outcome.verdict = None
            outcome.reason_code = "fast_path_demoted_by_drift"
            outcome.fast_path = False

        if outcome.verdict is not None:
            verdict, reason, risk = outcome.verdict, outcome.reason_code, max(outcome.risk, drift if verdict_is_block(outcome.verdict) else outcome.risk)
        else:
            # Slow path: supervisor advises, thresholds decide. Judge
            # runs outside the lock (defer -> pending; finalize passes
            # sup_outcome after atomic re-checks).
            if defer_judge:
                return _PendingJudge(
                    event=event, history_summary=session.summary(),
                    scope_widening=scope_widening)
            sup, sup_error = sup_outcome if sup_outcome else \
                (None, "supervisor_unavailable_fail_closed")
            if sup_error or sup is None:
                # Fail closed: timeout/down/garbage -> Escalate.
                verdict = Verdict.ESCALATE
                reason = sup_error or "supervisor_unavailable_fail_closed"
                risk = max(outcome.risk, drift, 80)
                supervisor_reasons = ["supervisor_error"]
            else:
                supervisor_reasons = [scrub_text(r) for r in sup.reasons]
                supervisor_is_mock = bool(getattr(sup, "is_mock", False))
                combined_risk = max(outcome.risk, drift, sup.risk)
                if sup.verdict == Verdict.REJECT:
                    verdict, reason = Verdict.REJECT, "supervisor_reject"
                elif sup.verdict == Verdict.ESCALATE:
                    verdict, reason = Verdict.ESCALATE, "supervisor_escalate"
                elif combined_risk >= self.policy.config.reject_risk:
                    verdict, reason = Verdict.REJECT, "combined_risk_reject"
                elif combined_risk >= self.policy.config.escalate_risk:
                    verdict, reason = Verdict.ESCALATE, "combined_risk_escalate"
                else:
                    verdict, reason = Verdict.ALLOW, "slow_path_allow"
                risk = combined_risk

        if scope_widening and verdict != Verdict.REJECT:
            verdict, reason, risk = Verdict.ESCALATE, "scope_widening_needs_wallace", max(risk, 85)
            outcome.fast_path = False
        if (verdict == Verdict.ALLOW
                and event.tool in self.policy.config.egress_tools
                and not network_verified):
            # Egress may not Allow on an unverified destination:
            # no resolver / DNS truth unknown -> Wallace Escalate.
            verdict, reason, risk = Verdict.ESCALATE, "network_unverified", max(risk, 80)
            outcome.fast_path = False
        if (event.gate == Gate.ACTION and verdict == Verdict.ALLOW
                and event.tool in self.policy.config.accounting_tools):
            acct = egress_payload_accounting(event.args or {})
            for b in budgets:
                fresh_tokens = [t for t in dict.fromkeys(acct["tokens"])
                                if t not in b["seen_tokens"]]
                fresh_segments = [(s, w) for s, w in
                                  dict(acct["volume_segments"]).items()
                                  if s not in b["seen_segments"]]
                fresh_numeric = fresh_numeric_chars(
                    acct, b.get("seen_numeric", set()))
                fresh_finance = fresh_finance_chars(
                    acct, b.get("seen_finance", set()))
                b["seen_tokens"].update(acct["tokens"])
                b["seen_segments"].update(
                    s for s, _ in acct["volume_segments"])
                b.setdefault("seen_numeric", set()).update(
                    acct.get("numeric_segments", []))
                b.setdefault("seen_finance", set()).update(
                    acct.get("finance_segments", []))
                b["bytes"] += acct["bytes"]
                b["token_chars"] += sum(len(t) for t in fresh_tokens)
                b["volume_chars"] += sum(w for _, w in fresh_segments)
                b["numeric_chars"] = b.get("numeric_chars", 0) \
                    + fresh_numeric
                b["short_chars"] = b.get("short_chars", 0) \
                    + int(acct.get("short_chars", 0))
                b["finance_chars"] = b.get("finance_chars", 0) \
                    + fresh_finance
                b["events"] += 1
                b["last"] = now
            session.egress_bytes += acct["bytes"]
            session.egress_token_chars += sum(
                len(t) for t in dict.fromkeys(acct["tokens"]))
            session.egress_events += 1
        if reason in ("chunked_egress_suspected", "chunked_egress_locked") \
                or reason.endswith(("_egress_budget_exceeded",
                                    "_egress_volume_exceeded",
                                    "_egress_numeric_exceeded",
                                    "_egress_short_exceeded",
                                    "_egress_finance_exceeded")):
            # Lock triggering scope(s) + bot + session: re-split remainder
            # escalates in any session (and, for global/tenant/unauth
            # scopes, from any bot in scope) until Wallace approval or
            # gate-clock window reset. Re-escalating while locked does
            # NOT extend locked_at — expiry stays consistent.
            lock_kinds = set(outcome.lock_scopes) | {"bot"}
            for b in budgets:
                if b["scope"] in lock_kinds and not b["locked"]:
                    b["locked"] = True
                    b["locked_at"] = now
            if not session.egress_locked:
                session.egress_locked = True
                session.egress_locked_at = now
            session.tainted = True
            session.tainted_by_egress = True
        session.record(event, verdict, reason, salt=self._audit_salt)
        scout_flag = self.scout.observe(event, verdict)
        return Decision(
            verdict=verdict,
            reason_code=reason,
            risk=risk,
            enforced=(self.mode == "enforce"),
            fast_path=outcome.fast_path,
            drift_score=drift,
            drift_signals=drift_signals,
            supervisor_reasons=supervisor_reasons,
            supervisor_is_mock=supervisor_is_mock,
            scout_flag=scout_flag,
            log_record=event.log_record(verdict, reason, salt=self._audit_salt),
            canonical_args=getattr(event, "_canonical_args", {}),
            canonical_target_host=getattr(event, "_canonical_host", None),
            canonical_target_path=event.target_path,
            network_verified=getattr(event, "_network_verified", False),
            pinned_ips=getattr(event, "_pinned_ips", []),
        )


def verdict_is_block(verdict: Verdict) -> bool:
    return verdict in (Verdict.REJECT, Verdict.ESCALATE)
