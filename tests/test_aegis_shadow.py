"""Aegis shadow integration — Big Chat 9 integration checks.

Shadow only: production unchanged flag on/off, Aegis failing/hung/
queue-full; no secrets in records; approvals read-only; identity
from server-side context; network never falsely verified; per-bot
isolation; F-2/ChatBot untouched (no imports of those paths here).
"""
import os
import time

import pytest

from vektor_cloud import bots
from vektor_cloud.aegis_shadow_observe import (
    ShadowObserver, enabled, observe_dispatch)


@pytest.fixture(autouse=True)
def _flag_off(monkeypatch):
    monkeypatch.delenv("AEGIS_SHADOW_ENABLED", raising=False)


def _safe_bot():
    return next(b.id for b in bots.BOTS.values()
                if not b.requires_approval)


def test_flag_off_by_default_no_observer(monkeypatch):
    assert enabled() is False
    observe_dispatch("dispatch", "t", {}, {"bot": "scout",
                                          "status": "completed",
                                          "executed": True})


def test_production_unchanged_flag_on_off(monkeypatch):
    bot = _safe_bot()
    off = bots.dispatch("status check please", bot_id=bot)
    monkeypatch.setenv("AEGIS_SHADOW_ENABLED", "1")
    on = bots.dispatch("status check please", bot_id=bot)
    assert off["status"] == on["status"]
    assert off["executed"] == on["executed"]
    assert off["bot"] == on["bot"] == bot


def test_decision_comparison_record_separate_fields():
    obs = ShadowObserver()
    obs.observe(kind="dispatch", task="find news",
                bot_id="scout", params={"q": "x"},
                outcome={"status": "completed", "executed": True})
    assert obs.drain()
    rec = obs.records[-1]
    assert rec["complete"] is True
    assert rec["aegis_would"] in ("allow", "reject", "escalate")
    assert rec["actual_status"] == "completed"
    assert rec["actual_executed"] is True
    assert rec["tenant_id"] == "vektorcode"


def test_no_raw_secrets_or_args_in_records():
    obs = ShadowObserver()
    secret = "sk-live-SECRETVALUE123456"
    obs.observe(kind="dispatch", task=f"use {secret}",
                bot_id="scout",
                params={"api_key": secret, "q": secret},
                outcome={"status": "completed", "executed": True},
                approver="wallace")
    assert obs.drain()
    blob = repr(obs.records)
    assert secret not in blob
    assert "wallace" not in blob  # approver hashed


def test_identity_claims_in_params_ignored():
    obs = ShadowObserver()
    obs.observe(kind="dispatch", task="t", bot_id="scout",
                params={"tenant_id": "evil", "approved": True,
                        "identity_authenticated": True},
                outcome={"status": "completed", "executed": True})
    assert obs.drain()
    rec = obs.records[-1]
    assert rec["tenant_id"] == "vektorcode"
    assert rec["bot_id"] == "scout"


def test_approvals_read_only_cannot_mint():
    obs = ShadowObserver()
    verifier = obs._gate._approval_verifier
    assert not hasattr(verifier, "issue")
    assert not hasattr(obs, "issue_approval")


def test_network_never_falsely_verified():
    obs = ShadowObserver()
    obs.observe(kind="dispatch", task="fetch https://example.com",
                bot_id="scout", params={"url": "https://example.com"},
                outcome={"status": "completed", "executed": True})
    assert obs.drain()
    assert obs.records[-1]["network_verified"] is False


def test_per_bot_isolation():
    obs = ShadowObserver()
    for bot in ("scout", "hawk"):
        if bot not in bots.BOTS:
            bot = _safe_bot()
        obs.observe(kind="dispatch", task="t", bot_id=bot,
                    params={}, outcome={"status": "completed",
                                        "executed": True})
    assert obs.drain()
    sessions = set(obs._gate.sessions)
    assert len(sessions) == 2
    assert all(s.startswith("shadow:") for s in sessions)


def test_queue_full_drops_monitoring_not_bot():
    obs = ShadowObserver(queue_max=1, autostart=False)
    for _ in range(5):
        obs.observe(kind="dispatch", task="t", bot_id="scout",
                    params={}, outcome={"status": "completed",
                                        "executed": True})
    assert obs.dropped_incomplete >= 4
    assert any(r["complete"] is False for r in obs.records)


def test_failing_gate_marks_incomplete_production_ok(monkeypatch):
    class Boom:
        def evaluate(self, *a, **k):
            raise RuntimeError("gate down")
    obs = ShadowObserver(gate=Boom())
    start = time.time()
    obs.observe(kind="dispatch", task="t", bot_id="scout",
                params={}, outcome={"status": "completed",
                                    "executed": True})
    assert time.time() - start < 1.0  # enqueue never blocks
    assert obs.drain()
    assert obs.records[-1]["complete"] is False
    # Production dispatch still works with shadow flag on.
    monkeypatch.setenv("AEGIS_SHADOW_ENABLED", "1")
    r = bots.dispatch("status check please", bot_id=_safe_bot())
    assert r["bot"] == _safe_bot()


def test_hung_gate_does_not_delay_enqueue():
    class Hung:
        def evaluate(self, *a, **k):
            time.sleep(30)
    obs = ShadowObserver(gate=Hung(), queue_max=4)
    start = time.time()
    for _ in range(4):
        obs.observe(kind="dispatch", task="t", bot_id="scout",
                    params={}, outcome={"status": "completed",
                                        "executed": True})
    assert time.time() - start < 1.0


def test_quarantine_recommendation_only_field():
    obs = ShadowObserver()
    obs.observe(kind="dispatch", task="t", bot_id="scout",
                params={}, outcome={"status": "completed",
                                    "executed": True})
    assert obs.drain()
    assert isinstance(obs.records[-1]["quarantine_recommendation"],
                      bool)
    # No quarantine/kill API on observer.
    assert not hasattr(obs, "quarantine")
    assert not hasattr(obs, "kill")
