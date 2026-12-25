"""Aegis shadow records endpoint — authenticated read-only visibility.

Shadow records were in-memory with no read path (blind observation
window). GET /api/aegis/shadow returns counts + recent hashed records
to an authenticated session only; flag off returns disabled status
and creates no observer. No production behavior change.
"""
import json
import os
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import app
from vektor_cloud import aegis_shadow_observe as shadow
from vektor_cloud.aegis_shadow_observe import ShadowObserver


@pytest.fixture()
def server(monkeypatch):
    monkeypatch.setenv("VEKTORCODE_TOOL_PASSWORD", "test-owner-password")
    monkeypatch.delenv("AEGIS_SHADOW_ENABLED", raising=False)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()
    thread.join(timeout=5)


@pytest.fixture()
def cookie():
    return f"{app.AUTH_COOKIE}={app.issue_auth_token()}"


def _get(port, path, cookie=None):
    headers = {"Cookie": cookie} if cookie else {}
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}",
                                 headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _inject(monkeypatch, obs):
    monkeypatch.setattr(shadow, "_OBSERVER", obs)


def test_auth_required(server):
    status, body = _get(server, "/api/aegis/shadow")
    assert status == 401
    assert body["ok"] is False
    # Old unsigned literal cookie is rejected, same as everywhere.
    status, _ = _get(server, "/api/aegis/shadow",
                     cookie=f"{app.AUTH_COOKIE}=1")
    assert status == 401


def test_flag_off_returns_disabled_and_creates_no_observer(
        server, cookie, monkeypatch):
    _inject(monkeypatch, None)
    status, body = _get(server, "/api/aegis/shadow", cookie=cookie)
    assert status == 200
    assert body["shadow"]["enabled"] is False
    assert body["shadow"]["status"] == "disabled"
    assert body["shadow"]["recent_records"] == []
    assert shadow._OBSERVER is None  # read created nothing


def test_counts_and_recent_records(server, cookie, monkeypatch):
    monkeypatch.setenv("AEGIS_SHADOW_ENABLED", "1")
    obs = ShadowObserver()
    _inject(monkeypatch, obs)
    for i in range(3):
        obs.observe(kind="dispatch", task=f"task {i}", bot_id="scout",
                    params={"q": i},
                    outcome={"status": "completed", "executed": True})
    assert obs.drain()
    # One incomplete record, as a queue-full drop would leave.
    with obs._lock:
        obs.dropped_incomplete += 1
        obs._append({"complete": False, "reason": "queue_full_or_error",
                     "kind": "dispatch", "bot_id": "scout"})
    status, body = _get(server, "/api/aegis/shadow?limit=2",
                        cookie=cookie)
    assert status == 200
    s = body["shadow"]
    assert s["enabled"] is True
    assert s["records_total"] == 4
    assert s["incomplete_count"] == 1
    assert s["dropped"] == 1
    assert s["queue_depth"] == 0
    assert s["supervisor_timeouts"] == 0
    assert sum(s["would"].values()) == 3
    assert set(s["would"]) == {"allow", "reject", "escalate"}
    assert len(s["recent_records"]) == 2  # limit honored
    rec = s["recent_records"][-1]
    assert rec["complete"] is False


def test_no_secret_leakage(server, cookie, monkeypatch):
    monkeypatch.setenv("AEGIS_SHADOW_ENABLED", "1")
    obs = ShadowObserver()
    _inject(monkeypatch, obs)
    secret = "sk-test-SECRETVALUE1234567890"
    obs.observe(kind="dispatch", task=f"use {secret}", bot_id="scout",
                params={"api_key": secret},
                outcome={"status": "completed", "executed": True},
                approver="wallace")
    assert obs.drain()
    status, body = _get(server, "/api/aegis/shadow", cookie=cookie)
    assert status == 200
    blob = json.dumps(body)
    assert secret not in blob
    assert "wallace" not in blob  # approver hashed at observe time


def test_summary_limit_clamped(monkeypatch):
    monkeypatch.delenv("AEGIS_SHADOW_ENABLED", raising=False)
    obs = ShadowObserver()
    assert obs.summary(limit="garbage")["recent_records"] == []
    assert obs.summary(limit=99999)["enabled"] is True
    assert shadow.shadow_summary()["enabled"] is False
