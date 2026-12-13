# -*- coding: utf-8 -*-
"""Phase 4 remediation F4/F5 — bounded bot results and staged cleanup.

F4 acceptance:
1. The raw bot `result` object is never returned by the external
   payload (chat/API/receipts).
2. Oversized, deeply nested, and secret-bearing results are bounded
   recursively before persistence and response.
3. Useful contract fields survive (keys/values of normal results), and
   the receipt copy is bounded too.

F5 acceptance:
4. Expired/terminal staged records are purged in bounded fashion.
5. Active (still-runnable) records are never purged.
6. The store is hard-capped; staging refuses at the active ceiling.
7. Consumed/denied records drop their task payload immediately.
"""
import json

import pytest

from vektor_cloud import bots

FAKE = "FAKESECRETVALUE123456"


def _bot(work, **overrides):
    fields = dict(id="probe", name="Probe", lane="Test",
                  description="test bot", kind="tool", risk="low",
                  requires_approval=False, capabilities=("probe",),
                  tools=(), backend=(), work=work)
    fields.update(overrides)
    return bots.Bot(**fields)


def _sink(log):
    def sink(action, detail, sensitive=False, approved=False):
        log.append((action, detail))
        return "rid-" + str(len(log))
    return sink


def _run(work, params=None, **overrides):
    log = []
    bot = _bot(work, **overrides)
    payload = bots._execute("probe task", bot, params or {}, "route",
                            "gate", approved=False, approver=None,
                            sink=_sink(log))
    return payload, log


# --- F4: raw results -------------------------------------------------------

def test_raw_result_object_never_leaves_execute():
    def work(ctx, task, params):
        return {"status": "completed",
                "summary": "ok",
                "secret": params["token"],
                "nested": {"deeper": [{"value": params["token"]}]}}

    payload, log = _run(work, params={"token": FAKE})
    blob = json.dumps(payload)
    assert FAKE not in blob
    assert "[REDACTED]" in blob
    assert payload["executed"] is True
    # The external payload is JSON data, not the internal object.
    assert isinstance(payload["result"], (dict, list))
    assert "raw" not in json.dumps(log)


def test_shaped_secret_in_result_is_redacted():
    payload, _log = _run(
        lambda ctx, task, params: {
            "status": "completed",
            "detail": "Authorization: Bearer sk-livesecret123456"})
    blob = json.dumps(payload)
    assert "sk-livesecret123456" not in blob
    assert "[REDACTED]" in blob


def test_audit_digest_is_not_mangled_by_sanitization():
    """sha256 digests are contract/audit data, not secrets — bound
    them if huge, never mask them."""
    digest = "a1" * 32
    payload, _log = _run(
        lambda ctx, task, params: {"status": "completed",
                                   "sha256": digest,
                                   "path": "/work/report.csv"})
    assert payload["result"]["sha256"] == digest
    assert payload["result"]["path"] == "/work/report.csv"


def test_deep_nesting_is_truncated_recursively():
    nested = "leaf"
    for _ in range(40):
        nested = {"child": nested}
    payload, _log = _run(
        lambda ctx, task, params: {"status": "completed",
                                   "payload": nested})
    depth = 0
    node = payload["result"]["payload"]
    while isinstance(node, dict):
        depth += 1
        node = node.get("child")
        assert depth < 20, "depth cap not enforced"
    assert node == bots._TRUNCATED


def test_long_strings_are_capped():
    payload, _log = _run(
        lambda ctx, task, params: {"status": "completed",
                                   "detail": "x" * 50000})
    assert len(payload["result"]["detail"]) <= (
        bots.RESULT_VIEW_MAX_STR_CHARS)


def test_long_lists_and_dicts_are_capped():
    payload, _log = _run(
        lambda ctx, task, params: {
            "status": "completed",
            "items": ["item-%d" % i for i in range(500)],
            "many": {"k%d" % i: i for i in range(500)}})
    assert len(payload["result"]["items"]) == bots.RESULT_VIEW_MAX_ITEMS + 1
    assert payload["result"]["items"][-1] == bots._TRUNCATED
    assert len(payload["result"]["many"]) <= bots.RESULT_VIEW_MAX_ITEMS + 1


def test_total_payload_cap_enforced():
    wide = {"k%d" % i: "y" * 1500 for i in range(60)}
    payload, log = _run(
        lambda ctx, task, params: {"status": "completed", **wide})
    assert len(json.dumps(payload["result"])) <= (
        bots.RESULT_VIEW_MAX_TOTAL_CHARS + 1000)
    assert payload["result"].get("note") or (
        payload["result"].get("detail") == bots._TRUNCATED)


def test_receipt_copy_is_bounded_and_sanitized():
    def work(ctx, task, params):
        return {"status": "completed", "summary": FAKE,
                "findings": [{"message": FAKE * 100}] * 80}

    _payload, log = _run(work)
    assert log, "no receipt issued"
    detail = json.dumps(log[0][1])
    assert FAKE not in detail
    assert len(detail) < bots.RESULT_VIEW_MAX_TOTAL_CHARS + 5000


def test_non_json_values_are_stringified_not_passed_through():
    class Opaque:
        def __str__(self):
            return "opaque-object"

    payload, _log = _run(
        lambda ctx, task, params: {"status": "completed",
                                   "opaque": Opaque(),
                                   "raw_bytes": b"\x00\x01secretish"})
    assert payload["result"]["opaque"] == "opaque-object"
    assert isinstance(payload["result"]["raw_bytes"], str)


def test_bounded_view_keeps_normal_contract_shape():
    view = bots._bounded_result_view(
        {"status": "completed", "quarantine_partial": [
            {"path": "/tmp/x", "reasons": ["eicar"]}],
         "count": 3, "ok": True, "none": None})
    assert view["status"] == "completed"
    assert view["quarantine_partial"][0]["path"] == "/tmp/x"
    assert view["count"] == 3 and view["ok"] is True and view["none"] is None


# --- F5: staged retention --------------------------------------------------

def _record(staged_id, *, created, expires, used=False, denied=False,
            task="t", denied_at=None):
    return {"id": staged_id, "task": task, "bot": "echo", "params": {},
            "fingerprint": "f" * 64, "route": "r", "gate": "g",
            "created": created, "expires": expires, "approved": used,
            "approver": None, "used": used, "denied": denied,
            "denied_by": None, "denied_at": denied_at}


@pytest.fixture
def staged_store():
    with bots._STAGED_LOCK:
        bots._STAGED.clear()
    yield
    with bots._STAGED_LOCK:
        bots._STAGED.clear()


def test_documented_retention_constants_exist():
    assert bots.STAGED_TERMINAL_RETENTION_SECONDS > 0
    assert bots.STAGED_MAX_RECORDS > 0
    assert bots.STAGED_MAX_ACTIVE > 0
    assert bots.STAGED_MAX_ACTIVE <= bots.STAGED_MAX_RECORDS


def test_expired_and_terminal_records_are_purged(staged_store):
    now = 1_000_000.0
    old = now - bots.STAGED_TERMINAL_RETENTION_SECONDS - 10
    with bots._STAGED_LOCK:
        bots._STAGED["used"] = _record("used", created=old, expires=old,
                                       used=True)
        bots._STAGED["denied"] = _record("denied", created=old,
                                         expires=old + 500, denied=True,
                                         denied_at=old)
        bots._STAGED["expired"] = _record("expired", created=old,
                                          expires=old + 5)
        bots._STAGED["active"] = _record("active", created=now,
                                         expires=now + 300)
    bots.purge_staged(now)
    with bots._STAGED_LOCK:
        assert set(bots._STAGED) == {"active"}


def test_active_records_are_never_purged(staged_store):
    now = 1_000_000.0
    with bots._STAGED_LOCK:
        bots._STAGED["live"] = _record("live", created=now - 10,
                                       expires=now + 300)
    for offset in range(20):
        bots.purge_staged(now + offset)
    with bots._STAGED_LOCK:
        assert "live" in bots._STAGED


def test_record_ceiling_drops_oldest_terminal_first(staged_store):
    now = 1_000_000.0
    total = bots.STAGED_MAX_RECORDS + 40
    with bots._STAGED_LOCK:
        for index in range(total):
            staged_id = "old-%03d" % index
            bots._STAGED[staged_id] = _record(
                staged_id, created=now - 5000 + index,
                expires=now - 1000 + index, used=True)
        bots._STAGED["live"] = _record("live", created=now,
                                       expires=now + 300)
    bots.purge_staged(now)
    with bots._STAGED_LOCK:
        assert len(bots._STAGED) <= bots.STAGED_MAX_RECORDS
        assert "live" in bots._STAGED
        # Oldest terminal records went first.
        assert "old-000" not in bots._STAGED


def test_staging_refused_at_active_ceiling(staged_store, monkeypatch):
    monkeypatch.setattr(bots, "STAGED_MAX_ACTIVE", 1)
    now = 1_000_000.0
    monkeypatch.setattr(bots.time, "time", lambda: now)
    with bots._STAGED_LOCK:
        bots._STAGED["live"] = _record("live", created=now,
                                       expires=now + 300)
    echo = bots.BOTS["echo"]
    assert bots._stage("task", echo, {}, "r", "g") is None
    outcome = bots.dispatch("draft an email to the customer",
                            bot_id="echo", receipt_sink=_sink([]))
    assert outcome["status"] == "refused"
    assert outcome["executed"] is False
    assert "too many pending approvals" in outcome["reason"]


def test_consumed_and_denied_records_drop_payload(
        staged_store, monkeypatch):
    now = 1_000_000.0
    monkeypatch.setattr(bots.time, "time", lambda: now)
    with bots._STAGED_LOCK:
        bots._STAGED["denied"] = _record("denied", created=now,
                                         expires=now + 300,
                                         task="secret task text")
        bots._STAGED["used"] = _record("used", created=now,
                                       expires=now + 300,
                                       task="secret task text")
    from tests.test_bots import TEST_APPROVER  # shared constant

    # Deny path: payload dropped, record kept terminal.
    denied = bots.deny_staged("denied", TEST_APPROVER,
                              receipt_sink=_sink([]))
    assert denied["http_status"] == 200, denied
    with bots._STAGED_LOCK:
        assert bots._STAGED["denied"]["task"] == ""
        assert bots._STAGED["denied"]["params"] == {}
        assert bots._STAGED["denied"]["denied"] is True

    # Approve path: real staged record, execution stubbed at the
    # module seam so the test is about record retention, not work.
    echo = bots.BOTS["echo"]
    record = bots._stage("secret task text", echo, {"token": FAKE},
                         "r", "g")
    assert record is not None
    monkeypatch.setattr(
        bots, "_execute",
        lambda *a, **k: {"status": "completed", "result": None,
                         "result_summary": "", "result_detail": "",
                         "receipts": [], "executed": True})
    approved = bots.approve_staged(record["id"], TEST_APPROVER,
                                   receipt_sink=_sink([]))
    assert approved["executed"] is True, approved
    with bots._STAGED_LOCK:
        assert bots._STAGED[record["id"]]["task"] == ""
        assert bots._STAGED[record["id"]]["params"] == {}

def test_dict_keys_sanitized():
    from vektor_cloud.bots import _bounded_result_view
    view = _bounded_result_view({"sk-livesecret123": {"token=abc123456": 1}},
                                needles=("caller-secret-99",))
    blob = str(view)
    assert "sk-livesecret123" not in blob and "abc123456" not in blob
    view2 = _bounded_result_view({"caller-secret-99": 1},
                                 needles=("caller-secret-99",))
    assert "caller-secret-99" not in str(view2)
