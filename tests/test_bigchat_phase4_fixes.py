# -*- coding: utf-8 -*-
"""Big Chat Phase 4 re-review fixes: shell secret redaction, persona
registry validation, persona audit attempted-vs-completed, antivirus
renameat2 fallback fail-closed."""
import io
import json
import os
import stat as statmod

import pytest

import app
from vektor_cloud import personas as persona_system
from vektor_cloud import vektorbot_antivirus as av

FAKE = "FAKESECRETVALUE123456"


@pytest.fixture
def chat_env(monkeypatch, tmp_path):
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    monkeypatch.setattr(app, "DB", tmp_path / "test.db")
    monkeypatch.setattr(app, "VEKTOR_STATE", tmp_path / "state")
    monkeypatch.setenv("GROQ_KEYS", "k-test")
    monkeypatch.setitem(app.KEY_POOLS, "groq", ["k-test"])
    monkeypatch.setitem(app.KEY_INDEX, "groq", 0)
    from tests._containment_fake import install
    restore = install(app)
    yield tmp_path
    restore()


def make_handler(body):
    h = app.Handler.__new__(app.Handler)
    h.path = "/api/chat"
    h.command = "POST"
    raw = json.dumps(body).encode()
    h.rfile = io.BytesIO(raw)
    h.headers = {"Content-Length": str(len(raw))}
    h.wfile = io.BytesIO()
    h._status = None
    h.send_response = lambda status, message=None: setattr(h, "_status", status)
    h.send_header = lambda key, value: None
    h.end_headers = lambda: None
    h.send_error = lambda code, message=None: setattr(h, "_status", code)
    return h


class FakeResponse:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode()
        self.headers = {"Content-Type": "application/json"}

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _receipts(action):
    rows = []
    for r in app.store().list_receipts(100):
        if r.get("action") == action:
            d = r["detail"]
            rows.append(json.loads(d) if isinstance(d, str) else d)
    return rows


# --- P1 shell secret -------------------------------------------------------

def test_receipt_redacts_secret_inside_command(chat_env):
    app.receipt("shell_failed",
                {"approval_id": "aid-1", "fingerprint": "a" * 64,
                 "command": f"curl -H 'Authorization: Bearer {FAKE}' x "
                            f"API_KEY={FAKE} password={FAKE}"},
                True, True)
    rows = _receipts("shell_failed")
    assert len(rows) == 1
    blob = json.dumps(rows)
    assert FAKE not in blob
    assert "[REDACTED]" in blob
    assert rows[0]["approval_id"] == "aid-1"
    assert rows[0]["fingerprint"] == "a" * 64


def test_shell_failure_http_and_receipt_no_secret(chat_env, monkeypatch):
    # Model-path seam: staged+approved, sandbox explodes, command
    # itself carries the fake secret.
    monkeypatch.delenv("VEKTORCODE_TOOL_PASSWORD", raising=False)
    stub = object.__new__(app.Handler)
    stub.headers = {}
    stub.save_setting("tools", ["shell"])
    stub.save_setting("kill_switch", False)
    app._SHELL_APPROVALS.clear()
    app._SHELL_CALL_COUNTS.clear()
    cmd = f"echo token={FAKE}"
    res, _ = app.Handler._run_tool_call(
        stub, "run_shell", {"command": cmd}, "s1")
    aid = res["approval_id"]
    with app._SHELL_APPROVALS_LOCK:
        app._SHELL_APPROVALS[aid]["approved"] = True
        app._SHELL_APPROVALS[aid]["approver"] = "vc-auth:test"

    class Exploding:
        def __init__(self, root):
            pass

        def containment_status(self, refresh=False):
            return {"available": True, "reason": "test double",
                    "backend": "test", "checks": {}}

        def run(self, c, timeout=300):
            raise OSError(f"boom {FAKE}")

    monkeypatch.setattr(app, "Sandbox", Exploding)
    res, _ = app.Handler._run_tool_call(
        stub, "run_shell", {"command": cmd, "approval_id": aid}, "s1")
    assert res["ok"] is False
    assert FAKE not in json.dumps(res)
    failed = [d for d in _receipts("shell_failed")
              if d.get("approval_id") == aid]
    assert len(failed) == 1
    assert FAKE not in json.dumps(failed)
    # Staged receipt also persisted without the secret.
    assert FAKE not in json.dumps(_receipts("shell_staged"))


# --- P2 persona registry validation ---------------------------------------

@pytest.mark.parametrize("baseline", [
    {"operational_mandates": "not-a-list"},
    {"operational_mandates": ["ok", 7]},
    {"core_suite": "VektùrCode"},
    {"core_suite": [None]},
    {"company": 42},
    "not-a-dict",
])
def test_malformed_baseline_rejected_cleanly(tmp_path, baseline):
    cfg = tmp_path / "p.json"
    cfg.write_text(json.dumps({
        "brand_baseline": baseline,
        "personas": {"CLOSER": {"role": "r", "system_prompt": "x"}}}),
        encoding="utf-8")
    with pytest.raises(persona_system.PersonaRegistryError):
        persona_system.load_registry(cfg)
    with pytest.raises(persona_system.PersonaRegistryError):
        persona_system.build_agent_system_prompt("CLOSER", cfg)


def test_valid_baseline_still_builds(tmp_path):
    cfg = tmp_path / "p.json"
    cfg.write_text(json.dumps({
        "brand_baseline": {"operational_mandates": ["be honest"],
                           "core_suite": ["VektùrCode"]},
        "personas": {"CLOSER": {"role": "r", "system_prompt": "x"}}}),
        encoding="utf-8")
    name, prompt = persona_system.build_agent_system_prompt("closer", cfg)
    assert name == "CLOSER" and "be honest" in prompt


# --- P2 persona audit attempted vs completed ------------------------------

def test_persona_failure_leaves_attempted_not_completed(
        chat_env, monkeypatch):
    def boom(req, timeout=120):
        raise OSError("provider down")
    monkeypatch.setattr(app, "urlopen", boom)
    # Only groq candidate: no fallback providers configured.
    monkeypatch.setattr(app, "FALLBACK_ORDER", [])
    h = make_handler({
        "messages": [{"role": "user", "content": "hi"}],
        "model": "groq", "persona": "CLOSER",
        "session_id": "persona-fail-test"})
    h.do_POST()
    assert h._status != 200
    assert _receipts("persona_chat") == []
    attempted = _receipts("persona_chat_attempted")
    assert len(attempted) == 1
    assert attempted[0]["status"] == "attempted"
    assert attempted[0]["persona"] == "CLOSER"


def test_persona_success_leaves_completed(chat_env, monkeypatch):
    monkeypatch.setattr(
        app, "urlopen",
        lambda req, timeout=120: FakeResponse(
            {"choices": [{"message": {"role": "assistant",
                                      "content": "ok"}}]}))
    h = make_handler({
        "messages": [{"role": "user", "content": "hi"}],
        "model": "groq", "persona": "CLOSER",
        "session_id": "persona-ok-test"})
    h.do_POST()
    assert h._status == 200
    done = _receipts("persona_chat")
    assert len(done) == 1
    assert done[0]["status"] == "completed"
    assert done[0]["model"].startswith("groq:")


# --- P1 antivirus fallback race -------------------------------------------

def _stage(tmp_path, content=b"verified-bytes"):
    dest_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    stage_fd, stage_name, _ = av._make_private_stage(dest_fd)
    dfd = os.open(av._STAGED_NAME,
                  os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600,
                  dir_fd=stage_fd)
    os.write(dfd, content)
    os.fsync(dfd)
    return dest_fd, stage_fd, stage_name, dfd


def test_renameat2_fallback_refuses_nonprivate_stage(tmp_path, monkeypatch):
    dest_fd, stage_fd, stage_name, dfd = _stage(tmp_path)
    try:
        os.fchmod(stage_fd, 0o777)  # privacy lost: untrusted could swap
        monkeypatch.setattr(
            av, "_linkat_empty_path",
            lambda *a: (_ for _ in ()).throw(
                av.LinkatUnavailableError("test")))
        with pytest.raises(PermissionError):
            av._place_staged(dfd, stage_fd, dest_fd, "placed.bin")
        assert not (tmp_path / "placed.bin").exists()
    finally:
        os.close(dfd); os.close(stage_fd); os.close(dest_fd)


def test_renameat2_fallback_substitution_rolled_back(tmp_path, monkeypatch):
    dest_fd, stage_fd, stage_name, dfd = _stage(tmp_path)
    real = av._renameat2_noreplace
    swapped = {"done": False}

    def swap_then_rename(src_fd, src, dst_fd, dst):
        # Adversary replaces staging name between identity check and
        # rename (only on the placement rename, not the rollback).
        if not swapped["done"] and src == av._STAGED_NAME:
            swapped["done"] = True
            os.unlink(av._STAGED_NAME, dir_fd=stage_fd)
            fd = os.open(av._STAGED_NAME,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600,
                         dir_fd=stage_fd)
            os.write(fd, b"substitute")
            os.close(fd)
        return real(src_fd, src, dst_fd, dst)

    try:
        monkeypatch.setattr(
            av, "_linkat_empty_path",
            lambda *a: (_ for _ in ()).throw(
                av.LinkatUnavailableError("test")))
        monkeypatch.setattr(av, "_renameat2_noreplace", swap_then_rename)
        with pytest.raises(PermissionError):
            av._place_staged(dfd, stage_fd, dest_fd, "placed.bin")
        assert swapped["done"]
        assert not (tmp_path / "placed.bin").exists()
    finally:
        os.close(dfd); os.close(stage_fd); os.close(dest_fd)


def test_renameat2_fallback_private_stage_places(tmp_path, monkeypatch):
    dest_fd, stage_fd, stage_name, dfd = _stage(tmp_path)
    try:
        assert statmod.S_IMODE(os.fstat(stage_fd).st_mode) == 0o700
        monkeypatch.setattr(
            av, "_linkat_empty_path",
            lambda *a: (_ for _ in ()).throw(
                av.LinkatUnavailableError("test")))
        assert av._place_staged(
            dfd, stage_fd, dest_fd, "placed.bin") == "renameat2"
        assert (tmp_path / "placed.bin").read_bytes() == b"verified-bytes"
    finally:
        os.close(dfd); os.close(stage_fd); os.close(dest_fd)
