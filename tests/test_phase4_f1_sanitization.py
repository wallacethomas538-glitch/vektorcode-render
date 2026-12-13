# -*- coding: utf-8 -*-
"""Phase 4 remediation F1 — centralized secret-safe text policy.

Acceptance map (Big Chat brief, 2026-12-13):
1. Bare secret-like values are not persisted or returned.
2. Labeled credentials are redacted.
3. Exception messages cannot reintroduce command secrets.
4. Failed and successful approval responses follow the same policy.
5. Receipt storage and UI responses are independently tested.
6. Existing approval-window and replay protections still pass
   (tests/test_approval_window.py, run in the same suite).
"""
import json

import pytest

import app
from vektor_cloud import secretsafe

FAKE = "FAKESECRETVALUE123456"


@pytest.fixture
def shell_env(monkeypatch, tmp_path):
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    monkeypatch.delenv("VEKTORCODE_TOOL_PASSWORD", raising=False)
    monkeypatch.setattr(app, "DB", tmp_path / "test.db")
    monkeypatch.setattr(app, "VEKTOR_STATE", tmp_path / "state")
    from tests._containment_fake import install
    restore = install(app)
    app._SHELL_APPROVALS.clear()
    app._SHELL_CALL_COUNTS.clear()
    yield tmp_path
    restore()


def _stub_handler():
    stub = object.__new__(app.Handler)
    stub.headers = {}
    stub.save_setting("tools", ["shell"])
    stub.save_setting("kill_switch", False)
    return stub


def _receipts(action):
    rows = []
    for row in app.store().list_receipts(200):
        if row.get("action") == action:
            detail = row["detail"]
            rows.append(json.loads(detail) if isinstance(detail, str)
                        else detail)
    return rows


# 1. Bare secret-like values -------------------------------------------------

def test_bare_secret_masked_in_command_echo():
    echo = secretsafe.command_echo(f"echo {FAKE}")
    assert FAKE not in echo["command"]
    assert echo["command"] == "echo [REDACTED]"
    assert echo["command_redacted"] is True
    # The binding is not corrupted: the hash is of the RAW command.
    assert echo["command_sha256"] == secretsafe.command_echo(
        f"echo {FAKE}")["command_sha256"]
    assert echo["command_sha256"] != secretsafe.command_echo(
        "echo other")["command_sha256"]


def test_reviewer_repro_not_persisted(shell_env):
    app.receipt("shell_staged", {"command": f"echo {FAKE}",
                                 "approval_id": "aid-1"}, True)
    blob = json.dumps(_receipts("shell_staged"))
    assert FAKE not in blob


def test_readable_commands_survive_masking():
    for command in ("echo pending", "touch staged-marker.txt",
                    "ls -la /work"):
        assert secretsafe.scrub_command(command) == command


# 2. Labeled credentials -----------------------------------------------------

@pytest.mark.parametrize("command", [
    "curl -H 'Authorization: Bearer sk-livesecret123' u",
    "deploy API_KEY=SECRETVALUE99",
    "login password=hunter2hunter2",
    f"echo token={FAKE}",
])
def test_labeled_credentials_redacted(command):
    masked = secretsafe.scrub_command(command)
    for value in ("sk-livesecret123", "SECRETVALUE99",
                  "hunter2hunter2", FAKE):
        assert value not in masked


# 3. Exception messages ------------------------------------------------------

def test_exception_cannot_reintroduce_command_values():
    command = f"echo token={FAKE} ALSOBAREVALUE77"
    message = f"OSError: could not run {FAKE} or ALSOBAREVALUE77"
    cleaned = app._scrub_command_tokens(message, command)
    assert FAKE not in cleaned
    assert "ALSOBAREVALUE77" not in cleaned


def test_output_policy_scrubs_stdout_stderr():
    command = f"echo {FAKE}"
    for stream in (f"{FAKE}\n", f"error: {FAKE} failed\n"):
        cleaned = secretsafe.sanitize_output(stream, command)
        assert FAKE not in cleaned
        assert "[REDACTED]" in cleaned


def test_output_policy_strips_control_sequences_and_caps():
    cleaned = secretsafe.sanitize_output(
        "\x1b[31mred\x1b[0m" + "x" * 50, "true", cap=10)
    assert "\x1b" not in cleaned
    assert cleaned.endswith("[truncated]")


# 4./5. Same policy on failure and success; receipt + UI separately ----------

def test_failure_and_success_share_one_policy(shell_env):
    stub = _stub_handler()
    command = f"echo {FAKE}"

    # Success path through the real (contained) sandbox.
    staged, _ = app.Handler._run_tool_call(
        stub, "run_shell", {"command": command}, "s1")
    assert FAKE not in json.dumps(staged)          # UI response
    aid = staged["approval_id"]
    with app._SHELL_APPROVALS_LOCK:
        app._SHELL_APPROVALS[aid]["approved"] = True
        app._SHELL_APPROVALS[aid]["approver"] = "vc-auth:test"
    result, _ = app.Handler._run_tool_call(
        stub, "run_shell", {"command": command, "approval_id": aid}, "s1")
    if result.get("containment_refused") or "disabled" in str(
            result.get("error", "")):
        pytest.skip("sandbox containment unavailable on this host")
    assert result["ok"] is True
    assert FAKE not in json.dumps(result)
    assert FAKE not in json.dumps(_receipts("shell_staged"))
    assert FAKE not in json.dumps(_receipts("shell_executed"))

    # Failure path: sandbox raises with the value in the message.
    staged2, _ = app.Handler._run_tool_call(
        stub, "run_shell", {"command": command}, "s1")
    aid2 = staged2["approval_id"]
    with app._SHELL_APPROVALS_LOCK:
        app._SHELL_APPROVALS[aid2]["approved"] = True
        app._SHELL_APPROVALS[aid2]["approver"] = "vc-auth:test"

    original = app.Sandbox

    class Boom:
        def __init__(self, root):
            pass

        def containment_status(self, refresh=False):
            return {"available": True, "reason": "test", "backend": "t",
                    "checks": {}}

        def run(self, cmd, timeout=300):
            raise OSError(f"launcher died on {FAKE}")

    app.Sandbox = Boom
    try:
        failure, _ = app.Handler._run_tool_call(
            stub, "run_shell", {"command": command,
                                "approval_id": aid2}, "s1")
    finally:
        app.Sandbox = original
    assert failure["executed"] is False
    assert FAKE not in json.dumps(failure)
    failed = [d for d in _receipts("shell_failed")
              if d.get("approval_id") == aid2]
    assert len(failed) == 1
    assert FAKE not in json.dumps(failed)

    # The approval feed (UI) is masked too — same policy, same value.
    pending = app._shell_pending_items()
    assert all(FAKE not in json.dumps(item) for item in pending)


def test_approval_verification_uses_raw_command(shell_env):
    """Masking must not corrupt fingerprint binding or execution."""
    stub = _stub_handler()
    command = f"echo {FAKE}"
    staged, _ = app.Handler._run_tool_call(
        stub, "run_shell", {"command": command}, "s1")
    aid = staged["approval_id"]
    with app._SHELL_APPROVALS_LOCK:
        record = app._SHELL_APPROVALS[aid]
        raw = record["command"]
        fingerprint = record["fingerprint"]
    assert raw == command                      # raw is kept for binding
    assert app._shell_fingerprint(raw, "s1") == fingerprint

    # A different command does not verify against this approval.
    with app._SHELL_APPROVALS_LOCK:
        app._SHELL_APPROVALS[aid]["approved"] = True
        app._SHELL_APPROVALS[aid]["approver"] = "vc-auth:test"
    other, _ = app.Handler._run_tool_call(
        stub, "run_shell", {"command": "echo different-token-987",
                            "approval_id": aid}, "s1")
    assert other["ok"] is False
    assert "does not match" in other["error"]
