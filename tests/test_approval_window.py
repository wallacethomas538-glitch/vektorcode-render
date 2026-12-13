"""Approval Window tests (Wallace, 2026-12-12): approvals are real,
live, and server-side — never model-narrated or client-asserted.

Against a live in-process server with a tool password set: stage ->
pending feed shows the exact action -> authenticated Approve tap
executes live and returns real output -> receipts record approver.
Deny, replay, expiry, unauthenticated, altered-command, and
client-supplied approval claims are all refused.
"""
import hashlib
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import app
from vektor_cloud import bots


def _http(port, method, path, payload=None, cookie=None):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"}
    if cookie:
        headers["Cookie"] = cookie
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data, method=method,
        headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read() or b"{}"), resp.headers
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}"), exc.headers


class ApprovalWindowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.old_db, cls.old_state = app.DB, app.VEKTOR_STATE
        cls.old_pw = os.environ.get("VEKTORCODE_TOOL_PASSWORD")
        os.environ["VEKTORCODE_TOOL_PASSWORD"] = "test-owner-password"
        app.DB = Path(cls.tmp.name) / "test.db"
        app.VEKTOR_STATE = Path(cls.tmp.name) / "state"
        from tests._containment_fake import install
        cls._restore_sandbox = install(app)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()
        status, _, headers = _http(cls.port, "POST", "/api/login",
                                   {"password": "test-owner-password"})
        assert status == 204, status
        cls.cookie = headers["Set-Cookie"].split(";")[0]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        cls._restore_sandbox()
        app.DB, app.VEKTOR_STATE = cls.old_db, cls.old_state
        if cls.old_pw is None:
            os.environ.pop("VEKTORCODE_TOOL_PASSWORD", None)
        else:
            os.environ["VEKTORCODE_TOOL_PASSWORD"] = cls.old_pw
        cls.tmp.cleanup()

    def setUp(self):
        self.stub = object.__new__(app.Handler)
        self.stub.headers = {"Cookie": self.cookie}
        app._SHELL_APPROVALS.clear()
        app._SHELL_CALL_COUNTS.clear()
        bots._STAGED.clear()
        self.stub.save_setting("tools", ["shell"])
        self.stub.save_setting("kill_switch", False)
        self.sid = "window-test"

    def _stage_shell(self, command):
        res, _ = app.Handler._run_tool_call(
            self.stub, "run_shell", {"command": command}, self.sid)
        self.assertTrue(res.get("approval_required"), res)
        self.assertEqual(res.get("status"), "staged_for_approval")
        return res["approval_id"]

    def test_pending_feed_shows_exact_shell_and_bot(self):
        aid = self._stage_shell("echo exact-token-123")
        status, body, _ = _http(
            self.port, "POST", "/api/bots/dispatch",
            {"task": "research competitor pricing", "bot": "scout",
             "approved": True}, cookie=self.cookie)
        self.assertEqual(status, 200, body)
        # Client-supplied approved=true is ignored: still staged.
        self.assertEqual(body["status"], "staged_for_approval")
        self.assertFalse(body["executed"])
        status, body, _ = _http(self.port, "GET",
                                "/api/approvals/pending",
                                cookie=self.cookie)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["count"], 2)
        shell = [i for i in body["pending"] if i["kind"] == "shell"][0]
        self.assertEqual(shell["id"], aid)
        # F1: value-shaped tokens are masked in the approval feed; the
        # raw command's hash keeps the binding exact.
        self.assertEqual(shell["command"], "echo [REDACTED]")
        self.assertTrue(shell["command_redacted"])
        self.assertEqual(
            shell["command_sha256"],
            hashlib.sha256(b"echo exact-token-123").hexdigest())
        self.assertTrue(shell["fingerprint"])
        self.assertIn("run_shell", shell["staged_by"])
        self.assertGreater(shell["expires_in_s"], 0)
        bot = [i for i in body["pending"] if i["kind"] == "bot"][0]
        self.assertEqual(bot["bot"], "scout")
        self.assertEqual(bot["task"], "research competitor pricing")
        self.assertTrue(bot["fingerprint"])

    def test_approve_executes_live_with_receipts(self):
        aid = self._stage_shell("echo live-token-456")
        status, body, _ = _http(
            self.port, "POST", "/api/shell/approve",
            {"approval_id": aid, "approver": "forged-name",
             "approved": True}, cookie=self.cookie)
        self.assertEqual(status, 200, body)
        self.assertTrue(body["executed"])
        self.assertEqual(body["returncode"], 0)
        # F1: stdout passes the safe-output policy — the command's own
        # tokens never come back out, so the value is masked, not shown.
        self.assertNotIn("live-token-456", body["stdout"])
        self.assertIn("[REDACTED]", body["stdout"])
        self.assertEqual(body["command"], "echo [REDACTED]")
        self.assertTrue(body["command_redacted"])
        self.assertEqual(
            body["command_sha256"],
            hashlib.sha256(b"echo live-token-456").hexdigest())
        # Approver is the session identity, never the forged field.
        self.assertTrue(body["approver"].startswith("vc-auth:"))
        self.assertNotIn("forged", body["approver"])
        status, body, _ = _http(self.port, "GET",
                                "/api/approvals/receipts",
                                cookie=self.cookie)
        actions = [r["action"] for r in body["receipts"]]
        self.assertIn("shell_staged", actions)
        self.assertIn("shell_approved", actions)
        self.assertIn("shell_executed", actions)
        approved = [r for r in body["receipts"]
                    if r["action"] == "shell_approved"][0]
        self.assertTrue(
            approved["detail"]["approver"].startswith("vc-auth:"))

    def test_deny_never_runs_and_blocks_approve(self):
        aid = self._stage_shell("touch denied-marker.txt")
        status, body, _ = _http(self.port, "POST", "/api/shell/deny",
                                {"approval_id": aid},
                                cookie=self.cookie)
        self.assertEqual(status, 200, body)
        self.assertFalse(body["executed"])
        self.assertFalse(
            (app.VEKTOR_STATE / "sandbox" / "denied-marker.txt").exists())
        status, _, _ = _http(self.port, "POST", "/api/shell/approve",
                             {"approval_id": aid}, cookie=self.cookie)
        self.assertEqual(status, 409)

    def test_bot_deny_blocks_approve(self):
        status, body, _ = _http(
            self.port, "POST", "/api/bots/dispatch",
            {"task": "research supplier prices", "bot": "rook"},
            cookie=self.cookie)
        staged_id = body["staged_id"]
        status, body, _ = _http(self.port, "POST", "/api/bots/deny",
                                {"staged_id": staged_id},
                                cookie=self.cookie)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["status"], "denied")
        self.assertFalse(body["executed"])
        status, body, _ = _http(self.port, "POST", "/api/bots/approve",
                                {"staged_id": staged_id},
                                cookie=self.cookie)
        self.assertEqual(status, 409, body)
        self.assertFalse(body["executed"])

    def test_replay_expired_unauthenticated_altered_refused(self):
        aid = self._stage_shell("echo once-only")
        status, _, _ = _http(self.port, "POST", "/api/shell/approve",
                             {"approval_id": aid}, cookie=self.cookie)
        self.assertEqual(status, 200)
        status, _, _ = _http(self.port, "POST", "/api/shell/approve",
                             {"approval_id": aid}, cookie=self.cookie)
        self.assertEqual(status, 409)  # replay

        aid = self._stage_shell("echo too-late")
        app._SHELL_APPROVALS[aid]["expires"] = time.time() - 1
        status, _, _ = _http(self.port, "POST", "/api/shell/approve",
                             {"approval_id": aid}, cookie=self.cookie)
        self.assertEqual(status, 410)  # expired

        aid = self._stage_shell("echo needs-auth")
        status, _, _ = _http(self.port, "POST", "/api/shell/approve",
                             {"approval_id": aid})  # no cookie
        self.assertEqual(status, 401)  # unauthenticated
        status, _, _ = _http(self.port, "GET", "/api/approvals/pending")
        self.assertEqual(status, 401)

        # Altered command with a valid approval_id: refused, and the
        # staged original is untouched.
        res, _ = app.Handler._run_tool_call(
            self.stub, "run_shell",
            {"command": "echo altered", "approval_id": aid}, self.sid)
        self.assertFalse(res["ok"])
        self.assertIn("does not match", res["error"])

    def test_approve_refused_when_shell_disabled_after_staging(self):
        # P2 regression: stage with shell ON, disable shell in
        # Settings, then tap Approve — must refuse (403) and execute
        # NOTHING. The single-use approval is not consumed by the
        # refusal; re-enabling shell lets the same tap execute.
        aid = self._stage_shell("echo p2-marker > p2-marker.txt")
        self.stub.save_setting("tools", [])
        status, body, _ = _http(
            self.port, "POST", "/api/shell/approve",
            {"approval_id": aid}, cookie=self.cookie)
        self.assertEqual(status, 403, body)
        self.assertIn("disabled", body["error"].lower())
        self.assertFalse(body.get("executed", False))
        self.assertFalse(
            (app.VEKTOR_STATE / "sandbox" / "p2-marker.txt").exists())
        # Not consumed by the refusal: still staged, still pending.
        self.assertFalse(app._SHELL_APPROVALS[aid]["used"])
        status, body, _ = _http(self.port, "GET",
                                "/api/approvals/pending",
                                cookie=self.cookie)
        self.assertIn(aid, [i["id"] for i in body["pending"]])
        # Re-enable: the same approval now executes live.
        self.stub.save_setting("tools", ["shell"])
        status, body, _ = _http(
            self.port, "POST", "/api/shell/approve",
            {"approval_id": aid}, cookie=self.cookie)
        self.assertEqual(status, 200, body)
        self.assertTrue(body["executed"])
        self.assertTrue(
            (app.VEKTOR_STATE / "sandbox" / "p2-marker.txt").exists())

    def test_sandbox_exception_produces_failure_receipt(self):
        # Phase 4: the approve tap consumes the single-use approval,
        # then the sandbox raises unexpectedly. The handler must not
        # leak an unhandled exception: it returns a controlled 500,
        # writes shell_failed (visible in the approval receipts feed),
        # and the consumed approval still cannot be replayed.
        aid = self._stage_shell("echo should-not-claim-success")
        original_sandbox = app.Sandbox

        class ExplodingSandbox:
            def __init__(self, root):
                self.root = root

            def containment_status(self, refresh=False):
                return {"available": True, "reason": "test double",
                        "backend": "test", "checks": {}}

            def run(self, cmd, timeout=300):
                raise RuntimeError(
                    "launcher exploded token=sk-secretvalue123")

        app.Sandbox = ExplodingSandbox
        try:
            status, body, _ = _http(
                self.port, "POST", "/api/shell/approve",
                {"approval_id": aid}, cookie=self.cookie)
        finally:
            app.Sandbox = original_sandbox

        self.assertEqual(status, 500, body)
        self.assertFalse(body["ok"])
        self.assertFalse(body["executed"])
        self.assertEqual(body["approval_id"], aid)
        self.assertIn("Sandbox execution failed", body["error"])
        self.assertIn("RuntimeError", body["error"])
        self.assertNotIn("sk-secretvalue123", json.dumps(body))
        self.assertTrue(body["approver"].startswith("vc-auth:"))
        self.assertTrue(body["fingerprint"])
        expected_fingerprint = body["fingerprint"]
        self.assertTrue(app._SHELL_APPROVALS[aid]["used"])

        status, body, _ = _http(self.port, "GET",
                                "/api/approvals/receipts",
                                cookie=self.cookie)
        self.assertEqual(status, 200, body)
        failed = [r for r in body["receipts"]
                  if r["action"] == "shell_failed"
                  and r["detail"].get("approval_id") == aid]
        self.assertEqual(len(failed), 1, body["receipts"])
        detail = failed[0]["detail"]
        self.assertEqual(detail["approval_id"], aid)
        self.assertEqual(detail["fingerprint"], expected_fingerprint)
        self.assertIn("RuntimeError", detail["error"])
        self.assertNotIn("sk-secretvalue123", json.dumps(failed))

        # Single-use still holds after the failure: replay is refused.
        status, _, _ = _http(self.port, "POST", "/api/shell/approve",
                             {"approval_id": aid}, cookie=self.cookie)
        self.assertEqual(status, 409)

    def test_model_reissue_sandbox_exception_produces_failure_receipt(self):
        # Phase 4 companion seam: after a real approve tap sets the
        # approval approved (without running), the model-path consume
        # runs the sandbox. If that raises, the tool returns a
        # controlled error dict and writes shell_failed instead of
        # propagating the exception into chat handling.
        aid = self._stage_shell("echo model-path-failure")
        with app._SHELL_APPROVALS_LOCK:
            app._SHELL_APPROVALS[aid]["approved"] = True
            app._SHELL_APPROVALS[aid]["approver"] = "vc-auth:test"

        original_sandbox = app.Sandbox

        class ExplodingSandbox:
            def __init__(self, root):
                self.root = root

            def containment_status(self, refresh=False):
                return {"available": True, "reason": "test double",
                        "backend": "test", "checks": {}}

            def run(self, cmd, timeout=300):
                raise OSError("launcher missing")

        app.Sandbox = ExplodingSandbox
        try:
            res, entry = app.Handler._run_tool_call(
                self.stub, "run_shell",
                {"command": "echo model-path-failure",
                 "approval_id": aid}, self.sid)
        finally:
            app.Sandbox = original_sandbox

        self.assertEqual(entry, "run_shell")
        self.assertFalse(res["ok"])
        self.assertFalse(res["executed"])
        self.assertEqual(res["approval_id"], aid)
        self.assertIn("Sandbox execution failed", res["error"])
        self.assertIn("OSError", res["error"])
        self.assertTrue(app._SHELL_APPROVALS[aid]["used"])

        status, body, _ = _http(self.port, "GET",
                                "/api/approvals/receipts",
                                cookie=self.cookie)
        self.assertEqual(status, 200, body)
        failed = [r for r in body["receipts"]
                  if r["action"] == "shell_failed"
                  and r["detail"].get("approval_id") == aid]
        self.assertEqual(len(failed), 1, body["receipts"])
        self.assertEqual(failed[0]["detail"]["approval_id"], aid)


if __name__ == "__main__":
    unittest.main()
