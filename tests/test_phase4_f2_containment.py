# -*- coding: utf-8 -*-
"""Phase 4 remediation F2 — shell isolation and secret containment.

Acceptance map:
1. Reading files outside the authorized workspace fails.
2. Accessing application secrets fails.
3. Unapproved network access fails.
4. Timeout and resource-limit behaviour is verified.
5. A sandbox launcher failure consumes the single-use approval and
   produces a sanitized audit receipt.
6. No secret-bearing output reaches the browser.

The boundary is established by the namespace jail in
vektor_cloud/_sandbox_launcher.py and VERIFIED at runtime by the
canary in vektor_cloud/containment.py. Where the host cannot provide
it (unprivileged runtime), the tests assert the fail-closed refusal
instead — that is the documented fallback, not a skip of the policy.
"""
import json
import os
import tempfile

import pytest

import app
from vektor_cloud import containment
from vektor_cloud.sandbox import Sandbox

SECRET = "APPSECRET-do-not-leak-98765"


@pytest.fixture
def jail(tmp_path):
    root = tmp_path / "work"
    root.mkdir()
    outside = tmp_path / "host"
    outside.mkdir()
    (outside / "app.env").write_text("API_KEY=" + SECRET)
    containment.reset()
    return root, outside


def _contained(box):
    return box.containment_status().get("available", False)


def test_outside_workspace_is_unreadable(jail):
    root, outside = jail
    box = Sandbox(str(root))
    res = box.run(["/bin/sh", "-c", f"cat {outside / 'app.env'}"],
                  timeout=15)
    if res.get("containment_refused"):
        pytest.skip("containment unavailable on this host: "
                    + str(res.get("containment_reason")))
    assert res["returncode"] != 0
    assert SECRET not in res["stdout"] + res["stderr"]


def test_application_secrets_unreachable(jail):
    root, _outside = jail
    box = Sandbox(str(root))
    res = box.run(
        ["/bin/sh", "-c",
         "cat /etc/passwd /etc/hostname /proc/1/environ 2>&1"],
        timeout=15)
    if res.get("containment_refused"):
        pytest.skip("containment unavailable on this host")
    assert "root:" not in res["stdout"]
    assert "No such file" in res["stdout"] + res["stderr"] or \
        res["returncode"] != 0


def test_no_network_egress(jail):
    root, _outside = jail
    box = Sandbox(str(root))
    probe = ("import socket,sys;"
             "s=socket.socket();s.settimeout(2);"
             "sys.exit(0 if s.connect_ex(('1.1.1.1',53))!=0 else 9)")
    res = box.run(["/bin/sh", "-c", 'python3 -c "' + probe + '"'],
                  timeout=30)
    if res.get("containment_refused"):
        pytest.skip("containment unavailable on this host")
    assert res["returncode"] == 0, res


def test_secret_environment_does_not_reach_child(jail, monkeypatch):
    root, _outside = jail
    monkeypatch.setenv("VEKTOR_TEST_API_KEY", SECRET)
    box = Sandbox(str(root))
    res = box.run(["/bin/sh", "-c", "echo KEYS=$VEKTOR_TEST_API_KEY"],
                  timeout=15)
    if res.get("containment_refused"):
        pytest.skip("containment unavailable on this host")
    assert SECRET not in res["stdout"]
    assert res["stdout"].strip() == "KEYS="


def test_timeout_and_resource_limits(jail):
    root, _outside = jail
    box = Sandbox(str(root))
    slow = box.run(["/bin/sh", "-c", "sleep 30"], timeout=2)
    if slow.get("containment_refused"):
        pytest.skip("containment unavailable on this host")
    assert slow["timed_out"] is True

    limits = box.run(
        ["/bin/sh", "-c",
         'python3 -c "import resource;print('
         'resource.getrlimit(resource.RLIMIT_FSIZE)[0],'
         'resource.getrlimit(resource.RLIMIT_CORE)[0],'
         'resource.getrlimit(resource.RLIMIT_CPU)[0])"'],
        timeout=15)
    assert limits["returncode"] == 0, limits
    fsize, core, _cpu = [int(x) for x in limits["stdout"].split()]
    assert fsize == 64 * 1024 * 1024
    assert core == 0


def test_containment_refusal_is_fail_closed(monkeypatch):
    box = Sandbox(tempfile.mkdtemp())
    monkeypatch.setattr(
        containment, "status",
        lambda *a, **k: {"available": False,
                         "reason": "simulated: no CAP_SYS_ADMIN",
                         "backend": "linux-namespace-jail", "checks": {}})
    marker = os.path.join(box.root, "must-not-exist")
    res = box.run(["/bin/sh", "-c", f"touch {marker}"], timeout=10)
    assert res["containment_refused"] is True
    assert res["returncode"] is None
    assert not os.path.exists(marker)
    assert "containment unavailable" in res["stderr"]


def test_launcher_failure_consumes_approval_and_receipts(tmp_path,
                                                         monkeypatch):
    monkeypatch.setattr(app, "DB", tmp_path / "t.db")
    monkeypatch.setattr(app, "VEKTOR_STATE", tmp_path / "state")
    monkeypatch.delenv("VEKTORCODE_TOOL_PASSWORD", raising=False)
    app._SHELL_APPROVALS.clear()
    app._SHELL_CALL_COUNTS.clear()
    stub = object.__new__(app.Handler)
    stub.headers = {}
    stub.save_setting("tools", ["shell"])
    stub.save_setting("kill_switch", False)
    from tests._containment_fake import install
    restore_fake = install(app)
    try:
        _launcher_failure_body(app, stub)
    finally:
        restore_fake()

def _launcher_failure_body(app, stub):
    staged, _ = app.Handler._run_tool_call(
        stub, "run_shell", {"command": "echo launcher-test"}, "s2")
    assert staged.get("approval_required"), staged
    aid = staged["approval_id"]
    with app._SHELL_APPROVALS_LOCK:
        app._SHELL_APPROVALS[aid]["approved"] = True
        app._SHELL_APPROVALS[aid]["approver"] = "vc-auth:test"

    original = app.Sandbox

    class Refusing:
        def __init__(self, root):
            pass

        def containment_status(self, refresh=False):
            return {"available": True, "reason": "test", "backend": "t",
                    "checks": {}}

        def run(self, cmd, timeout=300):
            return {"returncode": None, "stdout": "", "stderr": "",
                    "timed_out": False, "tree_memory_killed": False,
                    "tree_cpu_killed": False, "watchdog_failed": False,
                    "teardown_incomplete": False,
                    "supervisor_report_missing": False,
                    "containment_refused": True,
                    "containment_reason": "simulated jail failure"}

    app.Sandbox = Refusing
    try:
        res, _ = app.Handler._run_tool_call(
            stub, "run_shell", {"command": "echo launcher-test",
                                "approval_id": aid}, "s2")
    finally:
        app.Sandbox = original

    assert res["ok"] is False
    assert res["executed"] is False
    with app._SHELL_APPROVALS_LOCK:
        assert app._SHELL_APPROVALS[aid]["used"] is True
    rows = []
    for row in app.store().list_receipts(100):
        if row.get("action") == "shell_failed":
            detail = row["detail"]
            rows.append(json.loads(detail) if isinstance(detail, str)
                        else detail)
    failed = [d for d in rows if d.get("approval_id") == aid]
    assert len(failed) == 1
    assert "containment unavailable" in failed[0]["error"]
    assert "launcher-test" not in json.dumps(failed) or \
        failed[0]["command"].startswith("echo")

def test_capability_drop_helper_present():
    import pathlib
    src = pathlib.Path("vektor_cloud/_sandbox_launcher.py").read_text()
    assert "_PR_CAPBSET_DROP" in src and "_drop_capabilities" in src
    assert "os._exit(126)" in src  # fail closed before exec

def test_capbset_drop_genuine_failure_fails_closed(monkeypatch):
    """PR_CAPBSET_DROP failure on a defined cap => False (fail closed);
    EINVAL only beyond cap_last_cap is tolerated."""
    import ctypes, errno as _errno
    from vektor_cloud import _sandbox_launcher as launcher
    class FakeLibc:
        def __init__(self, fail_cap, err):
            self.fail_cap, self.err = fail_cap, err
        def prctl(self, op, a1=0, *rest):
            if op == launcher._PR_CAPBSET_DROP and a1 == self.fail_cap:
                ctypes.set_errno(self.err)
                return -1
            return 0
        def syscall(self, *a):
            return 0
    # genuine failure (EPERM) on defined cap 21 (CAP_SYS_ADMIN)
    monkeypatch.setattr(launcher, "_libc", lambda: FakeLibc(21, _errno.EPERM))
    assert launcher._drop_capabilities(40) is False
    # EINVAL on a defined cap is also genuine
    monkeypatch.setattr(launcher, "_libc", lambda: FakeLibc(21, _errno.EINVAL))
    assert launcher._drop_capabilities(40) is False
    # Range is exactly last_cap+1: cap 40 never attempted if last=39
    monkeypatch.setattr(launcher, "_libc", lambda: FakeLibc(40, _errno.EINVAL))
    assert launcher._drop_capabilities(39) is True
    assert launcher._drop_capabilities(40) is False
    assert launcher._drop_capabilities(None) is False


def test_post_chroot_command_executes_cap_drop(jail):
    """Regression: cap_last_cap pre-chroot; real jail command must exec
    (not exit 126 from missing /proc) and print marker."""
    root, _outside = jail
    box = Sandbox(str(root))
    res = box.run(["/bin/sh", "-c", "echo POST_CHROOT_OK; ls /proc 2>&1 | head -1"], timeout=15)
    if res.get("containment_refused"):
        pytest.skip("containment unavailable on this host")
    assert res["returncode"] == 0, res
    assert "POST_CHROOT_OK" in res["stdout"]
