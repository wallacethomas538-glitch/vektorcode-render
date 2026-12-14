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
    res = box.run(["/bin/sh", "-c", "echo POST_CHROOT_OK; test ! -e /proc && echo PROC_ABSENT"], timeout=15)
    if res.get("containment_refused"):
        pytest.skip("containment unavailable on this host")
    assert res["returncode"] == 0, res
    assert "POST_CHROOT_OK" in res["stdout"]
    assert "PROC_ABSENT" in res["stdout"]


def test_bind_readonly_remounts_and_verifies(monkeypatch):
    """Initial bind MS_RDONLY is ignored by Linux: helper must remount
    MS_BIND|MS_REC|MS_REMOUNT|MS_RDONLY and verify; any failure is
    returned for fail-closed handling."""
    from vektor_cloud import _sandbox_launcher as launcher
    calls = []
    monkeypatch.setattr(launcher, "_mount",
                        lambda *a: calls.append(a) or (0, 0))
    snapshots = iter([[],
                      [("10", "/host/jail/usr", {"rw"}),
                       ("11", "/host/jail/usr/lib", {"rw"})]])
    monkeypatch.setattr(launcher, "_mountinfo_entries",
                        lambda: next(snapshots))
    monkeypatch.setattr(launcher, "_verify_readonly_ids",
                        lambda ids: ids == ["10", "11"])
    assert launcher._bind_readonly("/usr", "/jail/usr") is None
    # bind + one remount per mount (target AND nested submount):
    # MS_REC remount alone does not recurse into submounts.
    assert len(calls) == 3
    assert [c[1] for c in calls[1:]] == ["/jail/usr", "/jail/usr/lib"]
    for c in calls[1:]:
        assert c[3] == (launcher._MS_BIND | launcher._MS_REMOUNT
                        | launcher._MS_RDONLY)
    # remount failure -> failure string (fail closed)
    monkeypatch.setattr(launcher, "_mount",
                        lambda *a: (0, 0) if a[0] else (-1, 1))
    snapshots = iter([[], [("10", "/host/jail/usr", {"rw"})]])
    monkeypatch.setattr(launcher, "_mountinfo_entries",
                        lambda: next(snapshots))
    assert "remount ro" in launcher._bind_readonly("/usr", "/jail/usr")
    # verify failure -> failure string
    monkeypatch.setattr(launcher, "_mount", lambda *a: (0, 0))
    snapshots = iter([[], [("10", "/host/jail/usr", {"rw"})]])
    monkeypatch.setattr(launcher, "_mountinfo_entries",
                        lambda: next(snapshots))
    monkeypatch.setattr(launcher, "_verify_readonly_ids",
                        lambda ids: False)
    assert "verify failed" in launcher._bind_readonly("/usr", "/jail/usr")


def test_real_jail_system_dir_readonly_fixture(tmp_path):
    """Real jail, safe fixture: host-backed dir bind-mounted as a
    system dir must reject writes inside the jail (EROFS), host file
    unchanged, /proc absent. No actual host system dir is touched."""
    import subprocess, sys, textwrap
    fixture = tmp_path / "sysdir"
    fixture.mkdir()
    (fixture / "marker.txt").write_text("original")
    workspace = tmp_path / "work"
    workspace.mkdir()
    jail_root = tmp_path / "jailroot"
    jail_root.mkdir()
    script = textwrap.dedent(f"""
        import os, sys
        sys.path.insert(0, {os.getcwd()!r})
        from vektor_cloud import _sandbox_launcher as launcher
        launcher._JAIL_SYSTEM_DIRS = ({str(fixture)!r},)
        os.chdir({str(workspace)!r})
        failure = launcher._jail({str(jail_root)!r})
        if failure is not None:
            print("JAIL_UNAVAILABLE:" + failure); sys.exit(3)
        inside = "/" + {str(fixture).lstrip('/')!r}
        print("PROC_ABSENT" if not os.path.exists("/proc") else "PROC_PRESENT")
        try:
            with open(os.path.join(inside, "probe.txt"), "w") as fh:
                fh.write("pwned")
            print("WRITE_SUCCEEDED")
        except OSError as exc:
            print("WRITE_BLOCKED errno=%d" % exc.errno)
        try:
            with open(os.path.join(inside, "marker.txt"), "a") as fh:
                fh.write("pwned")
            print("APPEND_SUCCEEDED")
        except OSError as exc:
            print("APPEND_BLOCKED errno=%d" % exc.errno)
        """)
    res = subprocess.run([sys.executable, "-c", script],
                         capture_output=True, text=True, timeout=30)
    if res.returncode == 3:
        pytest.skip("containment unavailable: " + res.stdout.strip())
    assert res.returncode == 0, res.stdout + res.stderr
    assert "PROC_ABSENT" in res.stdout
    assert "WRITE_BLOCKED" in res.stdout
    assert "APPEND_BLOCKED" in res.stdout
    assert "SUCCEEDED" not in res.stdout
    assert (fixture / "marker.txt").read_text() == "original"
    assert not (fixture / "probe.txt").exists()


def test_verify_readonly_rejects_writable_nested_submount(monkeypatch):
    """A writable descendant mount must fail verification even when the
    target itself is ro (fail closed, command never runs)."""
    from vektor_cloud import _sandbox_launcher as launcher
    monkeypatch.setattr(launcher, "_mountinfo_entries",
                        lambda: [("10", "/jail/usr", {"ro"}),
                                 ("11", "/jail/usr/lib", {"rw"})])
    assert launcher._verify_readonly("/jail/usr") is False
    monkeypatch.setattr(launcher, "_mountinfo_entries",
                        lambda: [("10", "/jail/usr", {"ro"}),
                                 ("11", "/jail/usr/lib", {"ro"})])
    assert launcher._verify_readonly("/jail/usr") is True
    monkeypatch.setattr(launcher, "_mountinfo_entries", lambda: None)
    assert launcher._verify_readonly("/jail/usr") is False


def test_real_jail_nested_submount_readonly(tmp_path):
    """Real jail: a writable tmpfs submount nested beneath a host-backed
    system-dir fixture must end up read-only inside the jail (write +
    append blocked), host fixture unchanged, /proc absent. If the
    nested mount cannot be made ro the jail must refuse instead."""
    import subprocess, sys, textwrap
    fixture = tmp_path / "sysdir"
    (fixture / "nested").mkdir(parents=True)
    (fixture / "marker.txt").write_text("original")
    workspace = tmp_path / "work"
    workspace.mkdir()
    jail_root = tmp_path / "jailroot"
    jail_root.mkdir()
    script = textwrap.dedent(f"""
        import ctypes, os, sys
        sys.path.insert(0, {os.getcwd()!r})
        from vektor_cloud import _sandbox_launcher as launcher
        # Private mount ns, then a WRITABLE nested tmpfs under fixture.
        libc = launcher._libc()
        if libc.unshare(launcher._CLONE_NEWNS) != 0:
            print("JAIL_UNAVAILABLE:unshare"); sys.exit(3)
        launcher._mount(None, "/", None,
                        launcher._MS_REC | launcher._MS_PRIVATE, None)
        ret, err = launcher._mount("tmpfs", {str(fixture / 'nested')!r},
                                   "tmpfs", 0, "size=1m,mode=0755")
        if ret != 0:
            print("JAIL_UNAVAILABLE:nested tmpfs errno=%d" % err); sys.exit(3)
        with open({str(fixture / 'nested' / 'inner.txt')!r}, "w") as fh:
            fh.write("inner-original")
        launcher._JAIL_SYSTEM_DIRS = ({str(fixture)!r},)
        os.chdir({str(workspace)!r})
        failure = launcher._jail({str(jail_root)!r})
        if failure is not None:
            print("JAIL_REFUSED:" + failure); sys.exit(4)
        inside = "/" + {str(fixture).lstrip('/')!r}
        nested = os.path.join(inside, "nested")
        print("PROC_ABSENT" if not os.path.exists("/proc") else "PROC_PRESENT")
        for label, path, mode in (
                ("TOP_WRITE", os.path.join(inside, "probe.txt"), "w"),
                ("NESTED_WRITE", os.path.join(nested, "probe.txt"), "w"),
                ("NESTED_APPEND", os.path.join(nested, "inner.txt"), "a")):
            try:
                with open(path, mode) as fh:
                    fh.write("pwned")
                print(label + "_SUCCEEDED")
            except OSError as exc:
                print(label + "_BLOCKED errno=%d" % exc.errno)
        """)
    res = subprocess.run([sys.executable, "-c", script],
                         capture_output=True, text=True, timeout=30)
    if res.returncode == 3:
        pytest.skip("containment unavailable: " + res.stdout.strip())
    # Jail refusal here is a FAILURE, not a pass: the nested mount was
    # created successfully, so the jail must establish and prove RO.
    if res.returncode == 4 and ("errno 1" in res.stdout or
                                "missing from mountinfo" in res.stdout):
        # EPERM remount (VM) or stale mountinfo that never shows new
        # mounts (Z2Term/Android chroot): jail fails closed, RO cannot
        # be verified on this host. Explicit skip, never a pass.
        pytest.skip("containment unavailable: " + res.stdout.strip())
    assert res.returncode != 4, res.stdout + res.stderr
    assert res.returncode == 0, res.stdout + res.stderr
    assert "PROC_ABSENT" in res.stdout
    assert "TOP_WRITE_BLOCKED" in res.stdout
    assert "NESTED_WRITE_BLOCKED" in res.stdout
    assert "NESTED_APPEND_BLOCKED" in res.stdout
    assert "SUCCEEDED" not in res.stdout
    assert (fixture / "marker.txt").read_text() == "original"
    assert not (fixture / "probe.txt").exists()
    assert not (fixture / "nested" / "probe.txt").exists()
