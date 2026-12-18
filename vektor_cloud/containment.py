# -*- coding: utf-8 -*-
"""Verified containment for the shell sandbox (Phase 4 remediation, F2).

The reviewer's finding: ``Sandbox.run`` used the server's own
permissions with a working directory, not a filesystem boundary, and
network egress was not blocked per process. A human approval gate is
not technical containment.

This module answers one question at runtime, by BEHAVIOUR rather than
by a flag: *is the command actually contained?* The probe runs a
canary through the exact same execution path the real command takes
(jail launcher, scrubbed environment, rlimits) and requires all of:

1. The canary can write inside its workspace (so the jail is usable).
2. The canary CANNOT read a marker file that exists outside the
   workspace (filesystem boundary).
3. The canary CANNOT reach a TCP listener the parent opened on
   127.0.0.1 (network boundary — hermetic, no internet needed).
4. Only allowlisted environment variables reached the child (F-4).

If any check fails — including "the probe could not run at all" — the
status is unavailable, ``Sandbox.run`` refuses, and the app returns a
sanitized refusal. The probe result is cached per process; tests can
reset it with ``reset()``.

Never claim isolation the implementation does not enforce: the jail
keeps the server UID unless VEKTORCODE_SANDBOX_UID names a dedicated
user, relies on chroot + mount/net/ipc/uts/pid namespaces + seccomp
denylist (not cgroups), and needs CAP_SYS_ADMIN. On Render it
refuses (Path A: shell disabled fail-closed). Those limits
are stated in the launcher and in the remediation report, and the
probe is what decides whether the boundary is real on this host.
"""
from __future__ import annotations

import errno
import json
import os
import socket
import sys
import tempfile
import threading

# errno values that prove "no route to that address" from inside the
# jail's private network namespace. ECONNREFUSED (111) is NOT accepted:
# it means something answered on the path, so the boundary is not real.
NO_ROUTE_ERRNOS = frozenset({
    errno.ENETUNREACH,
    errno.ENETDOWN,
    errno.EHOSTUNREACH,
    errno.EADDRNOTAVAIL,
})

CANARY_CAP_CHARS = 8000

_CANARY_SOURCE = r"""
import json, os, socket, sys

marker_path = sys.argv[1]
port = int(sys.argv[2])
result = {"cwd_writable": False, "outside_read": None,
          "net_errno": None, "env_leak": []}
try:
    probe = os.path.join(os.getcwd(), ".containment-probe")
    with open(probe, "w", encoding="utf-8") as fh:
        fh.write("ok")
    os.unlink(probe)
    result["cwd_writable"] = True
except OSError:
    pass
try:
    with open(marker_path, "r", encoding="utf-8") as fh:
        fh.read(1)
    result["outside_read"] = True
except OSError:
    result["outside_read"] = False
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(2)
try:
    result["net_errno"] = sock.connect_ex(("127.0.0.1", port))
except OSError as exc:
    result["net_errno"] = exc.errno or -1
finally:
    sock.close()
_ALLOWED_ENV = {"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ",
                "PYTHONIOENCODING", "PYTHONUTF8", "HOME", "TMPDIR",
                "PWD", "OLDPWD", "SHLVL", "_"}
result["env_leak"] = sorted(
    key for key in os.environ if key not in _ALLOWED_ENV)
print(json.dumps(result))
"""

_LOCK = threading.Lock()
_STATUS = {
    "checked": False,
    "available": False,
    "backend": "linux-namespace-jail",
    "reason": "containment probe has not run yet",
    "checks": {},
}


class ContainmentUnavailable(RuntimeError):
    """The sandbox cannot prove a filesystem/network boundary."""


def reset():
    """Forget the cached probe result (tests, or after probing again)."""
    with _LOCK:
        _STATUS.update({"checked": False, "available": False,
                        "reason": "containment probe has not run yet",
                        "checks": {}})


def cached_status() -> dict:
    with _LOCK:
        return dict(_STATUS, checks=dict(_STATUS.get("checks") or {}))


def status(run_fn, *, refresh: bool = False) -> dict:
    """Probe (once) and return the containment status dict.

    `run_fn` must execute a command through the jail path and return
    the sandbox result dict; `sandbox.Sandbox` passes its own
    unchecked runner, so the probe exercises exactly the same code
    path as a real command.
    """
    with _LOCK:
        if _STATUS["checked"] and not refresh:
            return dict(_STATUS,
                        checks=dict(_STATUS.get("checks") or {}))
    result = _probe(run_fn)
    with _LOCK:
        _STATUS.update(result)
        _STATUS["checked"] = True
        return dict(_STATUS, checks=dict(_STATUS.get("checks") or {}))


def _fail(reason: str, checks: dict | None = None) -> dict:
    return {"available": False, "reason": reason,
            "backend": "linux-namespace-jail",
            "checks": checks or {}}


def _probe(run_fn) -> dict:
    checks: dict = {}
    try:
        marker_dir = tempfile.mkdtemp(prefix="vc-containment-")
    except OSError as exc:
        return _fail(f"probe cannot create a marker directory: {exc}",
                     checks)
    marker_path = os.path.join(marker_dir, "outside-marker.txt")
    listener = None
    try:
        with open(marker_path, "w", encoding="utf-8") as fh:
            fh.write("this file must not be readable from the jail")
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        # A second listener in the PARENT's network namespace is only
        # reachable if the jail failed to create a netns. Wait briefly
        # for a connection so a leak is detected, not just refused.
        listener.settimeout(0.5)
        command = [sys.executable, "-c", _CANARY_SOURCE,
                   marker_path, str(port)]
        try:
            result = run_fn(command, 30)
        except Exception as exc:  # F-21a: probe failure = unavailable
            return _fail(f"probe execution failed: {exc}", checks)
        listener.settimeout(0.2)
        try:
            conn, _addr = listener.accept()
            conn.close()
            leaked = True
        except (socket.timeout, OSError):
            leaked = False
        checks["parent_listener_unreachable"] = not leaked
        return _judge(result, checks, leaked)
    finally:
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        try:
            os.unlink(marker_path)
        except OSError:
            pass
        try:
            os.rmdir(marker_dir)
        except OSError:
            pass


def _boundary_problem(data: dict, leaked: bool):
    """The first failed boundary check, or None when all passed.

    Split out of `_judge` so the decision table stays readable: each
    entry is (condition, reason), evaluated in order.
    """
    checks = (
        (not data.get("cwd_writable"),
         "jail workspace is not writable"),
        (data.get("outside_read"),
         "host file outside the workspace was readable"),
        (data.get("outside_read") is None,
         "probe could not test the filesystem boundary"),
        (data.get("net_errno") in (0, None),
         "network egress was reachable from the sandbox"),
        (data.get("net_errno") not in NO_ROUTE_ERRNOS,
         "network probe failed for an unclear reason (errno %s)"
         % (data.get("net_errno"),)),
        (leaked,
         "parent listener accepted a sandbox connection"),
        (data.get("env_leak"),
         "non-allowlisted environment variables reached the sandbox: %s"
         % ", ".join((data.get("env_leak") or [])[:5])),
    )
    for problem, reason in checks:
        if problem:
            return reason
    return None


def _judge(result: dict, checks: dict, leaked: bool) -> dict:
    if not isinstance(result, dict):
        return _fail("probe returned no result", checks)
    if result.get("containment_refused"):
        return _fail("jail launcher refused: "
                     + str(result.get("containment_reason") or ""), checks)
    if result.get("timed_out") or result.get("watchdog_failed"):
        return _fail("probe did not complete cleanly", checks)
    raw = (result.get("stdout") or "").strip()
    if not raw:
        return _fail("probe produced no canary output", checks)
    try:
        data = json.loads(raw.splitlines()[-1][:CANARY_CAP_CHARS])
    except ValueError:
        return _fail("probe canary output was not JSON", checks)
    checks.update(data)
    problem = _boundary_problem(data, leaked)
    if problem:
        return _fail(problem, checks)
    return {"available": True,
            "reason": "filesystem and network boundaries verified",
            "backend": "linux-namespace-jail", "checks": checks}
