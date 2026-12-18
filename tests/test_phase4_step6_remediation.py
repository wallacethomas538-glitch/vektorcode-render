"""Step 6 remediation tests (F-1/F-2/F-3/F-4/F-6/F-14/F-15/F-19).

Safe local fixtures only: no network, no real credentials, no
privileged jail required. Real-jail behaviour stays BLOCKED where
the host cannot establish it -- these tests prove the code paths
that do not need CAP_SYS_ADMIN.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))


class TestEnvAllowlist(unittest.TestCase):
    def test_credential_shaped_names_never_pass(self):
        from vektor_cloud.sandbox import Sandbox
        with tempfile.TemporaryDirectory() as tmp:
            sb = Sandbox(tmp)
            with mock.patch.dict(os.environ, {
                    "AWS_ACCESS_KEY_ID": "x", "DATABASE_URL": "x",
                    "COMPOSIO_MCP_URL": "x", "META_APP_ID": "x",
                    "FOO_CREDENTIALS": "x", "BAR_AUTH": "x",
                    "BAZ_DSN": "x", "TOKEN": "x", "PATH": "/usr/bin"}):
                env = sb._scrubbed_env({"DATABASE_URL": "y",
                                        "TERM": "xterm"})
            for name in ("AWS_ACCESS_KEY_ID", "DATABASE_URL",
                         "COMPOSIO_MCP_URL", "META_APP_ID",
                         "FOO_CREDENTIALS", "BAR_AUTH", "BAZ_DSN",
                         "TOKEN"):
                self.assertNotIn(name, env)
            self.assertEqual(env["PATH"], "/usr/bin")
            self.assertEqual(env["TERM"], "xterm")


class TestMountinfoFailClosed(unittest.TestCase):
    def _entries(self, text):
        from vektor_cloud import _sandbox_launcher as launcher
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write(text)
            path = fh.name
        try:
            with mock.patch("builtins.open",
                            mock.mock_open(read_data=text)):
                return launcher._mountinfo_entries()
        finally:
            os.unlink(path)

    def test_short_line_fails_closed(self):
        good = ("36 35 98:0 / / rw,relatime - ext4 /dev/root rw\n")
        bad = good + "37 36 98:1 /sub /sub rw\n"  # 5 fields, F-6
        self.assertIsNone(self._entries(bad))

    def test_missing_separator_fails_closed(self):
        line = "36 35 98:0 / / rw,relatime ext4 /dev/root rw x y\n"
        self.assertIsNone(self._entries(line))

    def test_valid_line_parses_and_unescapes(self):
        line = ("36 35 98:0 / /mnt/a\\040b ro,relatime - ext4 "
                "/dev/root ro\n")
        entries = self._entries(line)
        self.assertEqual(entries[0][1], "/mnt/a b")
        self.assertIn("ro", entries[0][2])


class TestSecretGuardF15(unittest.TestCase):
    def test_app_db_and_stores_are_secret(self):
        from vektor_cloud.bots import is_secret_path
        for name in ("vektorcode.db", "vektorcode.db-wal",
                     "app.sqlite3", ".envrc", "id_ecdsa", "cert.p12",
                     "cert.pfx", ".npmrc", "token.json",
                     "secrets/config.json", "wallet.dat",
                     "backup.sql", ".git-credentials"):
            self.assertTrue(is_secret_path("/repo/" + name), name)

    def test_ordinary_source_not_secret(self):
        from vektor_cloud.bots import is_secret_path
        self.assertFalse(is_secret_path("/repo/app.py"))
        self.assertFalse(is_secret_path("/repo/README.md"))


class TestGuardedRedirects(unittest.TestCase):
    def _run(self, responses):
        """responses: list of (code, location-or-body)."""
        import urllib.error
        from vektor_cloud import egress
        calls = []

        class FakeResp:
            def __init__(self, body):
                self._body = body
            def read(self):
                return self._body
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        def fake_open(self_opener, request, timeout=None):
            calls.append(request.full_url)
            code, payload = responses[len(calls) - 1]
            if code in (301, 302, 303, 307, 308):
                raise urllib.error.HTTPError(
                    request.full_url, code, "redir",
                    {"Location": payload}, None)
            return FakeResp(payload)

        with mock.patch.object(egress._urlrequest.OpenerDirector,
                               "open", fake_open):
            return egress.guarded_urlopen(
                "https://api.groq.com/v1/chat"), calls

    def test_redirect_off_allowlist_blocked_before_open(self):
        from vektor_cloud.egress import EgressBlocked
        with self.assertRaises(EgressBlocked):
            self._run([(302, "https://evil.example.com/steal")])

    def test_redirect_to_loopback_blocked(self):
        from vektor_cloud.egress import EgressBlocked
        with self.assertRaises(EgressBlocked):
            self._run([(302, "http://127.0.0.1:11434/api/tags")])

    def test_redirect_on_allowlist_followed(self):
        resp, calls = self._run(
            [(302, "https://api.mistral.ai/v1/chat"), (200, b"ok")])
        self.assertEqual(resp.read(), b"ok")
        self.assertEqual(len(calls), 2)


class TestLauncherHardeningSource(unittest.TestCase):
    def test_namespaces_and_seccomp_wired(self):
        from vektor_cloud import _sandbox_launcher as launcher
        self.assertTrue(launcher._CLONE_NEWPID)
        self.assertTrue(launcher._CLONE_NEWIPC)
        self.assertTrue(launcher._CLONE_NEWUTS)
        machine = os.uname().machine
        if machine in launcher._DENIED_SYSCALLS:
            denied = launcher._DENIED_SYSCALLS[machine]
            kill_nr = 62 if machine == "x86_64" else 129
            self.assertIn(kill_nr, denied)

    def test_close_inherited_fds(self):
        from vektor_cloud import _sandbox_launcher as launcher
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:  # child: sweep, then report via exit code
            launcher._close_inherited_fds()
            try:
                os.fstat(w)
                os._exit(1)  # fd survived: fail
            except OSError:
                os._exit(0)
        _pid, status = os.waitpid(pid, 0)
        os.close(r)
        os.close(w)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0)


class TestFdClosureF2(unittest.TestCase):
    """F-2 complete inherited-fd closure (Big Chat conditional
    rejection of b20bb0a): the old fallback swept only range(3, 1024)
    when /proc/self/fd was unavailable -- exactly the in-jail case --
    so a descriptor numbered above 1023 (e.g. a high report pipe)
    survived into the command and teardown evidence was forgeable.
    These tests use a deliberately high descriptor (2048) and force
    each mechanism in turn. Safe local fixtures only."""

    HIGH_FD = 2048

    def _require_high_fd(self):
        import resource
        soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft != resource.RLIM_INFINITY and soft <= self.HIGH_FD:
            self.skipTest(
                "RLIMIT_NOFILE soft=%d cannot hold fd %d on this host"
                % (soft, self.HIGH_FD))

    def _child_sweep(self, setup):
        """Fork; child dup2s a pipe to HIGH_FD, runs setup(launcher),
        sweeps, exits 0 only if HIGH_FD is closed, 0/1/2 survive,
        and the sweep reported success. Returns exit code."""
        from vektor_cloud import _sandbox_launcher as launcher
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:  # child
            try:
                os.dup2(w, self.HIGH_FD)
                setup(launcher)
                ok = launcher._close_inherited_fds()
                if not ok:
                    os._exit(2)
                try:
                    os.fstat(self.HIGH_FD)
                    os._exit(1)  # high fd survived: fail
                except OSError:
                    pass
                for keep_fd in (0, 1, 2):
                    os.fstat(keep_fd)
                os._exit(0)
            except BaseException:
                os._exit(3)
        _pid, status = os.waitpid(pid, 0)
        os.close(r)
        os.close(w)
        return os.waitstatus_to_exitcode(status)

    def test_high_fd_closed_by_close_range(self):
        self._require_high_fd()
        self.assertEqual(self._child_sweep(lambda launcher: None), 0)

    def test_lowered_nr_open_hidden_proc_no_close_range_fails_closed(self):
        """A lowered nr_open is NOT proof the high fd is gone.

        Open fd 2048 first, simulate nr_open lowered below it (1024),
        hide /proc/self/fd and disable close_range. A numeric sweep to
        1024 would leave fd 2048 open while claiming success. Closure
        must return False and the launcher must exit 126 without exec,
        so the descriptor cannot survive into the executed command.

        The nr_open lowering is simulated in-process: mutating the
        host-wide sysctl is deliberately avoided.
        """
        import builtins
        import io
        import resource
        self._require_high_fd()
        _soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard != resource.RLIM_INFINITY and hard <= self.HIGH_FD:
            self.skipTest("NOFILE hard=%s cannot hold fd %d"
                          % (hard, self.HIGH_FD))
        from vektor_cloud import _sandbox_launcher as launcher
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:  # child: isolated patches; parent unaffected
            try:
                os.dup2(w, self.HIGH_FD)  # open BEFORE nr_open lowered
                real_open = builtins.open

                def lowered_nr_open(path, *args, **kwargs):
                    if os.fspath(path) == "/proc/sys/fs/nr_open":
                        return io.StringIO("1024\n")  # < fd 2048
                    return real_open(path, *args, **kwargs)

                builtins.open = lowered_nr_open
                real_listdir = os.listdir

                def no_proc_fd(path="."):
                    if os.fspath(path) == "/proc/self/fd":
                        raise OSError(2, "No such file or directory")
                    return real_listdir(path)

                os.listdir = no_proc_fd
                launcher._try_close_range = lambda first, last: False
                # Exec canary: reaching exec must be detectable.
                launcher.os.execvp = lambda *a, **kw: os._exit(99)
                code = launcher.main(
                    ["launcher", "10", str(512 * 1024 * 1024),
                     str(-1), sys.executable, "-c", "pass"])
                os._exit(code if code >= 0 else 128 - code)
            except BaseException:
                os._exit(5)
        _pid, status = os.waitpid(pid, 0)
        os.close(r)
        os.close(w)
        # 126 = fail closed (no exec); 99 would mean exec was reached.
        self.assertEqual(os.waitstatus_to_exitcode(status), 126)
        with open(launcher.__file__) as fh:
            source = fh.read()
        self.assertNotIn("_compute_fd_close_bound", source)
        self.assertNotIn("_FD_CLOSE_BOUND", source)
        self.assertNotIn("os.closerange", source)

    def test_lowered_rlimit_fails_closed_without_complete_mechanism(self):
        """A fd opened under a high NOFILE survives a later lowering.

        With close_range and /proc/self/fd both unavailable, the lower
        limit must NOT be treated as a bound that makes closure
        complete; closure returns False, never a false success.
        """
        import resource
        self._require_high_fd()
        _soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard != resource.RLIM_INFINITY and hard <= self.HIGH_FD:
            self.skipTest("NOFILE hard=%s cannot hold fd %d"
                          % (hard, self.HIGH_FD))
        from vektor_cloud import _sandbox_launcher as launcher
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:  # child: isolated patches, never affect parent
            try:
                os.dup2(w, self.HIGH_FD)  # BEFORE lowering NOFILE
                resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 1024))
                launcher._try_close_range = lambda first, last: False
                os.listdir = lambda path=".": (_ for _ in ()).throw(
                    OSError(2, "No such file or directory"))
                os._exit(0 if launcher._close_inherited_fds() is False
                         else 1)
            except BaseException:
                os._exit(3)
        _pid, status = os.waitpid(pid, 0)
        os.close(r)
        os.close(w)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0)

    def test_closure_failure_is_reported_not_faked(self):
        # No close_range, no /proc, no finite bound: the sweep must
        # return False so the launcher child refuses to exec (126),
        # never claim closure it cannot guarantee.
        from vektor_cloud import _sandbox_launcher as launcher
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                launcher._try_close_range = lambda first, last: False
                os.listdir = lambda path=".": (_ for _ in ()).throw(
                    OSError(2, "No such file or directory"))
                os._exit(0 if launcher._close_inherited_fds() is False
                         else 1)
            except BaseException:
                os._exit(3)
        _pid, status = os.waitpid(pid, 0)
        os.close(r)
        os.close(w)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0)
        # Caller wiring: refusal to exec on closure failure.
        with open(launcher.__file__) as fh:
            source = fh.read()
        self.assertIn("if not _close_inherited_fds():", source)
        self.assertIn("os._exit(126)", source)

    def test_launcher_end_to_end_high_fd_and_report_pipe(self):
        # Real launcher (no jail: jail is BLOCKED unprivileged here).
        # A pipe is passed at fd 2048 and the report fd number is
        # handed to the command (simulating brute-force knowledge):
        # the command must find BOTH closed, and the genuine
        # teardown report must still arrive, unforged, exactly once.
        self._require_high_fd()
        import json
        import subprocess
        from vektor_cloud import _sandbox_launcher as launcher
        try:
            os.fstat(self.HIGH_FD)
            self.skipTest("fd %d already in use in test process"
                          % self.HIGH_FD)
        except OSError:
            pass
        report_r, report_w = os.pipe()
        high_r, high_w = os.pipe()
        os.dup2(high_w, self.HIGH_FD)
        script = (
            "import os, sys\n"
            "for fd in (int(sys.argv[1]), %d):\n"
            "    try:\n"
            "        os.write(fd, b'{\"teardown_complete\": true, "
            "\"child_returncode\": 99}\\n')\n"
            "        print('FORGED', fd)\n"
            "    except OSError:\n"
            "        print('closed', fd)\n"
            "print('fds', sorted(int(n) for n in "
            "os.listdir('/proc/self/fd')))\n" % self.HIGH_FD)
        try:
            proc = subprocess.run(
                [sys.executable, launcher.__file__, "10",
                 str(512 * 1024 * 1024), str(report_w),
                 sys.executable, "-c", script, str(report_w)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, timeout=30,
                pass_fds=(report_w, self.HIGH_FD))
        finally:
            os.close(report_w)
            os.close(high_w)
            os.close(self.HIGH_FD)
            os.close(high_r)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("FORGED", proc.stdout)
        self.assertIn("closed %d" % report_w, proc.stdout)
        self.assertIn("closed %d" % self.HIGH_FD, proc.stdout)
        with os.fdopen(report_r) as fh:
            lines = [line for line in fh.read().splitlines() if line]
        self.assertEqual(len(lines), 1, lines)
        report = json.loads(lines[0])
        self.assertEqual(report["child_returncode"], 0)
        self.assertTrue(report["teardown_complete"], report)

    def test_sandbox_run_report_still_functional(self):
        # Existing teardown reporting through Sandbox itself, and
        # the command sees no inherited descriptors beyond stdio
        # (plus the listdir descriptor itself).
        from vektor_cloud.sandbox import Sandbox
        with tempfile.TemporaryDirectory() as tmp:
            sb = Sandbox(tmp)
            result = sb._run_unchecked(
                [sys.executable, "-c",
                 "import os; print(sorted(int(n) for n in "
                 "os.listdir('/proc/self/fd')))"],
                timeout=20, jail=False)
            self.assertEqual(result["returncode"], 0, result)
            self.assertFalse(result["supervisor_report_missing"], result)
            self.assertFalse(result["teardown_incomplete"], result)
            fds = eval(result["stdout"].strip())  # own fixture output
            self.assertTrue(set(fds) <= {0, 1, 2, 3}, fds)


class TestBoundedOutput(unittest.TestCase):
    def test_spew_is_capped_and_killed(self):
        # Direct _run_unchecked without jail: proves F-3 streaming
        # cap on this host. Jail itself is BLOCKED unprivileged.
        from vektor_cloud.sandbox import Sandbox
        with tempfile.TemporaryDirectory() as tmp:
            sb = Sandbox(tmp)
            result = sb._run_unchecked(
                [sys.executable, "-c",
                 "import sys\nwhile True: sys.stdout.write('x'*65536)"],
                timeout=20, jail=False)
            self.assertLessEqual(len(result["stdout"]), 4000)
            self.assertTrue(result["output_overflow_killed"], result)


if __name__ == "__main__":
    unittest.main()
