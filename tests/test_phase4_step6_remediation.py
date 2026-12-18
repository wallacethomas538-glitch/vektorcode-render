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
