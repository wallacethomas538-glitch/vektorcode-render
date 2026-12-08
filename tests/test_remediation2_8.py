"""Round 2.8 remediation tests — Big Chat's three test corrections
from the round 2.7 independent review.

1. ENFILE regression coverage: ENFILE (system-wide file-table
   exhaustion) is a resource failure like EMFILE, not proof the
   platform lacks memfd capability. It must raise a plain OSError
   from ``_memfd_create`` and fail the engine scan closed.
2. Skip the real memfd syscall test on non-Linux platforms
   (applied to ``test_memfd_create_real_syscall_still_works`` in
   test_remediation2_7.py with ``pytest.mark.skipif``).
3. Verify errno preservation at engine level: the scan report for
   a staging-initialization failure now carries the first
   failure's errno (``errno N NAME: message`` in the reason), so
   the cause is diagnosable from the report alone. These tests
   assert the errno number and name appear in the engine-level
   report reason for EMFILE, ENFILE, ENOMEM, and EINVAL.
"""

import ctypes
import errno
import hashlib
import os
import stat

import pytest

import vektor_cloud.vektorbot_clamav_engine as clam_mod
from vektor_cloud.vektorbot_clamav_engine import (
    ClamAVEngine, MemfdUnavailableError, _memfd_create)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("VEKTOR_BOT_FS_ROOTS", raising=False)


def _failing_cdll(err_no):
    """A ctypes.CDLL stand-in whose syscall always fails with err_no."""

    class _Libc:
        def __init__(self, name, use_errno=False):
            pass

        def syscall(self, nr, name, flags):
            ctypes.set_errno(err_no)
            return -1

    return _Libc


def _make_found_fake(script_dir):
    """Fake clamscan: prints FOUND for every file arg."""
    script = script_dir / "fake_found.py"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "for arg in sys.argv[1:]:\n"
        "    if arg != '--no-summary':\n"
        "        print(f'{arg}: EICAR-Test FOUND')\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


def test_memfd_create_enfile_is_not_capability_unavailable(monkeypatch):
    """ENFILE (system-wide file-table exhaustion) is a resource
    failure, not proof the platform lacks memfd: plain OSError,
    never MemfdUnavailableError."""
    monkeypatch.setattr(ctypes, "CDLL", _failing_cdll(errno.ENFILE))
    with pytest.raises(OSError) as excinfo:
        _memfd_create("vektor-test")
    assert not isinstance(excinfo.value, MemfdUnavailableError)
    assert excinfo.value.errno == errno.ENFILE


def _scan_with_failing_syscall(tmp_path, monkeypatch, err_no):
    root = tmp_path / "tree"
    root.mkdir()
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    monkeypatch.setattr(ctypes, "CDLL", _failing_cdll(err_no))
    script = _make_found_fake(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    return engine.scan(root), good


def test_scan_enfile_fails_closed_no_fallback(tmp_path, monkeypatch):
    """Engine level: ENFILE fails closed — staged, no findings,
    no detection-only fallback."""
    report, good = _scan_with_failing_syscall(
        tmp_path, monkeypatch, errno.ENFILE)
    assert report["staged"] is True
    assert report["findings"] == []
    assert "detection-only" not in (report["reason"] or "")
    assert "staging initialization failed" in (report["reason"] or "")


@pytest.mark.parametrize("err_no", [
    errno.EMFILE, errno.ENFILE, errno.ENOMEM, errno.EINVAL,
])
def test_scan_failure_reason_preserves_errno(tmp_path, monkeypatch, err_no):
    """Engine level: the staged report's reason carries the first
    staging failure's errno (number, name, and message), so the
    cause is diagnosable from the report alone — the errno is not
    swallowed between _memfd_create and the caller."""
    report, good = _scan_with_failing_syscall(
        tmp_path, monkeypatch, err_no)
    assert report["staged"] is True
    assert report["findings"] == []
    reason = report["reason"] or ""
    assert f"errno {err_no}" in reason
    assert errno.errorcode[err_no] in reason
    assert os.strerror(err_no) in reason


def test_scan_enosys_reason_has_no_errno_detail(tmp_path, monkeypatch):
    """Control: ENOSYS takes the fallback, so there is no staging
    failure reason to carry an errno — the detection-only label is
    reported instead."""
    report, good = _scan_with_failing_syscall(
        tmp_path, monkeypatch, errno.ENOSYS)
    assert report["staged"] is False
    assert report["integrity"] == "detection-only"
    assert [f["path"] for f in report["findings"]] == [str(good)]
    assert report["findings"][0]["sha256"] == hashlib.sha256(
        b"clean exe").hexdigest()
