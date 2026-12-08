"""Round 2.7 remediation tests — Big Chat P1 (syscall error
classification) and P2 (CI workflow replacement determination).

P1 (Big Chat, round 2.6 independent review): ``_memfd_create()``
converted EVERY failed memfd_create syscall into
``MemfdUnavailableError``, which authorizes the weaker
detection-only file-copy fallback. That is too broad: EMFILE /
ENFILE (descriptor exhaustion) and ENOMEM (memory exhaustion) do
not establish that the platform lacks memfd capability. Fix:
only ENOSYS (the kernel does not implement memfd_create) maps to
``MemfdUnavailableError``; every other syscall failure raises the
original OSError, and the caller fails closed on it (staged
result, no fallback, no findings claimed).

P2 (Big Chat, round 2.6 independent review): the round 2.6 diff
deleted the only CI workflow
(``.github/workflows/python-package-conda.yml``) without
establishing whether another workflow replaces its testing
responsibilities. Determination, verified by ``git ls-tree -r``:
no other workflow exists — the Conda file was the only one, and
both branch tips now have an empty ``.github/``. Its
responsibilities (checkout, install, lint, pytest) are therefore
uncovered, and the deletion is only acceptable with a
replacement. The replacement workflow
(``.github/workflows/python-package.yml``, pip-based, Python 3.12,
``pip install -r requirements.txt`` + pytest + flake8) is part of
this round; its steps mirror the deleted workflow's, minus the
nonexistent ``environment.yml``.
"""

import ctypes
import errno
import hashlib
import os
import stat
import sys

import pytest

import vektor_cloud.vektorbot_clamav_engine as clam_mod
from vektor_cloud.vektorbot_clamav_engine import (
    ClamAVEngine, MemfdUnavailableError, _memfd_create)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("VEKTOR_BOT_FS_ROOTS", raising=False)


def _failing_cdll(err_no):
    """A ctypes.CDLL stand-in whose syscall always fails with err_no.

    The fake sets the thread-local errno exactly the way a real
    failing libc call would, so the code under test reads it back
    through ``ctypes.get_errno()``.
    """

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


def test_memfd_create_enosys_is_capability_unavailable(monkeypatch):
    """ENOSYS (kernel does not implement memfd_create) is the one
    syscall failure that means the capability is unavailable."""
    monkeypatch.setattr(ctypes, "CDLL", _failing_cdll(errno.ENOSYS))
    with pytest.raises(MemfdUnavailableError) as excinfo:
        _memfd_create("vektor-test")
    assert excinfo.value.errno == errno.ENOSYS


def test_memfd_create_emfile_is_not_capability_unavailable(monkeypatch):
    """EMFILE (descriptor exhaustion) is a resource failure, not
    proof the platform lacks memfd: it must surface as a plain
    OSError so the caller fails closed instead of falling back."""
    monkeypatch.setattr(ctypes, "CDLL", _failing_cdll(errno.EMFILE))
    with pytest.raises(OSError) as excinfo:
        _memfd_create("vektor-test")
    assert not isinstance(excinfo.value, MemfdUnavailableError)
    assert excinfo.value.errno == errno.EMFILE


def test_memfd_create_enomem_is_not_capability_unavailable(monkeypatch):
    """ENOMEM (memory exhaustion) is a resource failure, not proof
    the platform lacks memfd."""
    monkeypatch.setattr(ctypes, "CDLL", _failing_cdll(errno.ENOMEM))
    with pytest.raises(OSError) as excinfo:
        _memfd_create("vektor-test")
    assert not isinstance(excinfo.value, MemfdUnavailableError)
    assert excinfo.value.errno == errno.ENOMEM


def test_memfd_create_einval_is_not_capability_unavailable(monkeypatch):
    """EINVAL (unexpected operational failure with our fixed flags)
    is not proof the capability is unavailable either."""
    monkeypatch.setattr(ctypes, "CDLL", _failing_cdll(errno.EINVAL))
    with pytest.raises(OSError) as excinfo:
        _memfd_create("vektor-test")
    assert not isinstance(excinfo.value, MemfdUnavailableError)
    assert excinfo.value.errno == errno.EINVAL


@pytest.mark.skipif(sys.platform != "linux",
                    reason="memfd_create is Linux-only")
def test_memfd_create_real_syscall_still_works():
    """Control: the real syscall path is unchanged on Linux.
    (Note: the raw syscall fd is inheritable until _stage_memfd
    sets it non-inheritable — that is the round 2.6 finding, not
    something _memfd_create itself changes.)"""
    fd = _memfd_create("vektor-test")
    assert fd >= 0
    os.close(fd)


def _scan_with_failing_syscall(tmp_path, monkeypatch, err_no):
    root = tmp_path / "tree"
    root.mkdir()
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    monkeypatch.setattr(ctypes, "CDLL", _failing_cdll(err_no))
    script = _make_found_fake(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    return engine.scan(root), good


def test_scan_emfile_fails_closed_no_fallback(tmp_path, monkeypatch):
    """Engine level: a memfd syscall failing with EMFILE must NOT
    authorize the detection-only fallback. The scan is reported
    staged/incomplete with no findings claimed."""
    report, good = _scan_with_failing_syscall(
        tmp_path, monkeypatch, errno.EMFILE)
    assert report["staged"] is True
    assert report["findings"] == []
    assert "detection-only" not in (report["reason"] or "")
    assert "staging initialization failed" in (report["reason"] or "")


def test_scan_enomem_fails_closed_no_fallback(tmp_path, monkeypatch):
    """Engine level: ENOMEM fails closed the same way."""
    report, good = _scan_with_failing_syscall(
        tmp_path, monkeypatch, errno.ENOMEM)
    assert report["staged"] is True
    assert report["findings"] == []
    assert "detection-only" not in (report["reason"] or "")
    assert "staging initialization failed" in (report["reason"] or "")


def test_scan_einval_fails_closed_no_fallback(tmp_path, monkeypatch):
    """Engine level: EINVAL fails closed the same way."""
    report, good = _scan_with_failing_syscall(
        tmp_path, monkeypatch, errno.EINVAL)
    assert report["staged"] is True
    assert report["findings"] == []
    assert "detection-only" not in (report["reason"] or "")
    assert "staging initialization failed" in (report["reason"] or "")


def test_scan_enosys_still_uses_fallback(tmp_path, monkeypatch):
    """Engine level control: ENOSYS is genuine capability
    unavailability, so the documented detection-only fallback still
    applies and the finding is reported with that label."""
    report, good = _scan_with_failing_syscall(
        tmp_path, monkeypatch, errno.ENOSYS)
    assert report["staged"] is False
    assert report["integrity"] == "detection-only"
    assert "detection-only" in (report["reason"] or "")
    assert [f["path"] for f in report["findings"]] == [str(good)]
    assert report["findings"][0]["sha256"] == hashlib.sha256(
        b"clean exe").hexdigest()
