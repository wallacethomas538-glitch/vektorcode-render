"""Remediation round 2.6 tests (Big Chat independent review of round 2.5,
Dec 7 2026).

Big Chat's full round 2.5 review found three findings, plus two items
from the earlier round 2.5 follow-up brief that were still open:

P1 (review) — scan_bytes() can incorrectly return clean=True: it
checked findings only and ignored the scanner's staged flag and
reason, so a detection-only fallback (or any incomplete scan) could
be reported clean at the download-import boundary. Fix: scan_bytes
fails closed — staged or detection-only results return a distinct
"inconclusive" status (clean=False, usable=False), never clean and
never infected; the download is discarded. The fetch caller reports
inconclusive distinctly and does not claim a quarantine.

P2 (review) — _memfd_create() needs an OS guard: it checked
platform.machine() but not sys.platform before invoking Linux raw
syscall numbers (x86_64 also occurs on Intel macOS). Fix: verify
sys.platform == "linux" first; all other OSes use the documented
fallback. Only MemfdUnavailableError (capability-unavailable)
permits the fallback.

P2 (review) — remove unnecessary parent-side descriptor inheritance:
_stage_memfd() called os.set_inheritable(mfd, True) although
subprocess.run() already supplies the descriptor through pass_fds.
Fix: the parent descriptor stays non-inheritable; pass_fds exposes
it to the intended scanner child only.

P1 (follow-up) — strengthen sealed-memfd tampering evidence: see
tests/test_remediation2_5.py (the tamper fake now records open, read
digest, and write errno separately).

P2 (follow-up) — restrict fallback activation: only genuine memfd
unavailability (MemfdUnavailableError) permits the detection-only
file-copy fallback. Unexpected staging initialization failures
(write, seal, fstat, digest — either backend) fail closed: the file
is skipped, no fallback is attempted, and the scan is reported
staged/incomplete with no findings claimed.

Safe test doubles and synthetic content only (no real secrets, no
live ClamAV, no network). The real-ClamAV validation Big Chat
required is a separate standalone probe, recorded in the evidence
report section 16 — not a pytest test, so the suite keeps running
in its no-clamscan environment.
"""
import ctypes
import errno
import hashlib
import os
import platform
import stat
import subprocess
import sys

import pytest

from vektor_cloud import bots
from vektor_cloud.bots import scan_bytes
from vektor_cloud.vektorbot_antivirus import Antivirus, open_verified
import vektor_cloud.vektorbot_clamav_engine as clam_mod
from vektor_cloud.vektorbot_clamav_engine import (
    ClamAVEngine, MemfdUnavailableError, _stage_memfd)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("VEKTOR_BOT_FS_ROOTS", raising=False)


@pytest.fixture
def avbase(tmp_path):
    base = tmp_path / "avbase"
    base.mkdir()
    return base


def _ctx(bot_id, tmp_path, avbase):
    sink_calls = []

    def sink(action, detail, sensitive=False, approved=False):
        sink_calls.append(action)
        return f"r{len(sink_calls)}"

    ctx = bots.BotContext(
        bots.BOTS[bot_id], sandbox_root=tmp_path,
        antivirus=Antivirus(base_dir=avbase), receipt_sink=sink)
    return ctx


def _make_clean_fake(script_dir, record_name="argv_record.jsonl"):
    """Fake clamscan: records argv, prints nothing, exits 0 (clean)."""
    script = script_dir / "fake_clean.py"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        "record = Path(__file__).with_name(%r)\n"
        "with open(record, 'a') as f:\n"
        "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        % record_name
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


def _make_found_fake(script_dir, record_name="argv_record.jsonl"):
    """Fake clamscan: records argv, prints FOUND for every file arg."""
    script = script_dir / "fake_found.py"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        "record = Path(__file__).with_name(%r)\n"
        "with open(record, 'a') as f:\n"
        "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "for arg in sys.argv[1:]:\n"
        "    if arg != '--no-summary':\n"
        "        print(f'{arg}: EICAR-Test FOUND')\n"
        % record_name
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


def _patch_which(monkeypatch, fake_path):
    """Make ClamAVEngine() find `fake_path` as the clamscan binary."""
    real_which = clam_mod.shutil.which

    def fake_which(name, *args, **kwargs):
        if name == "clamscan":
            return str(fake_path)
        return real_which(name, *args, **kwargs)

    monkeypatch.setattr(clam_mod.shutil, "which", fake_which)


# --- P1: scan_bytes fails closed on staged / detection-only results --------

def test_scan_bytes_rejects_detection_only_fallback(
        tmp_path, avbase, monkeypatch):
    """The round 2.5 P1: a download scanned only under detection-only
    integrity must NOT be reported clean. Before this fix scan_bytes
    returned clean=True here because there were no findings."""
    av = Antivirus(base_dir=avbase)
    fake = _make_clean_fake(tmp_path)
    _patch_which(monkeypatch, fake)
    monkeypatch.setattr(clam_mod, "_memfd_create",
                        lambda name: (_ for _ in ()).throw(
                            MemfdUnavailableError(
                                "injected memfd unavailable")))
    result = scan_bytes(b"hello world\n", "notes.txt", av)
    assert result["clean"] is False
    assert result["status"] == "inconclusive"
    assert result["usable"] is False
    assert result["findings"] == []
    assert result["quarantined"] is None
    assert "detection-only" in (result.get("reason") or "")
    # The unverified temp copy is discarded, not stored.
    assert not (av.base / "incoming" / "notes.txt").exists()


def test_scan_bytes_rejects_staged_result(
        tmp_path, avbase, monkeypatch):
    """An incomplete (staged) scan must not be reported clean either.
    Here staging initialization fails unexpectedly, so the engine
    reports the scan staged — scan_bytes must return inconclusive,
    not clean, and must not label the file infected."""
    av = Antivirus(base_dir=avbase)
    fake = _make_clean_fake(tmp_path)
    _patch_which(monkeypatch, fake)
    monkeypatch.setattr(clam_mod, "_stage_memfd",
                        lambda orig, vfd: (_ for _ in ()).throw(
                            OSError("injected staging init failure")))
    result = scan_bytes(b"hello world\n", "notes.txt", av)
    assert result["clean"] is False
    assert result["status"] == "inconclusive"
    assert result["usable"] is False
    assert result["quarantined"] is None
    assert "staging initialization failed" in (result.get("reason") or "")
    assert not (av.base / "incoming" / "notes.txt").exists()


def test_scan_bytes_clean_still_clean(tmp_path, avbase, monkeypatch):
    """A completed scan with no findings under the sealed-memfd
    guarantee still returns clean — the fail-closed rule must not
    turn every download inconclusive."""
    av = Antivirus(base_dir=avbase)
    fake = _make_clean_fake(tmp_path)
    _patch_which(monkeypatch, fake)
    result = scan_bytes(b"hello world\n", "notes.txt", av)
    assert result["clean"] is True
    assert result["status"] == "clean"
    assert result["usable"] is True
    assert not (av.base / "incoming" / "notes.txt").exists()


def test_scan_bytes_infected_still_blocked(tmp_path, avbase, monkeypatch):
    """A signature hit is still blocked and quarantined — and now
    carries the explicit infected status, distinct from inconclusive."""
    av = Antivirus(base_dir=avbase)
    fake = _make_found_fake(tmp_path)
    _patch_which(monkeypatch, fake)
    result = scan_bytes(b"clean exe", "clean.exe", av)
    assert result["clean"] is False
    assert result["status"] == "infected"
    assert result["usable"] is False
    assert result["quarantined"] is not None
    assert result["findings"]


def test_fetch_rejects_inconclusive_without_claiming_quarantine(
        tmp_path, avbase, monkeypatch):
    """The fetch caller fails closed on inconclusive (ok=False, no
    text returned) but must not claim the content was quarantined
    and must say inconclusive, not 'blocked by antivirus scan'."""
    av = Antivirus(base_dir=avbase)
    fake = _make_clean_fake(tmp_path)
    _patch_which(monkeypatch, fake)
    monkeypatch.setattr(clam_mod, "_memfd_create",
                        lambda name: (_ for _ in ()).throw(
                            MemfdUnavailableError(
                                "injected memfd unavailable")))

    def sink(action, detail, sensitive=False, approved=False):
        return "r1"

    ctx = bots.BotContext(
        bots.BOTS["gauge"], receipt_sink=sink, antivirus=av,
        fetcher=lambda url: (200, {}, b"hello world\n"),
        resolver=lambda host: ["93.184.216.34"])
    got = ctx.fetch("https://gojojoes.com/clean.txt")
    assert got["ok"] is False
    assert got["quarantined"] is False
    assert "text" not in got
    assert "inconclusive" in got["error"]
    assert got["scan"]["status"] == "inconclusive"


# --- P2: OS guard on _memfd_create ------------------------------------------

def test_memfd_create_refuses_non_linux(monkeypatch):
    """An x86_64 machine that is NOT Linux (e.g. Intel macOS) must
    never reach the raw Linux syscall: sys.platform is checked first,
    and the syscall entry point is never invoked."""
    calls = []
    real_cdll = ctypes.CDLL

    def recording_cdll(*args, **kwargs):
        calls.append(args)
        raise AssertionError("CDLL must not be called on non-Linux")

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(ctypes, "CDLL", recording_cdll)
    with pytest.raises(MemfdUnavailableError):
        clam_mod._memfd_create("test")
    assert calls == [], "the raw syscall was invoked on non-Linux"


def test_memfd_create_on_linux_uses_syscall(tmp_path):
    """Control: on Linux the syscall path still works and the
    descriptor is usable."""
    fd = clam_mod._memfd_create("test")
    try:
        assert fd >= 0
        os.write(fd, b"clean exe")
        os.lseek(fd, 0, os.SEEK_SET)
        assert os.read(fd, 9) == b"clean exe"
    finally:
        os.close(fd)


def test_engine_falls_back_on_non_linux(tmp_path, monkeypatch):
    """Engine-level proof: on a simulated non-Linux OS with a
    matching architecture, the engine takes the documented file-copy
    fallback (detection-only) instead of invoking the Linux syscall."""
    root = tmp_path / "tree"
    root.mkdir()
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(platform, "machine", lambda: "x86_64")
    script = _make_found_fake(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    assert report["staged"] is False
    assert report["integrity"] == "detection-only"
    assert "detection-only" in (report["reason"] or "")
    assert [f["path"] for f in report["findings"]] == [str(good)]


# --- P2: parent descriptor stays non-inheritable; pass_fds suffices ---------

def test_stage_memfd_parent_fd_not_inheritable_but_child_can_read(
        tmp_path):
    """The staged memfd descriptor must be non-inheritable in the
    parent (no stray inheritance by unrelated children), while the
    intended child still reads the exact bytes through pass_fds."""
    good = tmp_path / "clean.exe"
    good.write_bytes(b"clean exe")
    fd, _st, parent_fd = open_verified(good)
    try:
        rec = _stage_memfd(good, fd)
    finally:
        os.close(fd)
        os.close(parent_fd)
    mfd = rec["fd"]
    try:
        assert os.get_inheritable(mfd) is False
        reader = (
            "import hashlib, sys; "
            "fd = int(sys.argv[1]); "
            "data = open(f'/dev/fd/{fd}', 'rb').read(); "
            "print(hashlib.sha256(data).hexdigest())"
        )
        proc = subprocess.run(
            [sys.executable, "-c", reader, str(mfd)],
            capture_output=True, text=True, timeout=30,
            pass_fds=(mfd,))
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() == hashlib.sha256(
            b"clean exe").hexdigest()
    finally:
        os.close(mfd)


# --- P2 (follow-up): fallback only for genuine memfd unavailability --------

def test_memfd_init_failure_fails_closed_no_fallback(
        tmp_path, monkeypatch):
    """A seal failure is an unexpected initialization failure, not
    capability-unavailability: the engine must NOT fall back to the
    file copy. The scan is reported staged/incomplete with no
    findings claimed."""
    root = tmp_path / "tree"
    root.mkdir()
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    monkeypatch.setattr(clam_mod, "_seal_memfd",
                        lambda fd: (_ for _ in ()).throw(
                            OSError("injected seal failure")))
    script = _make_found_fake(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    assert report["staged"] is True
    assert report["findings"] == []
    assert "staging initialization failed" in (report["reason"] or "")
    assert "detection-only" not in (report["reason"] or "")


def test_capability_failure_uses_fallback(tmp_path, monkeypatch):
    """Control for the distinction above: genuine memfd
    unavailability (MemfdUnavailableError) DOES take the documented
    fallback, and the finding is reported with the detection-only
    label."""
    root = tmp_path / "tree"
    root.mkdir()
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    monkeypatch.setattr(clam_mod, "_memfd_create",
                        lambda name: (_ for _ in ()).throw(
                            MemfdUnavailableError(
                                "injected memfd unavailable")))
    script = _make_found_fake(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    assert report["staged"] is False
    assert report["integrity"] == "detection-only"
    assert "detection-only" in (report["reason"] or "")
    assert [f["path"] for f in report["findings"]] == [str(good)]
    assert report["findings"][0]["sha256"] == hashlib.sha256(
        b"clean exe").hexdigest()


def test_sealed_memfd_reports_sealed_integrity(tmp_path):
    """Control: the memfd path reports its integrity explicitly, so
    callers never parse the reason string to learn which guarantee
    held."""
    root = tmp_path / "tree"
    root.mkdir()
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    script = _make_found_fake(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    assert report["staged"] is False
    assert report["integrity"] == "sealed-memfd"
    assert report["reason"] is None
    assert [f["path"] for f in report["findings"]] == [str(good)]


# --- Validation 5: the staged warning reaches every relevant caller --------

def test_work_antivirus_reports_staged_not_completed(
        tmp_path, avbase, monkeypatch):
    """work_antivirus must not report a staged scan as 'completed'
    with zero findings. The staged status and reason are in the
    return, not just a note field."""
    target = tmp_path / "clean.txt"
    target.write_text("clean\n")
    fake = _make_clean_fake(tmp_path)
    _patch_which(monkeypatch, fake)
    monkeypatch.setattr(clam_mod, "_stage_memfd",
                        lambda orig, vfd: (_ for _ in ()).throw(
                            OSError("injected staging init failure")))
    ctx = _ctx("antivirus", tmp_path, avbase)
    result = bots.work_antivirus(ctx, "", {"path": str(target)})
    assert result["status"] == "staged"
    assert result["findings"] == []
    assert "incomplete" in result["summary"]
    assert "staging initialization failed" in (result["note"] or "")


def test_work_aegis_reports_staged_not_completed(
        tmp_path, avbase, monkeypatch):
    """Same guarantee for the Aegis file-scan lane, which previously
    dropped the staged/reason fields entirely."""
    target = tmp_path / "clean.txt"
    target.write_text("clean\n")
    fake = _make_clean_fake(tmp_path)
    _patch_which(monkeypatch, fake)
    monkeypatch.setattr(clam_mod, "_stage_memfd",
                        lambda orig, vfd: (_ for _ in ()).throw(
                            OSError("injected staging init failure")))
    ctx = _ctx("aegis", tmp_path, avbase)
    result = bots.work_aegis(ctx, "", {"path": str(target)})
    assert result["status"] == "staged"
    assert result["findings"] == []
    assert "incomplete" in result["summary"]
    assert "staging initialization failed" in (result["note"] or "")
