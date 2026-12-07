"""Remediation round 2.5 tests (Big Chat independent review of round 2.4,
Dec 7 2026).

Big Chat's round 2.4 findings:

P1 — ClamAV staged content integrity: the round 2.4 identity check
(device, inode, size, mtime_ns) cannot catch a scanner subprocess
that modifies the staged file in place while preserving its size and
restoring its mtime_ns with os.utime(). Required: genuine staged-content
integrity — prefer immutable staging or a separately protected read-only
scanning environment; a pre/post content digest is additional detection,
not protection against a privileged or actively malicious concurrent
writer. Fix: staging is a SEALED memfd (Linux memfd_create + seals) —
immutable to every process, including the creator and a same-UID
scanner subprocess — with a pre/post content digest as defense in
depth. The file-copy fallback (memfd unavailable) keeps the identity
checks plus the pre/post digest, honestly labeled detection-only.

P2 — File descriptor leak: in vektorbot_clamav_engine.py, os.open()
could succeed and os.fstat() then raise, leaking the descriptor.
Fix: close on every failed initialization path (both staging backends).

P2 — Documentation: open_verified()'s docstring said symlinks raise
ValueError; O_NOFOLLOW failures raise OSError. Fix: the docstring now
says so.

Safe test doubles and synthetic content only (no real secrets, no live
ClamAV, no network).
"""
import hashlib
import json
import os
import stat

import pytest

from vektor_cloud.vektorbot_antivirus import open_verified
import vektor_cloud.vektorbot_clamav_engine as clam_mod
from vektor_cloud.vektorbot_clamav_engine import ClamAVEngine


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("VEKTOR_BOT_FS_ROOTS", raising=False)


def _open_fd_count():
    """Number of file descriptors open in this process."""
    return len(os.listdir("/proc/self/fd"))


def _make_recording_fake(script_dir, record_name="argv_record.jsonl"):
    """Fake clamscan: records argv, prints FOUND for every file arg."""
    script = script_dir / "fake_clamscan.py"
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


def _read_argv_records(script_dir, record_name="argv_record.jsonl"):
    rec = script_dir / record_name
    if not rec.exists():
        return []
    return [json.loads(line) for line in
            rec.read_text().splitlines() if line.strip()]


def _make_size_mtime_tamper_fake(script_dir):
    """Fake clamscan that runs Big Chat's exact attack on every file
    arg: modify the staged bytes in place (same size, every byte
    flipped), then restore the original mtime_ns — and record the
    pre/post size and mtime, plus whether the modification succeeded.
    Prints FOUND first, so a dropped finding proves the engine caught
    the tamper rather than never seeing a signature."""
    script = script_dir / "tamper.py"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "record = Path(__file__).with_name('tamper_record.json')\n"
        "outcome = {}\n"
        "for arg in sys.argv[1:]:\n"
        "    if arg != '--no-summary':\n"
        "        print(f'{arg}: EICAR-Test FOUND')\n"
        "        try:\n"
        "            st = os.stat(arg)\n"
        "            data = open(arg, 'rb').read()\n"
        "            tampered = bytes(b ^ 0xFF for b in data)\n"
        "            open(arg, 'wb').write(tampered)\n"
        "            os.utime(arg, ns=(st.st_mtime_ns, st.st_mtime_ns))\n"
        "            after = os.stat(arg)\n"
        "            outcome[arg] = {\n"
        "                'modified': True,\n"
        "                'size_before': st.st_size,\n"
        "                'size_after': after.st_size,\n"
        "                'mtime_before': st.st_mtime_ns,\n"
        "                'mtime_after': after.st_mtime_ns,\n"
        "            }\n"
        "        except OSError as e:\n"
        "            outcome[arg] = {'modified': False, 'error': str(e)}\n"
        "with open(record, 'w') as f:\n"
        "    json.dump(outcome, f)\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


def _read_tamper_record(script_dir):
    rec = script_dir / "tamper_record.json"
    if not rec.exists():
        return {}
    return json.loads(rec.read_text())


# --- P1: sealed-memfd staging is the mechanism used ------------------------

def test_clamav_uses_sealed_memfd_staging(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    script = _make_recording_fake(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    records = _read_argv_records(tmp_path)
    assert len(records) == 1
    argv = records[0]
    staged_args = [a for a in argv if a != "--no-summary"]
    assert len(staged_args) == 1
    # The staged copy is a sealed memfd handed over as /dev/fd/N —
    # not a file path under a staging directory.
    assert staged_args[0].startswith("/dev/fd/")
    assert str(good) not in argv
    assert report["staged"] is False
    assert report["reason"] is None  # memfd used: no fallback
    assert [f["path"] for f in report["findings"]] == [str(good)]
    assert report["findings"][0]["sha256"] == hashlib.sha256(
        b"clean exe").hexdigest()


def test_clamav_memfd_tamper_attempt_fails_size_mtime_attack(
        tmp_path):
    """Big Chat's exact attack against the sealed memfd: modify the
    staged bytes in place, preserve the size, restore the mtime. The
    write itself must fail — the memfd is immutable — so the finding
    stands with the original bytes' digest."""
    root = tmp_path / "tree"
    root.mkdir()
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    script = _make_size_mtime_tamper_fake(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    outcome = _read_tamper_record(tmp_path)
    assert outcome, "the fake never recorded its tamper attempt"
    entry = next(iter(outcome.values()))
    assert entry["modified"] is False, "the sealed memfd was written!"
    assert report["staged"] is False
    assert [f["path"] for f in report["findings"]] == [str(good)]
    assert report["findings"][0]["sha256"] == hashlib.sha256(
        b"clean exe").hexdigest()


def test_clamav_fallback_tamper_dropped_by_content_digest(
        tmp_path, monkeypatch):
    """When memfd is unavailable the engine falls back to a file copy.
    The same size-preserving, mtime-restoring attack SUCCEEDS there —
    and the metadata checks pass — so only the pre/post content
    digest can catch it. The finding must be dropped, never reported
    with a misleading digest."""
    root = tmp_path / "tree"
    root.mkdir()
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    monkeypatch.setattr(clam_mod, "_memfd_create",
                        lambda name: (_ for _ in ()).throw(
                            OSError("injected memfd failure")))
    script = _make_size_mtime_tamper_fake(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    outcome = _read_tamper_record(tmp_path)
    assert outcome, "the fake never recorded its tamper attempt"
    entry = next(iter(outcome.values()))
    assert entry["modified"] is True, "the attack did not run"
    # The metadata checks would have passed: size preserved, mtime
    # restored. Only the content digest can drop this finding.
    assert entry["size_before"] == entry["size_after"]
    assert entry["mtime_before"] == entry["mtime_after"]
    assert report["staged"] is False
    assert report["findings"] == []
    # The fallback is honestly labeled detection-only.
    assert report["reason"] is not None
    assert "detection-only" in report["reason"]


# --- P2: descriptor closed on every failed initialization path -------------

def _failing_fstat_wrapper(monkeypatch, needle):
    """Patch os.fstat to raise OSError only for fds whose
    /proc/self/fd/N target contains `needle` (the descriptor being
    initialized); every other fstat delegates to the real one."""
    real_fstat = os.fstat

    def failing_fstat(fd):
        st = real_fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            # Directories (e.g. shutil.rmtree walking the staging
            # directory) are not the descriptor under test.
            return st
        try:
            target = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            target = ""
        if needle in target:
            raise OSError("injected fstat failure")
        return st

    monkeypatch.setattr(os, "fstat", failing_fstat)


def test_staging_memfd_fd_not_leaked_on_fstat_failure(
        tmp_path, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    script = _make_recording_fake(tmp_path)
    _failing_fstat_wrapper(monkeypatch, "/memfd:")
    before = _open_fd_count()
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    after = _open_fd_count()
    # The failed memfd was closed, not leaked; the scan completed via
    # the file-copy fallback (reason says so).
    assert after <= before, f"fd leak: {before} -> {after}"
    assert report["staged"] is False
    assert report["reason"] is not None
    assert "detection-only" in report["reason"]


def test_staging_file_fd_not_leaked_on_fstat_failure(
        tmp_path, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    monkeypatch.setattr(clam_mod, "_memfd_create",
                        lambda name: (_ for _ in ()).throw(
                            OSError("injected memfd failure")))
    script = _make_recording_fake(tmp_path)
    _failing_fstat_wrapper(monkeypatch, "/clamav-stage-")
    before = _open_fd_count()
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    after = _open_fd_count()
    # The record descriptor was closed on the failed fstat (round 2.5
    # P2); the file was skipped, so no finding and no leak.
    assert after <= before, f"fd leak: {before} -> {after}"
    assert report["staged"] is False
    assert report["findings"] == []


# --- P2: documentation matches the exception contract ----------------------

def test_open_verified_docstring_matches_behavior(tmp_path):
    doc = open_verified.__doc__
    assert "OSError" in doc
    assert "ValueError" in doc
    # Symlinks raise OSError, not ValueError.
    target = tmp_path / "real.txt"
    target.write_text("real\n")
    link = tmp_path / "link.txt"
    os.symlink(target, link)
    with pytest.raises(OSError):
        open_verified(link)
    # Multi-link and non-regular targets raise ValueError.
    secret = tmp_path / ".env"
    secret.write_bytes(b"SECRET")
    alias = tmp_path / "notes.txt"
    os.link(secret, alias)
    with pytest.raises(ValueError):
        open_verified(alias)
    with pytest.raises(ValueError):
        open_verified("/dev/null")
