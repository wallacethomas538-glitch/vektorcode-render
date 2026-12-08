"""Round 2.12 remediation tests (2026-12-08).

Covers Big Chat's Round 2.11 independent-review findings:

  P1 — _safe_remove_created() still contained a check-to-unlink
       race: _identity_matches() opened, checked and closed the
       descriptor, and the unlink ran afterwards by basename; the
       directory-scan fallback had the same stat-then-unlink
       window. Fixed by deleting that function and rebuilding
       _copy_fd_verified as stage-verify-place: the copy is
       staged in a private 0700 directory inside the destination
       parent and placed atomically (renameat2, or os.link where
       renameat2 is unavailable). Nothing is ever unlinked from
       the destination directory.
  P2 — on generic I/O exceptions the cleanup outcome was
       discarded. Fixed: a failed cleanup is attached to the
       raised error (note + attribute, and a combined message
       for OSError originals) and staging-removal failures are
       returned as placement_warning and recorded by every
       caller (quarantine entry, restore result + manifest,
       integrity manifest).
  CI — test_copy_mid_traversal_swap failed on the push run: the
       test started a copy thread and immediately swapped a
       directory for a symlink with no synchronization proving
       the swap landed during traversal. Fixed with a
       deterministic _on_before_dir seam in _copy_skill_tree
       (see test_skills.py, T23).

Labeling (same convention as test_remediation2_10.py):
  ACTUAL    — exercises the real primitive (real syscalls, real
              filesystems, real race hooks).
  SIMULATED — forces an error path by patching a helper; the
              error path is real, the trigger is injected.

The race seams (_pre_verify_hook, _pre_place_hook,
_post_place_hook, _pre_copy_verify_hook, _post_copy_hook,
_post_copy_place_hook) default to None and are never passed on
production paths.
"""
import errno
import hashlib
import os
import stat

import pytest

from vektor_cloud.vektorbot_antivirus import (
    Antivirus, LinkatUnavailableError, _copy_fd_verified)


def _copy_setup(tmp_path):
    """A source file, its digest, and an empty destination dir.

    Returns (src_path, src_fd, dest_dir, dest_dir_fd, digest).
    Callers must close both fds.
    """
    src = tmp_path / "src.bin"
    src.write_bytes(b"HELLO-VERIFIED-BYTES" * 10)
    digest = hashlib.sha256(src.read_bytes()).hexdigest()
    src_fd = os.open(src, os.O_RDONLY)
    dest_dir = tmp_path / "dest"
    dest_dir.mkdir()
    dir_fd = os.open(dest_dir, os.O_RDONLY | os.O_DIRECTORY)
    return src, src_fd, dest_dir, dir_fd, digest


def _flagged_tree(tmp_path):
    """A directory containing one double-extension file."""
    root = tmp_path / "tree"
    root.mkdir()
    bad = root / "report.pdf.exe"
    bad.write_bytes(b"not a real exe")
    return root, bad


def _quarantine_and_swap(tmp_path, avbase):
    """Scan and quarantine one flagged file and prepare a substitute.

    Returns (av, bad, finding, entry, substitute_path, substitute_digest).
    The substitute is NOT placed yet — each test swaps it in through
    its own hook.
    """
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    assert len(report["findings"]) == 1
    finding = report["findings"][0]
    entry = av.quarantine(str(bad), finding["reasons"], finding["sha256"])
    substitute = tmp_path / "substitute.bin"
    substitute.write_bytes(b"SUBSTITUTE-BYTES-0123456789" * 4)
    sub_digest = hashlib.sha256(substitute.read_bytes()).hexdigest()
    return av, bad, finding, entry, substitute, sub_digest

def _exdev_for_move_only(entry_name):
    """A _renameat2_noreplace stand-in that fails ONLY the restore
    move with EXDEV (cross-filesystem quarantine -> destination).
    The round 2.13 helper places from the held staged-file
    descriptor via linkat(AT_EMPTY_PATH) and never calls
    _renameat2_noreplace for placement, so the selective patch
    only affects the restore move; any other renameat2 caller
    still uses the real syscall."""
    from vektor_cloud import vektorbot_antivirus as _avmod
    real = _avmod._renameat2_noreplace

    def selective(src_dir_fd, src_name, dst_dir_fd, dst_name):
        if src_name == entry_name:
            raise OSError(errno.EXDEV, os.strerror(errno.EXDEV))
        return real(src_dir_fd, src_name, dst_dir_fd, dst_name)

    return selective



@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("VEKTOR_BOT_FS_ROOTS", raising=False)


@pytest.fixture()
def avbase(tmp_path):
    return tmp_path / "base"


# ---------------------------------------------------------------------------
# P1 — stage-verify-place: nothing unlinked from the destination dir
# ---------------------------------------------------------------------------

def test_placement_refuses_planted_destination(tmp_path):
    """T22a (ACTUAL). If a substitute appears at the destination
    name after verification but immediately before placement
    (the last moment it can appear), placement atomically
    refuses it (EEXIST): the substitute is never overwritten,
    the staged copy is removed inside private staging, and no
    staging directory is left behind."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    substitute = tmp_path / "substitute.bin"
    sub_bytes = b"SUBSTITUTE-BYTES-0123456789" * 4
    substitute.write_bytes(sub_bytes)
    try:
        def swap():
            os.replace(substitute, dest_dir / "out.bin")

        with pytest.raises(FileExistsError):
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest,
                              _pre_place_hook=swap)
        assert (dest_dir / "out.bin").read_bytes() == sub_bytes
        assert [p.name for p in dest_dir.iterdir()] == ["out.bin"]
    finally:
        os.close(src_fd)
        os.close(dir_fd)


def test_restore_post_placement_swap_fails_closed_no_unlink(
        tmp_path, avbase, monkeypatch):
    """T22b (ACTUAL). If the destination is swapped AFTER the
    helper places the verified copy but before restore completes,
    restore fails closed WITHOUT unlinking anything: the source
    stays quarantined, the manifest is untouched, the substitute
    is intact, and the created inode still exists under the name
    the swap moved it to — it was never chased down by a
    directory scan and deleted by name."""
    av, bad, finding, entry, substitute, sub_digest = _quarantine_and_swap(
        tmp_path, avbase)
    sub_bytes = substitute.read_bytes()
    monkeypatch.setattr(
        "vektor_cloud.vektorbot_antivirus._renameat2_noreplace",
        _exdev_for_move_only(entry["quarantined_name"]))
    moved = tmp_path / "moved-away.bin"

    def swap_after_copy():
        os.rename(bad, moved)
        bad.write_bytes(sub_bytes)

    with pytest.raises(ValueError, match="restore refused"):
        av.restore(entry["quarantined_name"], _post_copy_hook=swap_after_copy)
    assert bad.read_bytes() == sub_bytes
    assert (hashlib.sha256(moved.read_bytes()).hexdigest()
            == finding["sha256"])
    assert (av.quarantine_dir / entry["quarantined_name"]).exists()
    rec = av.quarantine_manifest()[0]
    assert rec["status"] == "quarantined"
    assert "placement_warning" not in rec


def test_renameat2_fallback_placement(tmp_path, monkeypatch):
    """T22c (SIMULATED trigger — linkat unavailable; ACTUAL
    placement). Round 2.13: linkat(AT_EMPTY_PATH) is the primary
    placement mechanism; where it cannot exist, placement falls
    back to renameat2(RENAME_NOREPLACE): the file lands at the
    destination with exactly one link, correct digests, and no
    staging directory left behind."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)

    def raise_unavailable(*_args, **_kwargs):
        raise LinkatUnavailableError("linkat unavailable: test")

    monkeypatch.setattr(
        "vektor_cloud.vektorbot_antivirus._linkat_empty_path",
        raise_unavailable)
    try:
        stream, disk, dev, ino, warning = _copy_fd_verified(
            src_fd, dir_fd, "out.bin", digest)
        assert stream == digest
        assert disk == digest
        assert warning is None
        st = os.stat(dest_dir / "out.bin")
        assert (st.st_dev, st.st_ino) == (dev, ino)
        assert st.st_nlink == 1
        assert [p.name for p in dest_dir.iterdir()] == ["out.bin"]
    finally:
        os.close(src_fd)
        os.close(dir_fd)


# ---------------------------------------------------------------------------
# P2 — cleanup failures are observable, never silently successful
# ---------------------------------------------------------------------------

def test_staging_cleanup_failure_reported(tmp_path):
    """T22d (SIMULATED staging failure; ACTUAL reporting). If the
    staging directory cannot be removed after a successful
    placement, the helper returns the failure as
    placement_warning instead of claiming a clean finish — and
    the leftover staging directory is visible, not hidden."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    try:
        def junk_in_staging(stage_fd):
            fd = os.open("junk", os.O_CREAT | os.O_WRONLY,
                         dir_fd=stage_fd)
            os.close(fd)

        stream, disk, _dev, _ino, warning = _copy_fd_verified(
            src_fd, dir_fd, "out.bin", digest,
            _post_place_hook=junk_in_staging)
        assert stream == digest
        assert disk == digest
        assert warning is not None
        assert "staging dir not removed" in warning
        # The destination is correct despite the warning.
        assert (dest_dir / "out.bin").read_bytes() == _src.read_bytes()
        leftovers = [p for p in dest_dir.iterdir()
                     if p.name.startswith(".vektor-stage-")]
        assert len(leftovers) == 1
        assert (leftovers[0] / "junk").exists()
    finally:
        os.close(src_fd)
        os.close(dir_fd)


def test_restore_records_placement_warning(tmp_path, avbase, monkeypatch):
    """T22e (ACTUAL). A staging-removal failure on the restore
    fallback path is recorded in the restore result AND in the
    manifest entry — the restore still succeeds (the bytes are
    correct), but the warning is not dropped."""
    av, bad, finding, entry, substitute, sub_digest = _quarantine_and_swap(
        tmp_path, avbase)
    monkeypatch.setattr(
        "vektor_cloud.vektorbot_antivirus._renameat2_noreplace",
        _exdev_for_move_only(entry["quarantined_name"]))

    def junk_in_staging(stage_fd):
        fd = os.open("junk", os.O_CREAT | os.O_WRONLY, dir_fd=stage_fd)
        os.close(fd)

    result = av.restore(entry["quarantined_name"],
                        _post_copy_place_hook=junk_in_staging)
    assert result["method"] == "fd-copy"
    assert "staging dir not removed" in result["placement_warning"]
    assert (hashlib.sha256(bad.read_bytes()).hexdigest()
            == finding["sha256"])
    rec = av.quarantine_manifest()[0]
    assert rec["status"] == "restored"
    assert "staging dir not removed" in rec["placement_warning"]


def test_failed_cleanup_outcome_in_raised_error(tmp_path, monkeypatch):
    """T22f (SIMULATED). If the copy fails (fsync ENOSPC) AND the
    staging cleanup itself fails (staged-file unlink raises),
    the raised error carries the cleanup outcome in its message
    — a failed cleanup is never represented as a successful one.
    The leftover staged artifact remains visible, with the
    failure stated, not hidden."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)

    def raise_nospc(*_args, **_kwargs):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    real_unlink = os.unlink

    def fail_staged_unlink(path, *args, **kwargs):
        if os.fspath(path) == "content":
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "fsync", raise_nospc)
    monkeypatch.setattr(os, "unlink", fail_staged_unlink)
    try:
        with pytest.raises(OSError) as excinfo:
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest)
        assert excinfo.value.errno == errno.ENOSPC
        assert "destination cleanup: staged file not removed" in str(
            excinfo.value)
        # The failed cleanup left the staged artifact behind —
        # and says so instead of claiming it was removed.
        leftovers = [p for p in dest_dir.iterdir()
                     if p.name.startswith(".vektor-stage-")]
        assert len(leftovers) == 1
        assert (leftovers[0] / "content").exists()
    finally:
        os.close(src_fd)
        os.close(dir_fd)


def test_quarantine_records_placement_warning(tmp_path, avbase):
    """T22g (ACTUAL). A staging-removal failure during quarantine
    is recorded on the manifest entry — the quarantine still
    succeeds (the copy is verified and placed), but the warning
    is not dropped."""
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    assert len(report["findings"]) == 1
    finding = report["findings"][0]

    def junk_in_staging(stage_fd):
        fd = os.open("junk", os.O_CREAT | os.O_WRONLY, dir_fd=stage_fd)
        os.close(fd)

    entry = av.quarantine(str(bad), finding["reasons"], finding["sha256"],
                          _post_copy_place_hook=junk_in_staging)
    assert entry["status"] == "quarantined"
    assert "staging dir not removed" in entry["placement_warning"]
    rec = av.quarantine_manifest()[0]
    assert rec["placement_warning"] == entry["placement_warning"]
