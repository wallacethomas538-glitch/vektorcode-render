# -*- coding: utf-8 -*-
"""Phase 4 remediation F3 — rollback verification for name-based placement.

Acceptance map:
1. A failed rollback is never reported as a successful rollback.
2. The destination state after rollback is checked on the filesystem.
3. An unsafe final state raises explicitly, with evidence, and is not
   disguised as a normal refusal.
4. The successful rollback path still refuses placement (nothing is
   published) and is only claimed when the destination is clear.
5. A clean successful placement is unaffected.

These tests drive `_place_via_renameat2_checked` through the public
`_place_staged` fallback, with `linkat(AT_EMPTY_PATH)` forced
unavailable so the name-based path is exercised.
"""
import errno
import os
import stat as statmod

import pytest

from vektor_cloud import vektorbot_antivirus as av

DEST = "placed.bin"


def _stage(tmp_path, content=b"verified-bytes"):
    dest_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    stage_fd, _stage_name, _cleanup = av._make_private_stage(dest_fd)
    dfd = os.open(av._STAGED_NAME,
                  os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600,
                  dir_fd=stage_fd)
    os.write(dfd, content)
    os.fsync(dfd)
    return dest_fd, stage_fd, dfd


def _force_name_based(monkeypatch):
    monkeypatch.setattr(
        av, "_linkat_empty_path",
        lambda *a: (_ for _ in ()).throw(
            av.LinkatUnavailableError("test")))


def _place(dest_fd, stage_fd, dfd):
    return av._place_staged(dfd, stage_fd, dest_fd, DEST)


def test_clean_placement_still_works(tmp_path, monkeypatch):
    dest_fd, stage_fd, dfd = _stage(tmp_path)
    try:
        _force_name_based(monkeypatch)
        assert _place(dest_fd, stage_fd, dfd) == "renameat2"
        assert (tmp_path / DEST).read_bytes() == b"verified-bytes"
    finally:
        for fd in (dfd, stage_fd, dest_fd):
            os.close(fd)


def test_rollback_refusal_is_only_claimed_when_destination_clears(
        tmp_path, monkeypatch):
    """Substitute reaches the destination, rollback works: the failure
    says the rollback was VERIFIED and the destination is empty."""
    dest_fd, stage_fd, dfd = _stage(tmp_path)
    real = av._renameat2_noreplace
    state = {"calls": 0}

    def swap_then_rename(src_fd, src, dst_fd, dst):
        if state["calls"] == 0 and src == av._STAGED_NAME:
            state["calls"] += 1
            # Adversary swaps the staged name before placement.
            os.unlink(av._STAGED_NAME, dir_fd=stage_fd)
            fd = os.open(av._STAGED_NAME,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600,
                         dir_fd=stage_fd)
            os.write(fd, b"substitute")
            os.close(fd)
        return real(src_fd, src, dst_fd, dst)

    try:
        _force_name_based(monkeypatch)
        monkeypatch.setattr(av, "_renameat2_noreplace", swap_then_rename)
        with pytest.raises(PermissionError) as excinfo:
            _place(dest_fd, stage_fd, dfd)
        # Substitute in staging: restoration NOT verified (Big Chat P2)
        assert isinstance(excinfo.value, av.PlacementStateUnverified)
        assert excinfo.value.evidence["staged_verified"] is False
        assert not (tmp_path / DEST).exists()
    finally:
        for fd in (dfd, stage_fd, dest_fd):
            os.close(fd)


def test_failed_rollback_raises_unsafe_state_with_evidence(
        tmp_path, monkeypatch):
    """Rollback rename fails and the substitute stays at the
    destination: PlacementStateUnverified, with the observed state."""
    dest_fd, stage_fd, dfd = _stage(tmp_path)
    state = {"placed": False}

    def place_substitute_then_fail_rollback(src_fd, src, dst_fd, dst):
        if not state["placed"]:
            state["placed"] = True
            # Placement "succeeds" but publishes a substitute.
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600, dir_fd=dst_fd)
            os.write(fd, b"substitute")
            os.close(fd)
            return None
        raise OSError(errno.EXDEV, "rollback rename failed")

    try:
        _force_name_based(monkeypatch)
        monkeypatch.setattr(
            av, "_renameat2_noreplace",
            place_substitute_then_fail_rollback)
        with pytest.raises(av.PlacementStateUnverified) as excinfo:
            _place(dest_fd, stage_fd, dfd)
        message = str(excinfo.value)
        assert "could NOT be verified" in message
        assert "unsafe" in message
        evidence = excinfo.value.evidence
        assert "rollback rename failed" in evidence["rollback_error"]
        assert evidence["destination_verified"] is False
        assert evidence["destination"]["matches_verified_inode"] is False
        # The substitute really is still at the destination.
        assert (tmp_path / DEST).read_bytes() == b"substitute"
    finally:
        for fd in (dfd, stage_fd, dest_fd):
            os.close(fd)


def test_unreadable_destination_is_unsafe_not_clean(tmp_path, monkeypatch):
    """A destination that cannot be inspected is never reported as
    rolled back."""
    dest_fd, stage_fd, dfd = _stage(tmp_path)
    state = {"placed": False}

    def place_substitute(src_fd, src, dst_fd, dst):
        if not state["placed"]:
            state["placed"] = True
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600, dir_fd=dst_fd)
            os.write(fd, b"substitute")
            os.close(fd)
            return None
        # Rollback "succeeds" as a syscall (no-op here) but the
        # follow-up stat is denied.
        return None

    real_stat = os.stat

    def denying_stat(path, *args, **kwargs):
        if path == DEST and kwargs.get("dir_fd") == dest_fd:
            raise PermissionError(errno.EACCES, "denied")
        return real_stat(path, *args, **kwargs)

    try:
        _force_name_based(monkeypatch)
        monkeypatch.setattr(av, "_renameat2_noreplace", place_substitute)
        monkeypatch.setattr(av.os, "stat", denying_stat)
        with pytest.raises(av.PlacementStateUnverified) as excinfo:
            _place(dest_fd, stage_fd, dfd)
        evidence = excinfo.value.evidence
        assert "unreadable" in str(evidence["destination"])
        assert evidence["destination_verified"] is False
    finally:
        for fd in (dfd, stage_fd, dest_fd):
            os.close(fd)


def test_placement_state_unverified_is_fail_closed_class():
    assert issubclass(av.PlacementStateUnverified, PermissionError)
    error = av.PlacementStateUnverified("unsafe", {"k": 1})
    assert error.evidence == {"k": 1}
    assert av.PlacementStateUnverified("unsafe").evidence == {}


def test_verify_rollback_reports_restored_destination_as_safe(
        tmp_path, monkeypatch):
    """If the verified inode is back at the destination, that is the
    safe (restored) state — not a false 'unsafe'."""
    dest_fd, stage_fd, dfd = _stage(tmp_path)
    held = os.fstat(dfd)
    real_stat = os.stat

    def restored_stat(path, *args, **kwargs):
        if path == DEST and kwargs.get("dir_fd") == dest_fd:
            return os.fstat(dfd)  # same dev/ino as the held inode
        return real_stat(path, *args, **kwargs)

    try:
        monkeypatch.setattr(av.os, "stat", restored_stat)
        verified, evidence = av._verify_rollback(
            stage_fd, dest_fd, DEST, held, None)
        assert verified is True
        assert evidence["destination"]["matches_verified_inode"] is True
        assert statmod.S_ISREG(held.st_mode)
    finally:
        for fd in (dfd, stage_fd, dest_fd):
            os.close(fd)
