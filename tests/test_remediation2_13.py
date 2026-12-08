"""Round 2.13 remediation tests (2026-12-08).

Covers Big Chat's Round 2.12 independent-review findings:

  P1 — staging is not process-private: the staging directory
       is mode 0700, which blocks different-UID writers but
       NOT a hostile process running under the same Unix UID,
       and _place_staged() placed by the staging-directory
       name ("content") after the held fd was hashed — so a
       same-UID attacker could substitute that name between
       verification and placement. Fixed BOTH ways: (a)
       placement is now fd-bound — linkat(AT_EMPTY_PATH) from
       the held staged-file descriptor, never by looking up
       the staging name — with renameat2 only as the fallback
       where linkat cannot exist (documented as name-based);
       (b) the threat model is documented: hostile same-UID
       processes are OUT of scope (UID is the isolation
       boundary — a same-UID attacker can already ptrace the
       process and read /proc/<pid>/fd), and every staging
       isolation claim is narrowed accordingly. Cleanup
       likewise never deletes a substitute: _remove_staging()
       unlinks the staging entry only when it still names the
       staged inode.
  P2 — cleanup outcome still discarded: in _copy_fd_verified()
       the outer finally block called _remove_staging() but
       discarded its return value, so failures during
       placement (_pre_place_hook, _place_staged(),
       _post_place_hook) could leave staging artifacts
       without reporting. Fixed: the finally captures the
       warning and surfaces it — as placement_warning on
       success, and attached to the in-flight exception (note
       + attribute, combined OSError message) on failure,
       same pattern as the generic-failure path.

Labeling (same convention as test_remediation2_10.py):
  ACTUAL    — exercises the real primitive (real syscalls, real
              filesystems, real race hooks).
  SIMULATED — forces an error path by patching a helper; the
              error path is real, the trigger is injected.
  MIXED     — part of the trigger is real, part injected;
              the docstring says which part is which.

The race seams (_pre_verify_hook, _pre_place_hook,
_post_place_hook, _pre_copy_verify_hook, _post_copy_hook,
_post_copy_place_hook) default to None and are never passed on
production paths.
"""
import errno
import hashlib
import os

import pytest

from vektor_cloud.vektorbot_antivirus import (
    LinkatUnavailableError, Renameat2UnavailableError,
    _copy_fd_verified)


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


def _stage_dir(dest_dir):
    """The single private staging directory inside dest_dir."""
    stages = [p for p in dest_dir.iterdir()
              if p.name.startswith(".vektor-stage-")]
    assert len(stages) == 1
    return stages[0]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("VEKTOR_BOT_FS_ROOTS", raising=False)


# ---------------------------------------------------------------------------
# P1 — fd-bound placement: a same-UID substitute cannot be placed
# ---------------------------------------------------------------------------

def test_same_uid_substitute_at_staging_name_not_placed(tmp_path):
    """T24a (ACTUAL). A same-UID substitute planted at the staging
    "content" name between verification and placement must NOT
    cause a wrong inode to be placed. linkat(AT_EMPTY_PATH)
    creates the destination entry from the HELD staged-file
    descriptor — but the kernel refuses to link an inode with
    no surviving directory entry (nlink == 0, observed ENOENT),
    so when the substitute replaces the staging name the
    placement FAILS CLOSED instead: nothing is placed at the
    destination, the substitute stays intact inside staging
    (reported as a placement warning, not deleted), and the
    original error stays identifiable."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    substitute = tmp_path / "substitute.bin"
    sub_bytes = b"SUBSTITUTE-BYTES-0123456789" * 4
    substitute.write_bytes(sub_bytes)
    try:
        def swap_content():
            os.replace(substitute, _stage_dir(dest_dir) / "content")

        with pytest.raises(OSError) as excinfo:
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest,
                              _pre_place_hook=swap_content)
        # Placement failed closed: the kernel reports ENOENT for
        # an inode with no surviving link, and the cleanup
        # outcome is attached (message + cause attribute).
        assert excinfo.value.errno == errno.ENOENT
        assert "destination cleanup: staged file not removed" in str(
            excinfo.value)
        assert "substituted" in str(excinfo.value)
        assert excinfo.value.__cause__ is not None
        assert "substituted" in excinfo.value.__cause__.cleanup_outcome
        # NOTHING was placed at the destination, and the
        # substitute was NOT deleted: it stays intact inside
        # staging, with the leftover reported.
        assert not (dest_dir / "out.bin").exists()
        leftover = _stage_dir(dest_dir)
        assert (leftover / "content").read_bytes() == sub_bytes
    finally:
        os.close(src_fd)
        os.close(dir_fd)


def test_same_uid_symlink_at_staging_name_not_followed(tmp_path):
    """T24b (ACTUAL). Same attack as T24a, but the substitute is
    a SYMLINK at the staging "content" name pointing at an
    attacker file elsewhere: a name-based placement would
    follow it (or place the target). The fd-bound linkat
    cannot place a wrong inode — and the kernel refuses to
    link the staged inode once its only name is gone
    (nlink == 0, observed ENOENT) — so placement FAILS
    CLOSED: nothing is placed, the symlink is not followed,
    and the substitute target stays intact."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    substitute = tmp_path / "substitute.bin"
    sub_bytes = b"SUBSTITUTE-BYTES-0123456789" * 4
    substitute.write_bytes(sub_bytes)
    try:
        def swap_content():
            stage = _stage_dir(dest_dir)
            os.unlink(stage / "content")
            os.symlink(substitute, stage / "content")

        with pytest.raises(OSError) as excinfo:
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest,
                              _pre_place_hook=swap_content)
        assert excinfo.value.errno == errno.ENOENT
        assert "destination cleanup: staged file not removed" in str(
            excinfo.value)
        assert "substituted" in str(excinfo.value)
        assert not (dest_dir / "out.bin").exists()
        # The symlink was not followed and its target was not
        # placed or deleted: the target stays intact, the
        # symlink itself stays in staging, and the leftover is
        # reported.
        leftover = _stage_dir(dest_dir)
        assert os.path.islink(leftover / "content")
        assert substitute.read_bytes() == sub_bytes
    finally:
        os.close(src_fd)
        os.close(dir_fd)


def test_placement_fails_closed_when_neither_mechanism_exists(
        tmp_path, monkeypatch):
    """T24c (SIMULATED). If linkat is unavailable AND renameat2
    is unavailable, placement fails closed: the error
    propagates, nothing is placed at the destination, and no
    staging directory is left behind."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)

    def raise_linkat_unavailable(*_args, **_kwargs):
        raise LinkatUnavailableError("linkat unavailable: test")

    def raise_renameat2_unavailable(*_args, **_kwargs):
        raise Renameat2UnavailableError("renameat2 unavailable: test")

    monkeypatch.setattr(
        "vektor_cloud.vektorbot_antivirus._linkat_empty_path",
        raise_linkat_unavailable)
    monkeypatch.setattr(
        "vektor_cloud.vektorbot_antivirus._renameat2_noreplace",
        raise_renameat2_unavailable)
    try:
        with pytest.raises(Renameat2UnavailableError):
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest)
        assert not (dest_dir / "out.bin").exists()
        assert [p for p in dest_dir.iterdir()
                if p.name.startswith(".vektor-stage-")] == []
    finally:
        os.close(src_fd)
        os.close(dir_fd)


# ---------------------------------------------------------------------------
# P2 — placement-phase cleanup outcomes are observable
# ---------------------------------------------------------------------------

def test_placement_failure_clean_cleanup_reports_nothing(tmp_path):
    """T25a (ACTUAL). If placement refuses the destination (a
    substitute planted there — EEXIST) and staging cleanup
    succeeds, the ORIGINAL error propagates unchanged: no
    cleanup warning is attached, no staging is left behind,
    and the substitute at the destination is intact."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    substitute = tmp_path / "substitute.bin"
    sub_bytes = b"SUBSTITUTE-BYTES-0123456789" * 4
    substitute.write_bytes(sub_bytes)
    try:
        def swap():
            os.replace(substitute, dest_dir / "out.bin")

        with pytest.raises(FileExistsError) as excinfo:
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest,
                              _pre_place_hook=swap)
        assert excinfo.value.errno == errno.EEXIST
        assert not hasattr(excinfo.value, "cleanup_outcome")
        assert "destination cleanup" not in str(excinfo.value)
        assert (dest_dir / "out.bin").read_bytes() == sub_bytes
        assert [p.name for p in dest_dir.iterdir()] == ["out.bin"]
    finally:
        os.close(src_fd)
        os.close(dir_fd)


def test_placement_failure_failed_cleanup_is_observable(
        tmp_path, monkeypatch):
    """T25b (MIXED — placement refusal ACTUAL, cleanup failure
    SIMULATED). If placement refuses the destination (EEXIST)
    AND the staged-file cleanup itself fails, the raised error
    keeps the ORIGINAL error identifiable (errno EEXIST, chained
    cause) AND makes the cleanup failure observable (message +
    .cleanup_outcome on the cause). The substitute at the
    destination is intact, and the leftover staged artifact
    remains visible."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    substitute = tmp_path / "substitute.bin"
    sub_bytes = b"SUBSTITUTE-BYTES-0123456789" * 4
    substitute.write_bytes(sub_bytes)

    def swap():
        os.replace(substitute, dest_dir / "out.bin")

    real_unlink = os.unlink

    def fail_staged_unlink(path, *args, **kwargs):
        if os.fspath(path) == "content":
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", fail_staged_unlink)
    try:
        with pytest.raises(OSError) as excinfo:
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest,
                              _pre_place_hook=swap)
        assert excinfo.value.errno == errno.EEXIST
        assert "destination cleanup: staged file not removed" in str(
            excinfo.value)
        assert excinfo.value.__cause__ is not None
        assert "staged file not removed" in (
            excinfo.value.__cause__.cleanup_outcome)
        assert (dest_dir / "out.bin").read_bytes() == sub_bytes
        leftovers = [p for p in dest_dir.iterdir()
                     if p.name.startswith(".vektor-stage-")]
        assert len(leftovers) == 1
        assert (leftovers[0] / "content").exists()
    finally:
        os.close(src_fd)
        os.close(dir_fd)


def test_post_place_hook_failure_keeps_placed_file(tmp_path):
    """T25c (ACTUAL). If a post-placement step fails AFTER the
    file was placed, the original error propagates unchanged
    (no cleanup warning — staging was removed normally), the
    placed file stays at the destination with the verified
    bytes, and no staging is left behind."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    try:
        def boom(_stage_fd):
            raise ValueError("post-place step failed")

        with pytest.raises(ValueError,
                           match="post-place step failed") as excinfo:
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest,
                              _post_place_hook=boom)
        assert not hasattr(excinfo.value, "cleanup_outcome")
        assert (dest_dir / "out.bin").read_bytes() == _src.read_bytes()
        assert [p.name for p in dest_dir.iterdir()] == ["out.bin"]
    finally:
        os.close(src_fd)
        os.close(dir_fd)
