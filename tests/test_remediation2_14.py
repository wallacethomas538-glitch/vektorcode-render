"""Round 2.14 F2 remediation tests (2026-12-08).

Covers the F2 finding: _make_private_stage() created the staging
directory with mkdir() and then opened it by name, so a writer
with access to the destination parent could rename the original
away and plant a replacement inside the mkdir-to-open window.
The service could then open the replacement, place verified
bytes, and report success while the original was abandoned at an
unknown location. Cleanup also removed by name without identity
verification.

Labeling (same convention as test_remediation2_10.py):

  ACTUAL    — exercises the real primitive (real syscalls, real
              filesystems, real ownership data).
  SIMULATED — forces an error path by patching a helper; the
              error path is real, the trigger is injected.
  MIXED     — part of the trigger is real, part injected; each
              docstring says which part is which.

No test can deterministically reproduce the true microsecond
race. These tests prove detection, recovery, and safe cleanup at
each injection point. The injected swap happens in a patched
os.open (MIXED): the substitution is real on disk, its timing is
forced.

Where a test needs a successful placement, it forces the
renameat2 fallback by making _linkat_empty_path report
unavailable. That keeps the test deterministic on hosts whose
sandbox intercepts linkat(AT_EMPTY_PATH) (observed under proot:
ENOENT for a linked inode); the fd-bound linkat path itself is
covered by the round 2.13 tests on the Linux CI runner.
"""
import errno
import hashlib
import os
import stat as statmod

import pytest

import vektor_cloud.vektorbot_antivirus as av
from vektor_cloud.vektorbot_antivirus import (
    _copy_fd_verified, _make_private_stage, _remove_stage_dir_checked,
    _remove_staging)

_STAGE_PREFIX = ".vektor-stage-"


def _is_stage(name):
    return os.fspath(name).startswith(_STAGE_PREFIX)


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


def _stage_dirs(dest_dir):
    return sorted(p for p in dest_dir.iterdir()
                  if p.name.startswith(_STAGE_PREFIX))


def _force_renameat2_fallback(monkeypatch):
    def unavailable(*_args, **_kwargs):
        raise av.LinkatUnavailableError("linkat unavailable: test")

    monkeypatch.setattr(av, "_linkat_empty_path", unavailable)


def _fail_stage_open(monkeypatch, error=errno.EMFILE):
    real_open = os.open

    def failing_open(path, *args, **kwargs):
        if _is_stage(path):
            raise OSError(error, os.strerror(error))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(av.os, "open", failing_open)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("VEKTOR_BOT_FS_ROOTS", raising=False)


# ---------------------------------------------------------------------------
# E0-E2, E4 — creation-time identity and open-failure cleanup
# ---------------------------------------------------------------------------

def test_e0_open_failure_no_tampering_clean(tmp_path, monkeypatch):
    """E0 (MIXED — real open path, injected EMFILE). The stage
    directory is created, its identity captured, and the open
    then fails. The handler removes the directory through the
    identity-checked helper (identity, owner, and mode match) and
    re-raises the ORIGINAL error with no spurious warning and no
    leftover."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    _fail_stage_open(monkeypatch)
    try:
        with pytest.raises(OSError) as excinfo:
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest)
        assert excinfo.value.errno == errno.EMFILE
        assert not hasattr(excinfo.value, "cleanup_outcome")
        assert _stage_dirs(dest_dir) == []
        assert list(dest_dir.iterdir()) == []
    finally:
        os.close(src_fd)
        os.close(dir_fd)


def test_e1_rename_away_reports_not_found(tmp_path, monkeypatch):
    """E1 (MIXED — real rename, injected timing). The patched
    open renames the created directory away, so the open fails
    ENOENT. The handler does NOT remove anything by name: the
    fresh lstat finds nothing, the outcome says the directory was
    not found at its name, and the renamed directory is
    untouched."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    real_open = os.open
    moved = {}

    def renaming_open(path, *args, **kwargs):
        if _is_stage(path):
            dfd = kwargs["dir_fd"]
            name = os.fspath(path)
            moved["name"] = "moved-" + name
            os.rename(name, moved["name"],
                      src_dir_fd=dfd, dst_dir_fd=dfd)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(av.os, "open", renaming_open)
    try:
        with pytest.raises(FileNotFoundError) as excinfo:
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest)
        assert excinfo.value.errno == errno.ENOENT
        assert hasattr(excinfo.value, "cleanup_outcome")
        outcome = excinfo.value.cleanup_outcome
        assert "not found at its name" in outcome
        assert "location unknown" in outcome.lower()
        assert (dest_dir / moved["name"]).is_dir()
        assert _stage_dirs(dest_dir) == []
        assert not (dest_dir / "out.bin").exists()
    finally:
        os.close(src_fd)
        os.close(dir_fd)


def test_e2_symlink_swap_left_in_place(tmp_path, monkeypatch):
    """E2 (MIXED — real symlink swap, injected timing). The
    patched open renames the directory away and plants a symlink
    at the created name, so the open fails ELOOP/ENOTDIR. The
    handler leaves BOTH the symlink and the moved directory and
    reports that the entry is not the created directory."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    real_open = os.open
    names = {}

    def symlinking_open(path, *args, **kwargs):
        if _is_stage(path):
            dfd = kwargs["dir_fd"]
            name = os.fspath(path)
            names["name"] = name
            os.rename(name, "moved-" + name,
                      src_dir_fd=dfd, dst_dir_fd=dfd)
            os.symlink("missing-target", name, dir_fd=dfd)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(av.os, "open", symlinking_open)
    try:
        with pytest.raises(OSError) as excinfo:
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest)
        assert excinfo.value.errno in (errno.ENOTDIR, errno.ELOOP)
        assert hasattr(excinfo.value, "cleanup_outcome")
        outcome = excinfo.value.cleanup_outcome
        assert "not the created directory" in outcome
        assert "location unknown" in outcome.lower()
        assert os.path.islink(dest_dir / names["name"])
        assert (dest_dir / ("moved-" + names["name"])).is_dir()
    finally:
        os.close(src_fd)
        os.close(dir_fd)


def test_e4_handler_does_not_delete_replacement(tmp_path, monkeypatch):
    """E4 (MIXED — real replacement directory, injected open
    failure). The patched open swaps in an EMPTY replacement and
    then raises EMFILE. The creation identity belongs to the
    moved original, so the handler must NOT delete the
    replacement; it reports the original as unlocated and
    preserves EMFILE."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    real_open = os.open
    names = {}

    def swap_then_fail(path, *args, **kwargs):
        if _is_stage(path):
            dfd = kwargs["dir_fd"]
            name = os.fspath(path)
            names["name"] = name
            os.rename(name, "moved-" + name,
                      src_dir_fd=dfd, dst_dir_fd=dfd)
            os.mkdir(name, 0o700, dir_fd=dfd)
            names["replacement_ino"] = os.lstat(
                name, dir_fd=dfd).st_ino
            raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(av.os, "open", swap_then_fail)
    try:
        with pytest.raises(OSError) as excinfo:
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest)
        assert excinfo.value.errno == errno.EMFILE
        assert hasattr(excinfo.value, "cleanup_outcome")
        outcome = excinfo.value.cleanup_outcome
        assert "not the created directory" in outcome
        assert "location unknown" in outcome.lower()
        replacement = dest_dir / names["name"]
        assert replacement.is_dir()
        assert replacement.stat().st_ino == names["replacement_ino"]
        assert list(replacement.iterdir()) == []
        assert (dest_dir / ("moved-" + names["name"])).is_dir()
    finally:
        os.close(src_fd)
        os.close(dir_fd)


# ---------------------------------------------------------------------------
# E3 — successful substitution: detect, retry, place, report
# ---------------------------------------------------------------------------

def test_e3_successful_substitution_detected_and_reported(
        tmp_path, monkeypatch):
    """E3 (MIXED — real substitution, injected timing; renameat2
    fallback forced for the sandbox).

    The patched open renames the created directory away and
    plants an empty replacement at the same name. The fstat of
    the opened descriptor must DETECT the identity mismatch; the
    attempt is abandoned (original location UNKNOWN), a new
    random name is tried, and the copy proceeds in the genuine
    directory. Verified bytes are placed, and the abandoned
    original is reported via placement_warning. The replacement
    is never used and is left in place, empty."""
    src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    _force_renameat2_fallback(monkeypatch)
    real_open = os.open
    state = {"count": 0, "first": None, "replacement_ino": None,
             "genuine_ino": None}
    opened_names = []

    def swapping_open(path, *args, **kwargs):
        if _is_stage(path):
            state["count"] += 1
            dfd = kwargs["dir_fd"]
            name = os.fspath(path)
            opened_names.append(name)
            if state["count"] == 1:
                state["first"] = name
                os.rename(name, "moved-" + name,
                          src_dir_fd=dfd, dst_dir_fd=dfd)
                os.mkdir(name, 0o700, dir_fd=dfd)
                state["replacement_ino"] = os.lstat(
                    name, dir_fd=dfd).st_ino
            elif state["genuine_ino"] is None:
                state["genuine_ino"] = os.lstat(
                    name, dir_fd=dfd).st_ino
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(av.os, "open", swapping_open)
    try:
        result = _copy_fd_verified(src_fd, dir_fd, "out.bin", digest)
        placement_warning = result[4]
        assert placement_warning is not None
        assert state["first"] in placement_warning
        assert "location UNKNOWN" in placement_warning
        assert "may no longer refer to it" in placement_warning
        assert state["count"] >= 2
        assert opened_names[1] != state["first"]
        assert (dest_dir / "out.bin").read_bytes() == src.read_bytes()
        replacement = dest_dir / state["first"]
        assert replacement.is_dir()
        assert list(replacement.iterdir()) == []
        assert replacement.stat().st_ino == state["replacement_ino"]
        assert state["replacement_ino"] != state["genuine_ino"]
        assert (dest_dir / ("moved-" + state["first"])).is_dir()
    finally:
        os.close(src_fd)
        os.close(dir_fd)


def test_abandoned_notes_merge_into_placement_warning(
        tmp_path, monkeypatch):
    """MIXED — the copy and placement are REAL; the abandoned
    note is injected by wrapping _make_private_stage. The note
    must appear in the returned placement_warning alongside (or
    instead of) the cleanup outcome."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    _force_renameat2_fallback(monkeypatch)
    real_make = _make_private_stage

    def make_with_note(dest_fd):
        stage_fd, stage_name, notes = real_make(dest_fd)
        return stage_fd, stage_name, notes + ["TEST-ABANDONED-NOTE"]

    monkeypatch.setattr(av, "_make_private_stage", make_with_note)
    try:
        result = _copy_fd_verified(src_fd, dir_fd, "out.bin", digest)
        assert result[4] is not None
        assert "TEST-ABANDONED-NOTE" in result[4]
        assert (dest_dir / "out.bin").exists()
    finally:
        os.close(src_fd)
        os.close(dir_fd)


# ---------------------------------------------------------------------------
# Identity-checked cleanup helper
# ---------------------------------------------------------------------------

def test_ownership_check_rejects_foreign_expected_owner(tmp_path):
    """ACTUAL. The helper validates ownership against its OWN
    fresh lstat result on real ownership data. When this process
    can chown (root), the directory is made genuinely foreign-
    owned; otherwise the expected UID is deliberately wrong. In
    both cases removal is rejected, and the directory is then
    removed when the real owner and mode are supplied."""
    parent = tmp_path / "parent"
    parent.mkdir()
    name = _STAGE_PREFIX + "a" * 12
    dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    os.mkdir(name, 0o700, dir_fd=dfd)
    os.chmod(parent / name, 0o700)
    if os.geteuid() == 0:
        try:
            os.chown(parent / name, 1, 1)
        except OSError:
            pass
    try:
        st = os.lstat(name, dir_fd=dfd)
        real_uid = st.st_uid
        warning = _remove_stage_dir_checked(
            dfd, name, st.st_dev, st.st_ino,
            expect_uid=real_uid + 1, expect_mode=0o700)
        assert warning is not None
        assert "owner" in warning.lower()
        assert (parent / name).is_dir()
        warning = _remove_stage_dir_checked(
            dfd, name, st.st_dev, st.st_ino,
            expect_uid=real_uid, expect_mode=0o700)
        assert warning is None
        assert not (parent / name).exists()
    finally:
        os.close(dfd)


def test_remove_staging_leaves_substituted_name(tmp_path):
    """MIXED — real directory substitution, direct call. The
    descriptor-backed identity (fstat at removal time) does not
    match the planted replacement, so the replacement is NOT
    removed and the outcome reports it. The staged "content"
    entry handling is unchanged: it is still unlinked through the
    held descriptor."""
    parent = tmp_path / "parent"
    parent.mkdir()
    dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    name = _STAGE_PREFIX + "b" * 12
    os.mkdir(name, 0o700, dir_fd=dfd)
    stage_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=dfd)
    content_bytes = b"STAGED-CONTENT" * 5
    content_fd = os.open("content", os.O_CREAT | os.O_RDWR,
                         0o600, dir_fd=stage_fd)
    os.write(content_fd, content_bytes)
    os.close(content_fd)
    content_st = os.stat("content", dir_fd=stage_fd,
                         follow_symlinks=False)
    moved = "moved-" + name
    os.rename(name, moved, src_dir_fd=dfd, dst_dir_fd=dfd)
    os.mkdir(name, 0o700, dir_fd=dfd)
    replacement_ino = os.lstat(name, dir_fd=dfd).st_ino
    try:
        warning = _remove_staging(
            stage_fd, name, dfd, True,
            content_st.st_dev, content_st.st_ino)
        assert warning is not None
        assert "not the created directory" in warning
        assert "location unknown" in warning.lower()
        assert not (parent / moved / "content").exists()
        replacement = parent / name
        assert replacement.is_dir()
        assert list(replacement.iterdir()) == []
        assert replacement.stat().st_ino == replacement_ino
    finally:
        os.close(stage_fd)
        os.close(dfd)


def test_removal_helper_uses_one_lstat_snapshot(tmp_path, monkeypatch):
    """ACTUAL. The helper takes exactly one lstat per removal and
    validates the optional owner and mode against that same
    result."""
    parent = tmp_path / "parent"
    parent.mkdir()
    name = _STAGE_PREFIX + "c" * 12
    dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    os.mkdir(name, 0o700, dir_fd=dfd)
    st = os.lstat(name, dir_fd=dfd)
    calls = []
    real_lstat = os.lstat

    def counting_lstat(path, *args, **kwargs):
        result = real_lstat(path, *args, **kwargs)
        calls.append((os.fspath(path), result.st_uid,
                      statmod.S_IMODE(result.st_mode)))
        return result

    monkeypatch.setattr(av.os, "lstat", counting_lstat)
    try:
        warning = _remove_stage_dir_checked(
            dfd, name, st.st_dev, st.st_ino,
            expect_uid=os.geteuid(), expect_mode=0o700)
        assert warning is None
        assert len(calls) == 1
        assert calls[0][0] == name
        assert calls[0][1] == os.geteuid()
        assert calls[0][2] == 0o700
    finally:
        os.close(dfd)


def test_remove_staging_uses_one_lstat_snapshot(tmp_path, monkeypatch):
    """ACTUAL. The descriptor-backed removal path also takes
    exactly one lstat (from the helper) — the expected identity
    is fstat(stage_fd), not a caller-side lstat."""
    parent = tmp_path / "parent"
    parent.mkdir()
    name = _STAGE_PREFIX + "d" * 12
    dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    os.mkdir(name, 0o700, dir_fd=dfd)
    stage_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=dfd)
    calls = []
    real_lstat = os.lstat

    def counting_lstat(path, *args, **kwargs):
        result = real_lstat(path, *args, **kwargs)
        calls.append(os.fspath(path))
        return result

    monkeypatch.setattr(av.os, "lstat", counting_lstat)
    try:
        warning = _remove_staging(
            stage_fd, name, dfd, False)
        assert warning is None
        assert calls == [name]
        assert not (parent / name).exists()
    finally:
        os.close(stage_fd)
        os.close(dfd)


# ---------------------------------------------------------------------------
# Retry bound and creation-time lstat failure
# ---------------------------------------------------------------------------

def test_retry_bound_raises_with_accumulated_outcomes(
        tmp_path, monkeypatch):
    """MIXED — real substitutions, injected timing. Ten
    consecutive detected swaps exhaust the retry loop; the raise
    carries the accumulated abandoned-directory outcomes."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    real_open = os.open
    count = {"n": 0}

    def always_swapping_open(path, *args, **kwargs):
        if _is_stage(path):
            count["n"] += 1
            dfd = kwargs["dir_fd"]
            name = os.fspath(path)
            os.rename(name, "moved-" + name,
                      src_dir_fd=dfd, dst_dir_fd=dfd)
            os.mkdir(name, 0o700, dir_fd=dfd)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(av.os, "open", always_swapping_open)
    try:
        with pytest.raises(OSError) as excinfo:
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest)
        assert count["n"] == 10
        assert hasattr(excinfo.value, "cleanup_outcome")
        outcome = excinfo.value.cleanup_outcome
        assert outcome.count("created as") == 10
        assert "location UNKNOWN" in outcome
        assert not (dest_dir / "out.bin").exists()
    finally:
        os.close(src_fd)
        os.close(dir_fd)


def test_creation_lstat_failure_never_opens_or_removes(
        tmp_path, monkeypatch):
    """MIXED — real mkdir, injected lstat failure. When the
    creation-time lstat fails, the attempt must fail WITHOUT
    opening, using, or removing the directory. The outcome records
    that identity was not captured, cleanup was not attempted,
    and the location is UNKNOWN; ten attempts exhaust the loop
    and fail closed."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    real_lstat = os.lstat
    real_open = os.open
    opened = []

    def failing_lstat(path, *args, **kwargs):
        if _is_stage(path):
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return real_lstat(path, *args, **kwargs)

    def recording_open(path, *args, **kwargs):
        if _is_stage(path):
            opened.append(os.fspath(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(av.os, "lstat", failing_lstat)
    monkeypatch.setattr(av.os, "open", recording_open)
    try:
        with pytest.raises(OSError) as excinfo:
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest)
        assert opened == []
        assert hasattr(excinfo.value, "cleanup_outcome")
        outcome = excinfo.value.cleanup_outcome
        assert "creation-time identity not captured" in outcome
        assert "cleanup was not attempted" in outcome
        assert "location UNKNOWN" in outcome
        stages = _stage_dirs(dest_dir)
        assert len(stages) == 10
        assert all(p.is_dir() for p in stages)
        assert not (dest_dir / "out.bin").exists()
    finally:
        os.close(src_fd)
        os.close(dir_fd)


# ---------------------------------------------------------------------------
# Outer-finally early-failure branch (Big Chat Dec 8 gap)
# ---------------------------------------------------------------------------

def test_outer_finally_content_open_failure_substituted(
        tmp_path, monkeypatch):
    """Outer-finally branch (MIXED — real substitution, injected
    staged-content open failure; the gap Big Chat named Dec 8).

    The staged `content` open fails (EMFILE) AFTER the staging
    directory was created and opened, so `staged` is still False
    and the outer-finally `elif not cleanup_done` branch runs.
    Before failing, the patched open renames the created
    directory away and plants an empty replacement at the same
    name. That branch must remove the directory ONLY through the
    identity-checked helper (expected identity from
    fstat(stage_fd)): the replacement is not the created
    directory, so it is left in place and reported, the moved
    original is untouched, and the original EMFILE propagates
    (combined error, errno preserved) with the cleanup outcome
    attached to the chained original."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    real_open = os.open
    state = {}

    def swap_then_fail_content_open(path, *args, **kwargs):
        if _is_stage(path):
            state["stage_name"] = os.fspath(path)
            state["dest_fd"] = kwargs["dir_fd"]
        elif os.fspath(path) == av._STAGED_NAME:
            dfd = state["dest_fd"]
            name = state["stage_name"]
            os.rename(name, "moved-" + name,
                      src_dir_fd=dfd, dst_dir_fd=dfd)
            os.mkdir(name, 0o700, dir_fd=dfd)
            state["replacement_ino"] = os.lstat(
                name, dir_fd=dfd).st_ino
            raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(av.os, "open", swap_then_fail_content_open)
    try:
        with pytest.raises(OSError) as excinfo:
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest)
        assert excinfo.value.errno == errno.EMFILE
        assert "destination cleanup:" in str(excinfo.value)
        assert "not the created directory" in str(excinfo.value)
        assert "left in place" in str(excinfo.value)
        cause = excinfo.value.__cause__
        assert cause is not None
        assert hasattr(cause, "cleanup_outcome")
        assert "not the created directory" in cause.cleanup_outcome
        assert "location unknown" in cause.cleanup_outcome.lower()
        replacement = dest_dir / state["stage_name"]
        assert replacement.is_dir()
        assert replacement.stat().st_ino == state["replacement_ino"]
        assert list(replacement.iterdir()) == []
        assert (dest_dir / ("moved-" + state["stage_name"])).is_dir()
        assert not (dest_dir / "out.bin").exists()
    finally:
        os.close(src_fd)
        os.close(dir_fd)
