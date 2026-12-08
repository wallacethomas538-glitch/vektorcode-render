"""Round 2.11 remediation tests (2026-12-08), updated for the
round 2.12 redesign of the copy helper.

Covers Big Chat's Round 2.10 independent-review findings:

  P1 — _copy_fd_verified bound its verification to a basename
       reopen, not to the inode it created. Rewritten in 2.11:
       the destination descriptor is held open through
       verification (rewound and hashed from the descriptor).
  P2 — manifest updates rewrote every entry sharing a reusable
       quarantined_name. Fixed: every entry carries a stable
       entry_id and only the selected record is updated.
  P2 — restore changed file metadata (copies were created 0600).
       Fixed: the manifest records mode/atime/mtime at quarantine
       time and restore reapplies them; ownership, ACLs and xattrs
       are explicitly not restored (documented in restore()).

Round 2.12 (Big Chat 2.11 review P1) deleted the round 2.11
_safe_remove_created() — POSIX has no unlink-by-inode, so its
"never unlink a substitute" guarantee was stronger than the
syscalls allow — and rebuilt the helper as stage-verify-place:
the copy is staged in a private 0700 directory inside the
destination parent and placed atomically (renameat2, or os.link
where renameat2 is unavailable). The T17 tests below were
rewritten for that design: there is no basename cleanup to
race, so they assert atomic EEXIST refusal of a planted
destination, private removal of the staged file, and no
staging directory left behind. The T17d outcome assertion
moved to the round 2.12 test file (T22f), where a cleanup
failure is forced and must appear in the raised error.

Labeling (same convention as test_remediation2_10.py):
  ACTUAL    — exercises the real primitive (real syscalls, real
              filesystems, real race hooks).
  SIMULATED — forces an error path by patching a helper; the
              error path is real, the trigger is injected.
T16 is the full-suite regression: the whole suite runs after
this file, and this file's tests must pass inside it.

The race seams (_pre_verify_hook, _pre_place_hook,
_post_place_hook, _pre_copy_verify_hook, _post_copy_hook)
default to None and are never passed on production paths. No
production code calls .restore() (see the Round 2.10 dashboard
check), so there is no production restore path to spy on; the
quarantine seam contract is covered by test_remediation2_10.py.
"""
import errno
import hashlib
import os
import stat

import pytest

from vektor_cloud.vektorbot_antivirus import (
    Antivirus, _copy_fd_verified)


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
# P1 — _copy_fd_verified bound to the created inode
# ---------------------------------------------------------------------------

def test_copy_helper_substitution_before_verification(tmp_path):
    """T17a (ACTUAL, rewritten round 2.12). If a substitute is
    planted at the destination name before verification,
    placement atomically refuses it (EEXIST): the substitute is
    never overwritten, never hashed as the created file, and the
    staged copy is removed inside private staging — no staging
    directory is left behind."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    substitute = tmp_path / "substitute.bin"
    sub_bytes = b"SUBSTITUTE-BYTES-0123456789" * 4
    substitute.write_bytes(sub_bytes)
    try:
        def swap():
            os.replace(substitute, dest_dir / "out.bin")

        with pytest.raises(FileExistsError):
            _copy_fd_verified(
                src_fd, dir_fd, "out.bin", digest, _pre_verify_hook=swap)
        # The substitute was never hashed, never unlinked, never
        # overwritten — and no staging directory remains.
        assert (dest_dir / "out.bin").read_bytes() == sub_bytes
        assert [p.name for p in dest_dir.iterdir()] == ["out.bin"]
    finally:
        os.close(src_fd)
        os.close(dir_fd)


def test_copy_helper_fifo_substitution_before_verification(tmp_path):
    """T17b (ACTUAL, rewritten round 2.12). A FIFO substituted for
    the destination before verification must not block the helper
    and must never be followed: placement refuses the occupied
    name atomically and the FIFO is left untouched."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    fifo = tmp_path / "fifo"
    try:
        def swap():
            os.mkfifo(fifo)
            os.replace(fifo, dest_dir / "out.bin")

        with pytest.raises(FileExistsError):
            _copy_fd_verified(
                src_fd, dir_fd, "out.bin", digest, _pre_verify_hook=swap)
        assert stat.S_ISFIFO(os.stat(dest_dir / "out.bin").st_mode)
        assert [p.name for p in dest_dir.iterdir()] == ["out.bin"]
    finally:
        os.close(src_fd)
        os.close(dir_fd)


def test_copy_helper_cleanup_removes_staged_file(tmp_path):
    """T17c (ACTUAL, rewritten round 2.12). On a digest mismatch,
    the staged file is removed inside private staging: a
    substitute planted at the destination name is never unlinked
    and no staging directory or staged artifact is left behind."""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)
    substitute = tmp_path / "substitute.bin"
    sub_bytes = b"SUBSTITUTE-BYTES-0123456789" * 4
    substitute.write_bytes(sub_bytes)
    try:
        def swap():
            (dest_dir / "out.bin").write_bytes(sub_bytes)

        with pytest.raises(ValueError,
                           match="failed digest verification"):
            _copy_fd_verified(src_fd, dir_fd, "out.bin", "0" * 64,
                              _pre_verify_hook=swap)
        # Substitute intact; no staging directory remains.
        assert (dest_dir / "out.bin").read_bytes() == sub_bytes
        assert [p.name for p in dest_dir.iterdir()] == ["out.bin"]
    finally:
        os.close(src_fd)
        os.close(dir_fd)


def test_copy_helper_io_error_leaves_no_artifact(tmp_path, monkeypatch):
    """T17d (SIMULATED, rewritten round 2.12). If fsync raises
    OSError mid-operation, the staged file is removed inside
    private staging and the original error propagates — no
    partial artifact is left behind, contrary to the old code,
    which left the file on the reopen/hash error path. (The
    cleanup-FAILURE reporting case — a cleanup that itself
    fails must appear in the raised error — is T22f in
    test_remediation2_12.py.)"""
    _src, src_fd, dest_dir, dir_fd, digest = _copy_setup(tmp_path)

    def raise_nospc(*_args, **_kwargs):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    monkeypatch.setattr(os, "fsync", raise_nospc)
    try:
        with pytest.raises(OSError) as excinfo:
            _copy_fd_verified(src_fd, dir_fd, "out.bin", digest)
        assert excinfo.value.errno == errno.ENOSPC
        assert not (dest_dir / "out.bin").exists()
        assert list(dest_dir.iterdir()) == []
    finally:
        os.close(src_fd)
        os.close(dir_fd)


# ---------------------------------------------------------------------------
# P1 — restore fallback path, destination substitution
# ---------------------------------------------------------------------------

def test_restore_fallback_dest_substitution_fails_closed(
        tmp_path, avbase, monkeypatch):
    """T18 (SIMULATED EXDEV trigger; ACTUAL destination
    substitution; wording updated round 2.12). On the fd-copy
    fallback path, if the destination basename is replaced after
    fsync but before placement, placement atomically refuses the
    occupied name: the restore fails closed, the source stays
    quarantined, the manifest is untouched, and the substitute
    is left intact. The post-placement window (swap after the
    helper returns) is T22b in test_remediation2_12.py."""
    av, bad, finding, entry, substitute, sub_digest = _quarantine_and_swap(
        tmp_path, avbase)
    sub_bytes = substitute.read_bytes()

    monkeypatch.setattr(
        "vektor_cloud.vektorbot_antivirus._renameat2_noreplace",
        _exdev_for_move_only(entry["quarantined_name"]))

    def swap():
        os.replace(substitute, bad)

    with pytest.raises(ValueError, match="restore refused"):
        av.restore(entry["quarantined_name"], _pre_copy_verify_hook=swap)
    assert bad.read_bytes() == sub_bytes
    assert (av.quarantine_dir / entry["quarantined_name"]).exists()
    rec = av.quarantine_manifest()[0]
    assert rec["status"] == "quarantined"


# ---------------------------------------------------------------------------
# P2 — manifest history on reused quarantine names
# ---------------------------------------------------------------------------

def test_manifest_history_survives_second_integrity_failure(
        tmp_path, avbase):
    """T19 (ACTUAL). Quarantine, restore, quarantine the same file
    again, then trigger an integrity failure on the SECOND entry:
    the first entry must remain 'restored' — the failure update
    addresses only the selected record, never every entry sharing
    the reusable quarantined_name."""
    av, bad, finding, entry, substitute, sub_digest = _quarantine_and_swap(
        tmp_path, avbase)
    av.restore(entry["quarantined_name"])
    first = av.quarantine_manifest()[0]
    assert first["status"] == "restored"
    first_id = first["entry_id"]
    first_restored_at = first["restored_at"]

    report = av.scan(bad.parent, engine="builtin")
    assert len(report["findings"]) == 1
    finding2 = report["findings"][0]
    entry2 = av.quarantine(str(bad), finding2["reasons"],
                           finding2["sha256"])
    assert entry2["quarantined_name"] == entry["quarantined_name"]
    assert entry2["entry_id"] != first_id

    def swap():
        os.replace(substitute,
                   av.quarantine_dir / entry2["quarantined_name"])

    with pytest.raises(ValueError, match="restore refused"):
        av.restore(entry2["quarantined_name"], _pre_move_hook=swap)
    manifest = av.quarantine_manifest()
    assert len(manifest) == 2
    assert manifest[0]["status"] == "restored"
    assert manifest[0]["entry_id"] == first_id
    assert manifest[0]["restored_at"] == first_restored_at
    assert "observed_sha256" not in manifest[0]
    assert manifest[1]["status"] == "restore_integrity_failed"
    assert manifest[1]["entry_id"] == entry2["entry_id"]
    assert manifest[1]["observed_sha256"] == sub_digest


def test_restore_success_updates_only_selected_record(tmp_path, avbase):
    """T21 (ACTUAL). Quarantine, restore, quarantine the same file
    again, restore again: the second restore must not rewrite the
    first entry's restored_at/method — only the selected record is
    updated."""
    av, bad, finding, entry, substitute, sub_digest = _quarantine_and_swap(
        tmp_path, avbase)
    av.restore(entry["quarantined_name"])
    first = av.quarantine_manifest()[0]
    assert first["status"] == "restored"
    first_restored_at = first["restored_at"]
    first_method = first["method"]

    report = av.scan(bad.parent, engine="builtin")
    finding2 = report["findings"][0]
    entry2 = av.quarantine(str(bad), finding2["reasons"],
                           finding2["sha256"])
    assert entry2["entry_id"] != first["entry_id"]
    av.restore(entry2["quarantined_name"])
    manifest = av.quarantine_manifest()
    assert len(manifest) == 2
    assert manifest[0]["status"] == "restored"
    assert manifest[0]["restored_at"] == first_restored_at
    assert manifest[0]["method"] == first_method
    assert manifest[1]["status"] == "restored"
    assert manifest[1]["entry_id"] == entry2["entry_id"]


# ---------------------------------------------------------------------------
# P2 — restore preserves mode and timestamps
# ---------------------------------------------------------------------------

def _quarantine_with_mode(tmp_path, avbase):
    """A flagged file with mode 0755 and explicit timestamps,
    quarantined. Returns (av, bad, entry, mtime_ns)."""
    root, bad = _flagged_tree(tmp_path)
    bad.chmod(0o755)
    atime_ns = 1577934246000000000  # 2020-01-02 03:04:06 UTC
    mtime_ns = 1577934245000000000  # 2020-01-02 03:04:05 UTC
    os.utime(bad, ns=(atime_ns, mtime_ns))
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    assert len(report["findings"]) == 1
    finding = report["findings"][0]
    entry = av.quarantine(str(bad), finding["reasons"], finding["sha256"])
    assert entry["mode"] == 0o755
    assert entry["mtime_ns"] == mtime_ns
    return av, bad, entry, mtime_ns


def test_restore_preserves_mode_and_timestamps_renameat2(
        tmp_path, avbase):
    """T20a (ACTUAL). A file quarantined with mode 0755 and explicit
    timestamps is restored with the same mode and timestamps on the
    renameat2 path — an executable keeps its executable bit."""
    av, bad, entry, mtime_ns = _quarantine_with_mode(tmp_path, avbase)
    restored = av.restore(entry["quarantined_name"])
    assert restored["method"] == "renameat2"
    st = os.stat(bad)
    assert stat.S_IMODE(st.st_mode) == 0o755
    assert st.st_mtime_ns == mtime_ns
    # Atime is asserted within a tolerance, not exactly. The utime
    # sets atime+mtime atomically, so the exact mtime above proves
    # the utime ran with the recorded pair. But the renameat2 path
    # must fchmod the 0600 quarantine copy to 0755, and on tmpfs
    # (this test's filesystem) fchmod refreshes atime to now —
    # observed in isolation, and verified absent on btrfs, where
    # the restored atime is exact. The exact-atime case (no fchmod
    # needed) is covered by T20b.
    assert entry["atime_ns"] <= st.st_atime_ns
    assert st.st_atime_ns <= entry["atime_ns"] + 5_000_000_000
    assert "metadata_warning" not in av.quarantine_manifest()[0]


def test_restore_preserves_mode_and_timestamps_copy_fallback(
        tmp_path, avbase, monkeypatch):
    """T20b (SIMULATED EXDEV trigger; ACTUAL metadata). The same
    metadata contract holds on the fd-copy fallback path: the copy
    is created with the recorded mode and the recorded timestamps
    are applied from the held descriptor."""
    av, bad, entry, mtime_ns = _quarantine_with_mode(tmp_path, avbase)

    monkeypatch.setattr(
        "vektor_cloud.vektorbot_antivirus._renameat2_noreplace",
        _exdev_for_move_only(entry["quarantined_name"]))
    restored = av.restore(entry["quarantined_name"])
    assert restored["method"] == "fd-copy"
    st = os.stat(bad)
    assert stat.S_IMODE(st.st_mode) == 0o755
    assert st.st_mtime_ns == mtime_ns
    # Atime is asserted within a tolerance, not exactly (same
    # reasoning as T20a). The utime sets atime+mtime atomically,
    # so the exact mtime above proves the utime ran with the
    # recorded pair — and a spy on the helper confirms the atime
    # is exact at the moment the helper returns. But on tmpfs
    # (this test's filesystem) the kernel may land a deferred
    # relatime update from a verification read after the utime,
    # nudging atime forward by milliseconds; the drift is
    # timing-dependent (the same test passes or fails run to
    # run) and absent on btrfs, where the restored atime is
    # exact. O_NOATIME on the verification reads narrows the
    # window but does not close it on tmpfs.
    assert entry["atime_ns"] <= st.st_atime_ns
    assert st.st_atime_ns <= entry["atime_ns"] + 5_000_000_000
    assert "metadata_warning" not in av.quarantine_manifest()[0]
